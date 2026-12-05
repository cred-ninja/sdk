import { createPublicKey, verify } from 'node:crypto';
import { addAbortListener } from 'node:events';
import { oauthErrorCode } from './errors.js';
import type { TokenResponse } from './types.js';

// Identity Assertion JWT Authorization Grant -06, sections 3, 4.3 and 4.4.
// https://datatracker.ietf.org/doc/html/draft-ietf-oauth-identity-assertion-authz-grant-06
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ID_TOKEN = 'urn:ietf:params:oauth:token-type:id_token';
const ID_JAG = 'urn:ietf:params:oauth:token-type:id-jag';
const ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token';
const REQUEST_TIMEOUT_MS = 10_000;
const MAX_RESPONSE_BYTES = 64 * 1024;
const MAX_TOKEN_LENGTH = 16 * 1024;
const MAX_GRANT_LIFETIME = 600;
const MAX_ACCESS_TOKEN_LIFETIME = 86_400;
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]{1,128}$/;
const BASE64URL = /^[A-Za-z0-9_-]+$/;
const KNOWN_OAUTH_ERRORS = new Set([
  'access_denied', 'insufficient_user_authentication', 'invalid_client', 'invalid_grant',
  'invalid_request', 'invalid_scope', 'invalid_target', 'login_required', 'interaction_required',
  'server_error', 'temporarily_unavailable', 'unauthorized_client', 'unsupported_grant_type',
]);

export interface XaaRegistration {
  readonly issuer: string;
  readonly metadataUrl: string;
  readonly tokenEndpoint: string;
  readonly clientId: string;
  readonly clientSecret: string;
}

/** Binding and SSO ID token from the operator's authenticated session store. */
export interface XaaSubjectAssertion {
  readonly issuer: string;
  readonly subject: string;
  readonly idToken: string;
}

export interface XaaClientOptions<Session> {
  readonly idp: XaaRegistration & { readonly jwksUri: string };
  readonly resourceAuthorizationServer: XaaRegistration;
  readonly resource: string;
  readonly allowedScopes: readonly string[];
  readonly getSubjectAssertion: (session: Session, signal: AbortSignal) => Promise<XaaSubjectAssertion>;
}

export type XaaTokenResponse = Required<Pick<TokenResponse, 'access_token' | 'expires_in' | 'scope'>> & {
  token_type: 'Bearer';
};

export class XaaClientError extends Error {
  constructor(
    readonly stage: 'configuration' | 'subject' | 'idp' | 'resource',
    readonly code: 'invalid_configuration' | 'invalid_scope' | 'invalid_subject' | 'request_failed'
      | 'metadata_mismatch' | 'invalid_response' | 'invalid_grant' | 'oauth_error',
    readonly status?: number,
    readonly oauthError?: string,
  ) {
    super(`XAA ${stage}: ${code}`);
    this.name = 'XaaClientError';
  }
}

type Peer = 'idp' | 'resource';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function boundedString(value: unknown, max: number): value is string {
  return typeof value === 'string' && value.length > 0 && value.length <= max;
}

function configuredUrl(value: string, role: 'peer' | 'resource' = 'peer'): URL {
  if (boundedString(value, 2048) && /^[\x21-\x7E]+$/.test(value) && !/[\\#]/.test(value)) {
    const url = URL.parse(value);
    if (url && !url.username && !url.password
      && (url.protocol === 'https:' || (role === 'resource' && url.protocol === 'http:'))
      && (role === 'resource' || !value.includes('?'))
      && (role === 'resource' || value === url.href || value === url.origin)) {
      return url;
    }
  }
  throw new XaaClientError('configuration', 'invalid_configuration');
}

function copyRegistration(registration: XaaRegistration): XaaRegistration {
  const { issuer, metadataUrl, tokenEndpoint, clientId, clientSecret } = registration;
  const origin = configuredUrl(issuer).origin;
  if (configuredUrl(metadataUrl).origin !== origin
    || configuredUrl(tokenEndpoint).origin !== origin
    || metadataUrl === tokenEndpoint
    || !boundedString(clientId, 256) || !boundedString(clientSecret, 1024)) {
    throw new XaaClientError('configuration', 'invalid_configuration');
  }
  return { issuer, metadataUrl, tokenEndpoint, clientId, clientSecret };
}

function parseScopes(values: unknown, ceiling?: readonly string[]): string[] | undefined {
  if (!Array.isArray(values) || values.length === 0 || values.length > 32) return undefined;
  const scopes: string[] = [];
  for (const scope of values) {
    if (typeof scope !== 'string' || !SCOPE_TOKEN.test(scope)
      || scopes.includes(scope) || (ceiling && !ceiling.includes(scope))) return undefined;
    scopes.push(scope);
  }
  return scopes;
}

function responseScopes(value: unknown, ceiling: readonly string[]): string[] | undefined {
  return boundedString(value, 32 * 129) ? parseScopes(value.split(' '), ceiling) : undefined;
}

async function readJson(response: Response, signal: AbortSignal): Promise<Record<string, unknown>> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error();
  const cancelReader = () => { void reader.cancel().catch(() => undefined); };
  const abortListener = addAbortListener(signal, cancelReader);
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    if (!/^application\/json(?:\s*;|$)/i.test(response.headers.get('content-type') ?? '')) {
      throw new Error();
    }
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE_BYTES) throw new Error();
      chunks.push(value);
    }
    signal.throwIfAborted();
    const data: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, size)));
    if (isRecord(data)) return data;
    throw new Error();
  } finally {
    abortListener[Symbol.dispose]();
    cancelReader();
  }
}

async function beforeDeadline<T>(signal: AbortSignal, operation: () => Promise<T>): Promise<T> {
  signal.throwIfAborted();
  let abortListener: ReturnType<typeof addAbortListener> | undefined;
  const deadline = new Promise<never>((_resolve, reject) => {
    abortListener = addAbortListener(signal, () => reject(new Error()));
  });
  try {
    return await Promise.race([deadline, operation()]);
  } finally {
    abortListener?.[Symbol.dispose]();
  }
}

async function requestJson(
  stage: Peer, url: string, signal: AbortSignal, body?: URLSearchParams,
): Promise<Record<string, unknown>> {
  let response: Response;
  try {
    response = await beforeDeadline(signal, () => fetch(url, {
      method: body ? 'POST' : 'GET',
      headers: { Accept: 'application/json' },
      body,
      redirect: 'error',
      credentials: 'omit',
      cache: 'no-store',
      signal,
    }));
  } catch {
    throw new XaaClientError(stage, 'request_failed');
  }
  let data: Record<string, unknown>;
  try {
    data = await readJson(response, signal);
  } catch {
    throw new XaaClientError(stage, 'invalid_response', response.status);
  }
  if (body && (response.status !== 200 || 'error' in data)) {
    const code = oauthErrorCode(data);
    throw new XaaClientError(stage, 'oauth_error', response.status,
      code && KNOWN_OAUTH_ERRORS.has(code) ? code : undefined);
  }
  if (response.status !== 200) throw new XaaClientError(stage, 'invalid_response', response.status);
  return data;
}

function checkMetadata(
  metadata: Record<string, unknown>, registration: XaaRegistration, stage: Peer, grantType: string,
): void {
  if (metadata.issuer !== registration.issuer || metadata.token_endpoint !== registration.tokenEndpoint
    || !Array.isArray(metadata.grant_types_supported) || !metadata.grant_types_supported.includes(grantType)
    || !Array.isArray(metadata.token_endpoint_auth_methods_supported)
    || !metadata.token_endpoint_auth_methods_supported.includes('client_secret_post')) {
    throw new XaaClientError(stage, 'metadata_mismatch');
  }
}

function positiveInteger(value: unknown, max = Number.MAX_SAFE_INTEGER): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0 && value <= max;
}

function singleValue(value: unknown, expected: string): boolean {
  return value === expected || (Array.isArray(value) && value.length === 1 && value[0] === expected);
}

function decodePart(part: string): Buffer {
  const bytes = Buffer.from(part, 'base64url');
  if (bytes.toString('base64url') !== part) throw new Error();
  return bytes;
}

function decodeObject(part: string): Record<string, unknown> | undefined {
  const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(decodePart(part)));
  return isRecord(value) ? value : undefined;
}

function verifyJwt(
  token: unknown, jwks: Record<string, unknown>, expected: {
    issuer: string; subject: string; audience: string; kind: 'id_token' | 'id_jag';
  },
): Record<string, unknown> {
  const idJag = expected.kind === 'id_jag';
  try {
    if (!boundedString(token, MAX_TOKEN_LENGTH)) throw new Error();
    const parts = token.split('.');
    if (parts.length !== 3 || !parts.every(part => BASE64URL.test(part))) throw new Error();
    const [encodedHeader, encodedClaims, encodedSignature] = parts;
    const header = decodeObject(encodedHeader);
    if (!header || header.alg !== 'RS256' || !boundedString(header.kid, 256)
      || (idJag ? header.typ !== 'oauth-id-jag+jwt' : header.typ !== undefined && header.typ !== 'JWT')
      || ['crit', 'b64', 'jku', 'jwk', 'x5u', 'x5c'].some(name => name in header)) throw new Error();

    if (!Array.isArray(jwks.keys) || jwks.keys.length > 32) throw new Error();
    const keys = jwks.keys.filter(isRecord).filter(key => key.kid === header.kid);
    const [key] = keys;
    if (keys.length !== 1 || !key || key.kty !== 'RSA' || (key.use !== undefined && key.use !== 'sig')
      || (key.alg !== undefined && key.alg !== 'RS256') || 'd' in key
      || (key.key_ops !== undefined && (!Array.isArray(key.key_ops) || !singleValue(key.key_ops, 'verify')))
      || !boundedString(key.n, 1400) || !boundedString(key.e, 12)
      || !BASE64URL.test(key.n) || !BASE64URL.test(key.e)) throw new Error();
    const publicKey = createPublicKey({ format: 'jwk', key: { kty: 'RSA', n: key.n, e: key.e } });
    const bits = publicKey.asymmetricKeyDetails?.modulusLength ?? 0;
    if (bits < 2048 || bits > 8192 || !verify('RSA-SHA256',
      Buffer.from(`${encodedHeader}.${encodedClaims}`), publicKey, decodePart(encodedSignature))) throw new Error();

    const claims = decodeObject(encodedClaims);
    const now = Math.floor(Date.now() / 1000);
    if (!claims || claims.iss !== expected.issuer || claims.sub !== expected.subject
      || !singleValue(claims.aud, expected.audience)
      || !positiveInteger(claims.exp) || claims.exp <= now
      || !positiveInteger(claims.iat) || claims.iat > now + 30 || claims.exp <= claims.iat
      || (claims.nbf !== undefined && (!positiveInteger(claims.nbf) || claims.nbf > now))
      || 'cnf' in claims || 'tenant' in claims || 'aud_tenant' in claims
      || (idJag
        ? !boundedString(claims.jti, 256) || claims.exp - claims.iat > MAX_GRANT_LIFETIME
        : claims.azp !== undefined && claims.azp !== expected.audience)) throw new Error();
    return claims;
  } catch {
    if (idJag) throw new XaaClientError('idp', 'invalid_grant');
    throw new XaaClientError('subject', 'invalid_subject');
  }
}

/** Opt-in requesting client for one OIDC IdP and one Resource Authorization Server. */
export class XaaClient<Session> {
  readonly #idp: XaaRegistration;
  readonly #resourceAs: XaaRegistration;
  readonly #jwksUri: string;
  readonly #resource: string;
  readonly #allowedScopes: readonly string[];
  readonly #getSubjectAssertion: XaaClientOptions<Session>['getSubjectAssertion'];

  constructor(options: XaaClientOptions<Session>) {
    const idp = copyRegistration(options.idp);
    const resourceAs = copyRegistration(options.resourceAuthorizationServer);
    const scopes = parseScopes(options.allowedScopes);
    const jwksUri = options.idp.jwksUri;
    configuredUrl(options.resource, 'resource');
    if (new URL(idp.issuer).origin === new URL(resourceAs.issuer).origin
      || idp.clientId === resourceAs.clientId || idp.clientSecret === resourceAs.clientSecret
      || configuredUrl(jwksUri).origin !== new URL(idp.issuer).origin
      || jwksUri === idp.tokenEndpoint || jwksUri === idp.metadataUrl
      || !scopes || typeof options.getSubjectAssertion !== 'function') {
      throw new XaaClientError('configuration', 'invalid_configuration');
    }
    this.#idp = idp;
    this.#resourceAs = resourceAs;
    this.#jwksUri = jwksUri;
    this.#resource = options.resource;
    this.#allowedScopes = scopes;
    this.#getSubjectAssertion = options.getSubjectAssertion;
  }

  /** Obtain one resource access token using the supplied authenticated server-side session. */
  async acquire(session: Session, requestedScopes: readonly string[]): Promise<XaaTokenResponse> {
    const idp = this.#idp;
    const resourceAs = this.#resourceAs;
    const scopes = parseScopes(requestedScopes, this.#allowedScopes);
    if (!scopes) throw new XaaClientError('configuration', 'invalid_scope');
    const signal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
    const [idpMetadata, resourceMetadata] = await Promise.all([
      requestJson('idp', idp.metadataUrl, signal),
      requestJson('resource', resourceAs.metadataUrl, signal),
    ]);
    checkMetadata(idpMetadata, idp, 'idp', TOKEN_EXCHANGE);
    checkMetadata(resourceMetadata, resourceAs, 'resource', JWT_BEARER);
    if (idpMetadata.jwks_uri !== this.#jwksUri) throw new XaaClientError('idp', 'metadata_mismatch');
    const jwks = await requestJson('idp', this.#jwksUri, signal);

    const binding = await this.#readSubject(session, signal);
    if (!isRecord(binding) || binding.issuer !== idp.issuer || !boundedString(binding.subject, 255)
      || !boundedString(binding.idToken, MAX_TOKEN_LENGTH)) throw new XaaClientError('subject', 'invalid_subject');
    const { subject, idToken } = binding;
    verifyJwt(idToken, jwks, { issuer: idp.issuer, subject, audience: idp.clientId, kind: 'id_token' });

    const exchange = await requestJson('idp', idp.tokenEndpoint, signal, new URLSearchParams({
      grant_type: TOKEN_EXCHANGE,
      subject_token_type: ID_TOKEN,
      subject_token: idToken,
      requested_token_type: ID_JAG,
      audience: resourceAs.issuer,
      resource: this.#resource,
      scope: scopes.join(' '),
      client_id: idp.clientId,
      client_secret: idp.clientSecret,
    }));
    const grant = exchange.access_token;
    if (exchange.issued_token_type !== ID_JAG || exchange.token_type !== 'N_A'
      || !boundedString(grant, MAX_TOKEN_LENGTH) || 'authorization_details' in exchange
      || (exchange.expires_in !== undefined && !positiveInteger(exchange.expires_in, MAX_GRANT_LIFETIME))) {
      throw new XaaClientError('idp', 'invalid_response');
    }
    const claims = verifyJwt(grant, jwks, { issuer: idp.issuer, subject, audience: resourceAs.issuer, kind: 'id_jag' });
    const grantedScopes = responseScopes(claims.scope, scopes);
    if (claims.client_id !== resourceAs.clientId || !singleValue(claims.resource, this.#resource)
      || 'authorization_details' in claims || 'act' in claims || 'sub_id' in claims || 'aud_sub' in claims
      || !grantedScopes) {
      throw new XaaClientError('idp', 'invalid_grant');
    }
    if (exchange.scope !== undefined
      && responseScopes(exchange.scope, grantedScopes)?.length !== grantedScopes.length) {
      throw new XaaClientError('idp', 'invalid_response');
    }

    // Request the signed scope subset at redemption. https://xaa.dev/docs/step3/
    const token = await requestJson('resource', resourceAs.tokenEndpoint, signal, new URLSearchParams({
      grant_type: JWT_BEARER,
      assertion: grant,
      scope: grantedScopes.join(' '),
      client_id: resourceAs.clientId,
      client_secret: resourceAs.clientSecret,
    }));
    const effectiveScopes = responseScopes(token.scope, grantedScopes);
    if (!boundedString(token.access_token, MAX_TOKEN_LENGTH) || !/^[A-Za-z0-9._~+/-]+=*$/.test(token.access_token)
      || typeof token.token_type !== 'string' || !/^Bearer$/i.test(token.token_type)
      || !positiveInteger(token.expires_in, MAX_ACCESS_TOKEN_LIFETIME) || !effectiveScopes
      || (token.issued_token_type !== undefined && token.issued_token_type !== ACCESS_TOKEN)
      || 'authorization_details' in token || 'cnf' in token) {
      throw new XaaClientError('resource', 'invalid_response');
    }
    return {
      access_token: token.access_token,
      token_type: 'Bearer',
      expires_in: token.expires_in,
      scope: effectiveScopes.join(' '),
    };
  }

  async #readSubject(session: Session, signal: AbortSignal): Promise<unknown> {
    try {
      return await beforeDeadline(signal, () => this.#getSubjectAssertion(session, signal));
    } catch {
      throw new XaaClientError('subject', signal.aborted ? 'request_failed' : 'invalid_subject');
    }
  }
}
