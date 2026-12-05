import { spawnSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID, sign, verify } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createServer, type Server } from 'node:https';
import { once } from 'node:events';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { XaaClient, XaaClientError, getRawTokenResponse, type XaaClientOptions } from '../index.js';

const exchangeType = 'urn:ietf:params:oauth:grant-type:token-exchange';
const bearerGrant = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const jagType = 'urn:ietf:params:oauth:token-type:id-jag';
const resource = 'https://api.example.test/documents';
const idpClientId = 'sso-client';
const resourceClientId = 'documents-client';
const idpSecret = randomBytes(32).toString('base64url');
const resourceSecret = randomBytes(32).toString('base64url');
const readScope = 'documents.read';
const listScope = 'documents.list';
const searchScope = 'documents.search';
const subject = 'fixture-user';
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const otherKey = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'test-key', alg: 'RS256', use: 'sig' };

function jwt(typ: string, claims: Record<string, unknown>, key = privateKey): string {
  const header = Buffer.from(JSON.stringify({ typ, alg: 'RS256', kid: jwk.kid })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const input = `${header}.${payload}`;
  return `${input}.${sign('RSA-SHA256', Buffer.from(input), key).toString('base64url')}`;
}

function json(response: ServerResponse, status: number, payload: Record<string, unknown>): void {
  response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
  response.end(JSON.stringify(payload));
}

async function readForm(request: IncomingMessage): Promise<URLSearchParams> {
  const buffers: Buffer[] = [];
  for await (const chunk of request) buffers.push(Buffer.from(chunk));
  return new URLSearchParams(Buffer.concat(buffers).toString());
}

function metadata(issuer: string, grant: string): Record<string, unknown> {
  return {
    issuer, token_endpoint: `${issuer}/token`,
    grant_types_supported: [grant], token_endpoint_auth_methods_supported: ['client_secret_post'],
  };
}

function tlsFixture() {
  // Generate a loopback CA/certificate and key in memory. Never write private material.
  const result = spawnSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=Cred XAA loopback fixture', '-addext', 'subjectAltName=IP:127.0.0.1',
    '-keyout', '-', '-out', '-',
  ], { encoding: 'utf8', windowsHide: true });
  const key = result.stdout?.match(/-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----/i)?.[0];
  const cert = result.stdout?.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/i)?.[0];
  if (result.status !== 0 || !key || !cert) throw new Error('Could not generate the loopback TLS fixture');
  return { key, cert };
}

async function listen(server: Server): Promise<string> {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Loopback fixture could not bind');
  return `https://127.0.0.1:${address.port}`;
}

const diagnosticFields = ['stage', 'code', 'status', 'oauthError', 'message'] as const;

async function expectFailure(
  acquisition: Promise<unknown>, expected: Partial<Pick<XaaClientError, typeof diagnosticFields[number]>>,
): Promise<void> {
  // Keep credentials out of assertion output if a negative case unexpectedly succeeds.
  const error: unknown = await acquisition.then(() => undefined, (reason: unknown) => reason);
  if (!(error instanceof XaaClientError)) throw new Error('Expected an XAA client error');
  for (const field of diagnosticFields) {
    if (field in expected) expect(error[field] === expected[field], `XAA diagnostic ${field}`).toBe(true);
  }
}

describe('XAA requesting client over TLS', () => {
  let idp: Server;
  let resourceServer: Server;
  let idpIssuer: string;
  let resourceIssuer: string;
  let previousCAs: string[];
  let idToken: string;
  let downstreamToken: string;
  let issuedGrant: string;
  let issuedGrantIds: string[];
  let idpCalls: number;
  let resourceCalls: number;
  let sourceCalls: number;
  let receivedExpectedForms: boolean;
  let redirectCalls: number;
  let idpMode: 'ok' | 'redirect' | 'step-up' | 'oversize' | 'malformed' | 'timed-out' | 'ambiguous';
  let resourceMode: 'ok' | 'wider' | 'empty' | 'omitted' | 'dpop' | 'expired' | 'wrong-type';
  let resourceError: 'access_denied' | 'invalid_grant' | undefined;
  let idpMetadataOverride: Record<string, unknown>;
  let resourceMetadataOverride: Record<string, unknown>;
  let grantClaimOverride: Record<string, unknown>;
  let grantTyp: string;
  let grantKey: typeof privateKey;

  beforeAll(async () => {
    const tls = tlsFixture();
    previousCAs = getCACertificates();
    setDefaultCACertificates([...previousCAs, tls.cert]);
    idp = createServer(tls, async (request, response) => {
      if (request.method === 'GET' && request.url === '/metadata') {
        json(response, 200, {
          ...metadata(idpIssuer, exchangeType), jwks_uri: `${idpIssuer}/jwks`, ...idpMetadataOverride,
        });
        return;
      }
      if (request.method === 'GET' && request.url === '/jwks') {
        json(response, 200, { keys: [jwk] });
        return;
      }
      if (request.method !== 'POST' || request.url !== '/token') {
        json(response, 404, { error: 'invalid_request' });
        return;
      }
      idpCalls++;
      const form = await readForm(request);
      receivedExpectedForms &&= form.size === 9
        && request.headers['content-type'] === 'application/x-www-form-urlencoded;charset=UTF-8'
        && request.headers.authorization === undefined
        && form.get('grant_type') === exchangeType && form.get('subject_token') === idToken
        && form.get('subject_token_type') === 'urn:ietf:params:oauth:token-type:id_token'
        && form.get('requested_token_type') === jagType && form.get('audience') === resourceIssuer
        && form.get('resource') === resource && form.get('scope') === `${readScope} ${listScope} ${searchScope}`
        && form.get('client_id') === idpClientId && form.get('client_secret') === idpSecret;
      if (!receivedExpectedForms) {
        json(response, 400, { error: 'invalid_request' });
        return;
      }
      if (idpMode === 'redirect') {
        response.writeHead(307, { location: `${resourceIssuer}/redirect` }).end();
        return;
      }
      if (idpMode === 'step-up') {
        json(response, 400, { error: 'insufficient_user_authentication', error_description: idpSecret });
        return;
      }
      if (idpMode === 'oversize') {
        response.writeHead(200, { 'content-type': 'application/json' });
        response.write(' '.repeat(40_000));
        response.end(' '.repeat(40_000));
        return;
      }
      if (idpMode === 'malformed') {
        response.writeHead(200, { 'content-type': 'application/json' }).end('{');
        return;
      }
      if (idpMode === 'timed-out') {
        response.writeHead(200, { 'content-type': 'application/json' }).flushHeaders();
        return;
      }
      const now = Math.floor(Date.now() / 1000);
      const jti = randomUUID();
      issuedGrantIds.push(jti);
      issuedGrant = jwt(grantTyp, {
        iss: idpIssuer, sub: subject, aud: resourceIssuer, exp: now + 300, iat: now, jti,
        client_id: resourceClientId, resource, scope: `${readScope} ${listScope}`, ...grantClaimOverride,
      }, grantKey);
      json(response, 200, {
        access_token: issuedGrant, issued_token_type: jagType, token_type: 'N_A',
        expires_in: 300, scope: `${listScope} ${readScope}`,
        ...(idpMode === 'ambiguous' ? { error: idpSecret } : {}),
      });
    });
    resourceServer = createServer(tls, async (request, response) => {
      if (request.method === 'GET' && request.url === '/metadata') {
        json(response, 200, { ...metadata(resourceIssuer, bearerGrant), ...resourceMetadataOverride });
        return;
      }
      if (request.url === '/redirect') redirectCalls++;
      if (request.method !== 'POST' || request.url !== '/token') {
        json(response, 404, { error: 'invalid_request' });
        return;
      }
      resourceCalls++;
      const form = await readForm(request);
      const assertion = form.get('assertion');
      const [header, claims, signature] = (assertion ?? '').split('.');
      receivedExpectedForms &&= form.size === 5
        && request.headers.authorization === undefined
        && form.get('grant_type') === bearerGrant && assertion === issuedGrant
        && !!signature && verify('RSA-SHA256', Buffer.from(`${header}.${claims}`), publicKey,
          Buffer.from(signature, 'base64url'))
        && form.get('scope') === `${readScope} ${listScope}` && form.get('client_id') === resourceClientId
        && form.get('client_secret') === resourceSecret;
      if (!receivedExpectedForms) {
        json(response, 400, { error: 'invalid_grant' });
        return;
      }
      if (resourceError) {
        json(response, 400, { error: resourceError, error_description: issuedGrant });
        return;
      }
      json(response, 200, {
        access_token: downstreamToken, token_type: resourceMode === 'dpop' ? 'DPoP' : 'bearer',
        expires_in: resourceMode === 'expired' ? 0 : 60,
        scope: resourceMode === 'omitted' ? undefined : resourceMode === 'wider' ? searchScope
          : resourceMode === 'empty' ? '' : readScope,
        issued_token_type: resourceMode === 'wrong-type' ? jagType : undefined,
        refresh_token: randomBytes(32).toString('base64url'),
      });
    });
    [idpIssuer, resourceIssuer] = await Promise.all([listen(idp), listen(resourceServer)]);
  });

  afterAll(async () => {
    await Promise.all([idp, resourceServer].filter(Boolean).map(server => new Promise<void>(resolve => {
      server.close(() => resolve());
      server.closeAllConnections();
    })));
    if (previousCAs) setDefaultCACertificates(previousCAs);
  });

  function login(claims: Record<string, unknown> = {}, key = privateKey) {
    const now = Math.floor(Date.now() / 1000);
    idToken = jwt('JWT', { iss: idpIssuer, sub: subject, aud: idpClientId, iat: now, exp: now + 300, ...claims }, key);
  }

  beforeEach(() => {
    login();
    downstreamToken = randomBytes(32).toString('base64url');
    issuedGrantIds = [];
    idpCalls = resourceCalls = redirectCalls = sourceCalls = 0;
    receivedExpectedForms = true;
    idpMode = resourceMode = 'ok';
    resourceError = undefined;
    grantTyp = 'oauth-id-jag+jwt';
    grantKey = privateKey;
    idpMetadataOverride = resourceMetadataOverride = grantClaimOverride = {};
  });

  function options(): XaaClientOptions<string> {
    return {
      idp: {
        issuer: idpIssuer, metadataUrl: `${idpIssuer}/metadata`, tokenEndpoint: `${idpIssuer}/token`,
        jwksUri: `${idpIssuer}/jwks`, clientId: idpClientId, clientSecret: idpSecret,
      },
      resourceAuthorizationServer: {
        issuer: resourceIssuer, metadataUrl: `${resourceIssuer}/metadata`, tokenEndpoint: `${resourceIssuer}/token`,
        clientId: resourceClientId, clientSecret: resourceSecret,
      },
      resource,
      allowedScopes: [readScope, listScope, searchScope],
      getSubjectAssertion: async session => {
        sourceCalls++;
        return { issuer: idpIssuer, subject: session, idToken };
      },
    };
  }

  function acquire(client = new XaaClient(options())) {
    return client.acquire(subject, [readScope, listScope, searchScope]);
  }

  it('authenticates separately, binds each form to its role and returns the narrower Bearer credential', async () => {
    const client = new XaaClient(options());
    const result = await acquire(client);
    expect(result.access_token === downstreamToken).toBe(true);
    expect(result.token_type).toBe('Bearer');
    expect(result.scope).toBe(readScope);
    expect(result.expires_in).toBe(60);
    expect(Object.keys(result).sort()).toEqual(['access_token', 'expires_in', 'scope', 'token_type']);
    expect(getRawTokenResponse(result) === undefined).toBe(true);
    expect(receivedExpectedForms).toBe(true);

    login({ nonce: randomUUID() });
    await acquire(client);
    expect([sourceCalls, idpCalls, resourceCalls, new Set(issuedGrantIds).size]).toEqual([2, 2, 2, 2]);
  });

  it('refuses shared registrations and cross-origin metadata or token destinations', () => {
    const settings = options();
    expect(() => new XaaClient({ ...settings, resourceAuthorizationServer: { ...settings.resourceAuthorizationServer, clientSecret: idpSecret } }))
      .toThrow(XaaClientError);
    expect(() => new XaaClient({ ...settings, idp: { ...settings.idp, tokenEndpoint: settings.resourceAuthorizationServer.tokenEndpoint } }))
      .toThrow(XaaClientError);
    expect(() => new XaaClient({ ...settings, idp: { ...settings.idp, metadataUrl: settings.resourceAuthorizationServer.metadataUrl } }))
      .toThrow(XaaClientError);
  });

  it('snapshots operator pins and rejects a request outside the scope ceiling', async () => {
    const settings = options();
    const idpConfig = { ...settings.idp };
    const allowedScopes = [...settings.allowedScopes];
    const client = new XaaClient({ ...settings, idp: idpConfig, allowedScopes });
    idpConfig.tokenEndpoint = settings.resourceAuthorizationServer.tokenEndpoint;
    allowedScopes.push('other.read');
    await expectFailure(client.acquire(subject, ['other.read']), { code: 'invalid_scope' });
    expect([sourceCalls, idpCalls, resourceCalls]).toEqual([0, 0, 0]);
    await acquire(client);
    expect(receivedExpectedForms).toBe(true);
  });

  it.each(['IdP issuer', 'resource endpoint', 'IdP JWKS', 'resource client authentication'])('stops before credentials when %s metadata disagrees', async check => {
    if (check === 'IdP issuer') idpMetadataOverride = { issuer: resourceIssuer };
    if (check === 'resource endpoint') resourceMetadataOverride = { token_endpoint: `${resourceIssuer}/other` };
    if (check === 'IdP JWKS') idpMetadataOverride = { jwks_uri: `${idpIssuer}/other` };
    if (check === 'resource client authentication') {
      resourceMetadataOverride = { token_endpoint_auth_methods_supported: ['client_secret_basic'] };
    }
    await expectFailure(acquire(), { code: 'metadata_mismatch' });
    expect([sourceCalls, idpCalls, resourceCalls]).toEqual([0, 0, 0]);
  });

  it.each([
    ['issuer', () => ({ iss: resourceIssuer })],
    ['subject', () => ({ sub: 'other-session-user' })],
    ['audience', () => ({ aud: resourceClientId })],
    ['expiry', () => ({ exp: Math.floor(Date.now() / 1000) - 1 })],
  ] as const)('stops before IdP POST when the session ID token has a different %s', async (_check, claims) => {
    login(claims());
    await expectFailure(acquire(), { code: 'invalid_subject', stage: 'subject' });
    expect([idpCalls, resourceCalls]).toEqual([0, 0]);
  });

  it('requires the pinned signing key on both assertions', async () => {
    login({}, otherKey);
    await expectFailure(acquire(), { code: 'invalid_subject' });
    expect(idpCalls).toBe(0);
    login();
    grantKey = otherKey;
    await expectFailure(acquire(), { code: 'invalid_grant' });
    expect([idpCalls, resourceCalls]).toEqual([1, 0]);
  });

  it('sanitizes failures from the trusted session source', async () => {
    const baseOptions = options();
    const client = new XaaClient({
      ...baseOptions, getSubjectAssertion: async () => { throw new Error(idpSecret); },
    });
    await expectFailure(acquire(client), {
      stage: 'subject', code: 'invalid_subject', message: 'XAA subject: invalid_subject',
    });
    expect([idpCalls, resourceCalls]).toEqual([0, 0]);
  });

  it.each([
    ['issuer', () => ({ iss: resourceIssuer })],
    ['subject', () => ({ sub: 'other-session-user' })],
    ['audience', () => ({ aud: idpIssuer })],
    ['resource subject mapping', () => ({ aud_sub: 'other-resource-account' })],
    ['resource', () => ({ resource: 'https://api.example.test/archive' })],
    ['registration', () => ({ client_id: idpClientId })],
    ['expiry', () => ({ exp: Math.floor(Date.now() / 1000) - 1 })],
    ['sender binding', () => ({ cnf: { jkt: 'fixture-thumbprint' } })],
    ['scope', () => ({ scope: 'archive.read' })],
  ] as const)('stops before redemption when the signed grant has a different %s', async (_check, claims) => {
    grantClaimOverride = claims();
    await expectFailure(acquire(), { code: 'invalid_grant', stage: 'idp' });
    expect([idpCalls, resourceCalls]).toEqual([1, 0]);
  });

  it('refuses a grant with the wrong type', async () => {
    grantTyp = 'JWT';
    await expectFailure(acquire(), { code: 'invalid_grant', stage: 'idp' });
    expect(resourceCalls).toBe(0);
  });

  it('refuses redirects without forwarding credentials', async () => {
    idpMode = 'redirect';
    await expectFailure(acquire(), { code: 'request_failed', stage: 'idp' });
    expect([idpCalls, resourceCalls, redirectCalls]).toEqual([1, 0, 0]);
  });

  it.each(['oversize', 'malformed'] as const)('bounds and rejects a %s JSON response', async mode => {
    idpMode = mode;
    await expectFailure(acquire(), { code: 'invalid_response', stage: 'idp' });
    expect(resourceCalls).toBe(0);
  });

  it('times out a stalled token response and a stalled subject source without redeeming or retrying', async () => {
    idpMode = 'timed-out';
    const stalledSource = new XaaClient({
      ...options(), getSubjectAssertion: () => new Promise(() => undefined),
    });
    await Promise.all([
      expectFailure(acquire(), { code: 'invalid_response', stage: 'idp' }),
      expectFailure(acquire(stalledSource), { code: 'request_failed', stage: 'subject' }),
    ]);
    expect([idpCalls, resourceCalls]).toEqual([1, 0]);
  }, 15_000);

  it('refuses an ambiguous success with an OAuth error and strips unrecognized diagnostic values', async () => {
    idpMode = 'ambiguous';
    await expectFailure(acquire(), { stage: 'idp', code: 'oauth_error', oauthError: undefined });
    expect(resourceCalls).toBe(0);
  });

  it('surfaces step-up without private diagnostics and acquires again after a fresh login', async () => {
    const client = new XaaClient(options());
    idpMode = 'step-up';
    await expectFailure(acquire(client), {
      stage: 'idp', code: 'oauth_error', status: 400, oauthError: 'insufficient_user_authentication',
      message: 'XAA idp: oauth_error',
    });
    expect([sourceCalls, idpCalls, resourceCalls]).toEqual([1, 1, 0]);
    login({ nonce: randomUUID() });
    idpMode = 'ok';
    await acquire(client);
    expect([sourceCalls, idpCalls, resourceCalls]).toEqual([2, 2, 1]);
  });

  it.each(['access_denied', 'invalid_grant'] as const)(
    'preserves the downstream %s code without retrying or exposing provider diagnostics', async code => {
      resourceError = code;
      await expectFailure(acquire(), {
        stage: 'resource', code: 'oauth_error', status: 400, oauthError: code,
        message: 'XAA resource: oauth_error',
      });
      expect([idpCalls, resourceCalls]).toEqual([1, 1]);
    },
  );

  it.each(['wider', 'empty', 'omitted', 'dpop', 'expired', 'wrong-type'] as const)(
    'refuses a downstream credential with %s response fields', async mode => {
      resourceMode = mode;
      await expectFailure(acquire(), { stage: 'resource', code: 'invalid_response' });
      expect([idpCalls, resourceCalls]).toEqual([1, 1]);
    },
  );
});
