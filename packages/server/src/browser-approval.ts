import { randomBytes, timingSafeEqual } from 'node:crypto';
import { generatePKCE } from '@credninja/oauth';
import { createRemoteJWKSet, customFetch, jwtVerify } from 'jose';
import { isCibaSigningAlgorithm, type ApprovalRequest, type CibaSigningAlgorithm } from './ciba.js';

export interface ApprovalBrowserIdentity {
  issuer: string;
  subject: string;
}

export interface ApprovalBrowserOidcConfig {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  clientId: string;
  clientSecret: string;
  idTokenSigningAlg?: CibaSigningAlgorithm;
  /** Return the one current local user ID, or null when there is no unique active mapping. */
  resolveAccount(identity: ApprovalBrowserIdentity): string | null | Promise<string | null>;
}

export const BROWSER_APPROVAL_CALLBACK = '/approve/oidc/callback';
const PROVIDER_TIMEOUT_MS = 10_000;
const IAT_SKEW_SECONDS = 30;
const MAX_LOGINS_PER_REQUEST = 8;
const APPROVAL_STATE = /^(ar_[A-Za-z0-9_-]{32})\.[A-Za-z0-9_-]{43}$/;

interface BrowserLogin {
  state: string;
  nonce: string;
  verifier: string;
  startedAt: number;
}

interface BrowserSession {
  id: string;
  csrf: string;
  identity: ApprovalBrowserIdentity;
  expiresAt: number;
}

class BrowserIdentityUnavailable extends Error {}

function providerUrl(value: string, field: string): URL {
  const url = URL.parse(value);
  const loopback = url && ['127.0.0.1', '[::1]'].includes(url.hostname);
  if (!url || (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))
    || url.username || url.password || url.href.includes('#')) {
    throw new Error(`Approval browser OIDC ${field} must be an HTTPS URL (HTTP is allowed on loopback)`);
  }
  return url;
}

function randomSecret(): string {
  return randomBytes(32).toString('base64url');
}

export function browserApprovalRequestId(state: unknown): string | undefined {
  return typeof state === 'string' ? APPROVAL_STATE.exec(state)?.[1] : undefined;
}

export function validBrowserApprovalCsrf(expected: string, supplied: unknown): boolean {
  if (typeof supplied !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(supplied)) return false;
  return timingSafeEqual(Buffer.from(expected), Buffer.from(supplied));
}

export function createBrowserApproval(provider: ApprovalBrowserOidcConfig, publicBase: string) {
  const base = URL.parse(publicBase);
  if (!base || base.protocol !== 'https:' || base.username || base.password || /[?#]/.test(base.href)) {
    throw new Error('Approval browser OIDC requires an HTTPS REDIRECT_BASE_URI');
  }
  const approvalBase = base.href.replace(/\/+$/, '');
  const redirectUri = `${approvalBase}${BROWSER_APPROVAL_CALLBACK}`;
  const authorizationEndpoint = providerUrl(provider.authorizationEndpoint, 'authorizationEndpoint');
  const tokenEndpoint = providerUrl(provider.tokenEndpoint, 'tokenEndpoint');
  const { issuer, clientId, clientSecret, resolveAccount } = provider;
  if (providerUrl(issuer, 'issuer').href.includes('?')) throw new Error('Approval browser OIDC issuer cannot contain a query');
  if (!clientId || !clientSecret || typeof resolveAccount !== 'function') {
    throw new Error('Approval browser OIDC requires client credentials and an account resolver');
  }
  const algorithm = provider.idTokenSigningAlg ?? 'RS256';
  if (!isCibaSigningAlgorithm(algorithm)) throw new Error('Invalid approval browser OIDC ID token signing algorithm');
  const formEncode = (value: string) => new URLSearchParams({ v: value }).toString().slice(2);
  const basic = Buffer.from(`${formEncode(clientId)}:${formEncode(clientSecret)}`).toString('base64');
  const keys = createRemoteJWKSet(providerUrl(provider.jwksUri, 'jwksUri'), {
    timeoutDuration: PROVIDER_TIMEOUT_MS,
    async [customFetch](url, init) {
      const response = await fetch(url, { ...init, redirect: 'error' }).catch(() => { throw new BrowserIdentityUnavailable(); });
      if (!response.ok) throw new BrowserIdentityUnavailable();
      return response;
    },
  });

  const logins = new WeakMap<ApprovalRequest, Map<string, BrowserLogin>>();
  const sessions = new WeakMap<ApprovalRequest, BrowserSession>();

  return {
    approvalUrl(authReqId: string) {
      return `${approvalBase}/approve/${encodeURIComponent(authReqId)}`;
    },

    begin(request: ApprovalRequest) {
      const cookie = randomSecret();
      const state = `${request.authReqId}.${randomSecret()}`;
      const nonce = randomSecret();
      const { verifier, challenge } = generatePKCE();
      const pending = logins.get(request) ?? new Map<string, BrowserLogin>();
      const oldest = pending.keys().next().value;
      if (pending.size >= MAX_LOGINS_PER_REQUEST && oldest !== undefined) pending.delete(oldest);
      pending.set(cookie, { state, nonce, verifier, startedAt: Date.now() });
      logins.set(request, pending);

      const url = new URL(authorizationEndpoint);
      for (const [name, value] of Object.entries({
        response_type: 'code', response_mode: 'query', scope: 'openid', client_id: clientId,
        redirect_uri: redirectUri, code_challenge: challenge, code_challenge_method: 'S256', state, nonce,
      })) url.searchParams.set(name, value);
      return { cookie, url: url.href };
    },

    takeLogin(request: ApprovalRequest, cookie: string, state: unknown): BrowserLogin | undefined {
      const pending = logins.get(request);
      const login = pending?.get(cookie);
      if (!login || login.state !== state) return undefined;
      pending?.delete(cookie);
      return login;
    },

    async exchange(login: BrowserLogin, code: unknown): Promise<
      | { kind: 'verified'; identity: ApprovalBrowserIdentity; expiresAt: number }
      | { kind: 'invalid' | 'unavailable' }
    > {
      if (typeof code !== 'string' || !code || code.length > 4096) return { kind: 'invalid' };
      let response: Response;
      try {
        response = await fetch(tokenEndpoint, {
          method: 'POST', redirect: 'error', signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
          headers: { Authorization: `Basic ${basic}`, 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: login.verifier }),
        });
      } catch {
        return { kind: 'unavailable' };
      }
      if (!response.ok) return { kind: response.status >= 500 ? 'unavailable' : 'invalid' };
      try {
        const token: unknown = await response.json();
        if (!token || typeof token !== 'object' || !('id_token' in token)
          || typeof token.id_token !== 'string' || token.id_token.length > 16_384) return { kind: 'invalid' };
        const { payload } = await jwtVerify(token.id_token, keys, {
          algorithms: [algorithm], issuer, audience: clientId, requiredClaims: ['sub', 'nonce', 'iat', 'exp'],
        });
        const audience = Array.isArray(payload.aud) && payload.aud.length === 1 ? payload.aud[0] : payload.aud;
        if (audience !== clientId || (payload.azp !== undefined && payload.azp !== clientId) || payload.nonce !== login.nonce
          || typeof payload.sub !== 'string' || !/^[\x20-\x7e]{1,255}$/.test(payload.sub) || !payload.sub.trim()
          || typeof payload.iat !== 'number' || !Number.isSafeInteger(payload.iat)
          || payload.iat < Math.floor(login.startedAt / 1000) - IAT_SKEW_SECONDS
          || payload.iat > Math.floor(Date.now() / 1000) + IAT_SKEW_SECONDS
          || typeof payload.exp !== 'number' || !Number.isSafeInteger(payload.exp) || payload.exp <= payload.iat) {
          return { kind: 'invalid' };
        }
        return { kind: 'verified', identity: { issuer, subject: payload.sub }, expiresAt: payload.exp * 1000 };
      } catch (err) {
        return { kind: err instanceof BrowserIdentityUnavailable ? 'unavailable' : 'invalid' };
      }
    },

    // Copy the identity so the deployment's resolver cannot change the session's claims.
    resolveAccount(identity: ApprovalBrowserIdentity) {
      return resolveAccount({ ...identity });
    },

    establish(request: ApprovalRequest, verified: { identity: ApprovalBrowserIdentity; expiresAt: number }): BrowserSession {
      const session = { id: randomSecret(), csrf: randomSecret(), identity: verified.identity,
        expiresAt: Math.min(request.expiresAt, verified.expiresAt) };
      sessions.set(request, session);
      return session;
    },

    session(request: ApprovalRequest, cookie: string, now = Date.now()): BrowserSession | undefined {
      const session = sessions.get(request);
      return session?.id === cookie && now < session.expiresAt ? session : undefined;
    },

    consume(request: ApprovalRequest, session: BrowserSession, now = Date.now()): boolean {
      if (sessions.get(request) !== session || now >= session.expiresAt) return false;
      return sessions.delete(request);
    },
  };
}
