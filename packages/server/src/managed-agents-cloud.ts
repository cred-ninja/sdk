import { errors, jwtVerify, SignJWT } from 'jose';
import { NOTION_BOT_PATH, NOTION_ORIGIN } from './capabilities.js';

export const MANAGED_AGENTS_CLOUD_PATH = '/exercise/managed-agents-cloud';
export const MANAGED_AGENTS_SESSION_HEADER = 'cred-managed-session-id';
export const MANAGED_AGENTS_CLOUD_OPERATION = 'notion.bot.get';
export const MANAGED_AGENTS_CLOUD_RESOURCE = `${NOTION_ORIGIN}${NOTION_BOT_PATH}`;
export const MANAGED_AGENTS_CLOUD_TTL_SECONDS = 120;
const prefix = 'cred_mac_';
const inertPrefix = 'cred_mac_pre_';
const purpose = 'managed-agents-cloud-exercise';
const inertPurpose = 'managed-agents-cloud-pre-session';
const type = 'cred-managed-agents-cloud+jwt';
const inertType = 'cred-managed-agents-cloud-pre-session+jwt';

export interface ManagedAgentsCloudConfig {
  /** Canonical public HTTPS origin of the Cred proxy, with no path or port. */
  proxyOrigin: string;
  /** A dedicated random signing key shared by replicas of this ingress. */
  signingKey: Uint8Array;
}

export interface ManagedAgentsCloudAuthority {
  permissionId: string;
  delegationId: string;
  agentId: string;
  subject: string;
  provider: 'notion';
  scopes: readonly string[];
  expectedSessionId: string;
  requireSessionCorrelation?: true;
}

interface BackingGrant {
  consentId: string;
  credentialHandle: string;
  jkt: string;
}

export function isManagedAgentsSessionId(value: unknown): value is string {
  return typeof value === 'string' && /^sesn_[A-Za-z0-9]{1,128}$/.test(value);
}

export function isManagedAgentsCloudBearer(header: string | undefined): boolean {
  return typeof header === 'string' && /^Bearer\s+cred_mac_/i.test(header);
}

export function isManagedAgentsCloudInertBearer(header: string): boolean {
  return /^Bearer +cred_mac_pre_/i.test(header);
}

export function createManagedAgentsCloudTokens(config: ManagedAgentsCloudConfig) {
  const proxy = URL.parse(config.proxyOrigin);
  if (!proxy || proxy.protocol !== 'https:' || proxy.origin !== config.proxyOrigin || proxy.port
    || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(proxy.hostname)
    || !(config.signingKey instanceof Uint8Array) || config.signingKey.byteLength < 32) {
    throw new Error('Invalid Managed Agents cloud ingress configuration');
  }
  const issuer = proxy.origin;
  const proxyUrl = `${issuer}${MANAGED_AGENTS_CLOUD_PATH}`;
  const key = Uint8Array.from(config.signingKey);

  async function mintInert(id: string) {
    const issuedAt = Math.floor(Date.now() / 1000);
    const expiresAt = issuedAt + 1;
    const token = await new SignJWT({ purpose: inertPurpose })
      .setProtectedHeader({ alg: 'HS256', typ: inertType }).setIssuer(issuer).setAudience(proxyUrl)
      .setIssuedAt(issuedAt).setExpirationTime(expiresAt).setJti(id).sign(key);
    return { accessToken: `${inertPrefix}${token}`, expiresAt: expiresAt * 1000 };
  }

  async function isAuthenticInert(header: string): Promise<boolean> {
    const token = /^Bearer (cred_mac_pre_[A-Za-z0-9_.-]+)$/i.exec(header)?.[1];
    if (!token || token.length > 8192) return false;
    let claims;
    try {
      const { payload } = await jwtVerify(token.slice(inertPrefix.length), key, {
        issuer, audience: proxyUrl, algorithms: ['HS256'], typ: inertType, requiredClaims: ['iat', 'exp', 'jti'],
      });
      claims = payload;
    } catch (error) {
      // A stale substituted value is still a pre-session refusal after expiry. No authority is granted here.
      if (!(error instanceof errors.JWTExpired)) return false;
      claims = error.payload;
    }
    const { aud, purpose: tokenPurpose, iat, exp, jti } = claims;
    return aud === proxyUrl && tokenPurpose === inertPurpose && typeof iat === 'number' && Number.isSafeInteger(iat)
      && iat <= Math.floor(Date.now() / 1000) && exp === iat + 1 && typeof jti === 'string';
  }

  async function mint(authority: ManagedAgentsCloudAuthority, backing: BackingGrant, id: string, issuedAt: number, expiresAt: number) {
    const token = await new SignJWT({
      ...authority, ...backing, purpose, operation: MANAGED_AGENTS_CLOUD_OPERATION, resource: MANAGED_AGENTS_CLOUD_RESOURCE,
    }).setProtectedHeader({ alg: 'HS256', typ: type }).setIssuer(issuer).setAudience(proxyUrl)
      .setIssuedAt(issuedAt).setExpirationTime(expiresAt).setJti(id).sign(key);
    if (token.length + prefix.length > 8192) throw new Error('Managed Agents cloud token is too large');
    return `${prefix}${token}`;
  }

  async function verify(header: string | undefined) {
    const token = /^Bearer (cred_mac_[A-Za-z0-9_.-]+)$/i.exec(header ?? '')?.[1];
    if (!token || token.length > 8192) return null;
    try {
      const { payload } = await jwtVerify(token.slice(prefix.length), key, {
        issuer, audience: proxyUrl, algorithms: ['HS256'], typ: type, requiredClaims: ['iat', 'exp', 'jti'],
      });
      const { iat, exp, jti, permissionId, delegationId, agentId, subject, provider, scopes,
        expectedSessionId, requireSessionCorrelation, consentId, credentialHandle, jkt } = payload;
      if (payload.aud !== proxyUrl || payload.purpose !== purpose || payload.operation !== MANAGED_AGENTS_CLOUD_OPERATION
        || payload.resource !== MANAGED_AGENTS_CLOUD_RESOURCE || provider !== 'notion'
        || typeof iat !== 'number' || !Number.isSafeInteger(iat) || iat > Math.floor(Date.now() / 1000)
        || typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp <= iat || exp - iat > MANAGED_AGENTS_CLOUD_TTL_SECONDS
        || typeof jti !== 'string' || !isManagedAgentsSessionId(expectedSessionId)
        || (requireSessionCorrelation !== undefined && requireSessionCorrelation !== true)
        || typeof permissionId !== 'string' || typeof delegationId !== 'string' || typeof agentId !== 'string'
        || typeof subject !== 'string' || typeof consentId !== 'string' || typeof credentialHandle !== 'string'
        || typeof jkt !== 'string' || !Array.isArray(scopes) || !scopes.every((scope: unknown) => typeof scope === 'string')) return null;
      return {
        token, jti, iat, exp,
        authority: { permissionId, delegationId, agentId, subject, provider, scopes, expectedSessionId,
          ...(requireSessionCorrelation && { requireSessionCorrelation }) } satisfies ManagedAgentsCloudAuthority,
        backing: { consentId, credentialHandle, jkt } satisfies BackingGrant,
      };
    } catch {
      return null;
    }
  }

  return { proxyUrl, mint, verify, mintInert, isAuthenticInert };
}
