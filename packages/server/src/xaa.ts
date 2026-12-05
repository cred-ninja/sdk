import { createHash, randomUUID } from 'node:crypto';
import { XaaClient, XaaClientError, type XaaClientOptions } from '@credninja/oauth';
import type { AuditEvent, CredVault } from '@credninja/vault';

export const XAA_SERVICE = 'xaa';

/** The application's authenticated session, scoped to one tenant and IdP. */
export interface XaaBrokerSession {
  readonly tenantId: string;
  readonly issuer: string;
  readonly subject: string;
  readonly sessionId: string;
  readonly expiresAt: Date;
}

export type XaaBrokerConfig = XaaClientOptions<XaaBrokerSession>;

const loopback = (url: URL) => url.protocol === 'https:'
  && (url.hostname === '127.0.0.1' || url.hostname === '[::1]');
const bearerToken = /^[A-Za-z0-9._~+\/-]+=*$/;
const digest = (values: readonly string[]) => createHash('sha256').update(JSON.stringify(values)).digest('hex');

export async function readXaaBrokerResponse(response: Response, bearer: string, maxBytes: number) {
  const { status, ok } = response;
  const contentType = status === 204 ? '' : 'application/json';
  let body: unknown = '';
  let responseBytes = 0;
  if (contentType) {
    const mediaType = response.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase();
    if (mediaType !== contentType) {
      void response.body?.cancel().catch(() => undefined);
      return null;
    }
    const reader = response.body?.getReader();
    if (!reader) return null;
    try {
      const chunks: Uint8Array[] = [];
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        responseBytes += value.byteLength;
        if (responseBytes > maxBytes) return null;
        chunks.push(value);
      }
      const raw = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, responseBytes));
      if (raw.includes(bearer)) return null;
      body = JSON.parse(raw);
    } catch {
      return null;
    } finally {
      void reader.cancel().catch(() => undefined);
    }
  }
  const payload = { status, ok, contentType, body };
  try {
    // Check the exact object to be returned, after JSON escape sequences have resolved.
    return JSON.stringify(payload).includes(bearer) ? null : { payload, responseBytes };
  } catch {
    return null;
  }
}

export function createXaaConnection(
  config: XaaBrokerConfig,
  vault: CredVault,
  audit: (event: AuditEvent) => void,
  revoke: (service: string, userId: string) => Promise<void>,
) {
  const { idp, resourceAuthorizationServer: ras, getSubjectAssertion } = config;
  const issuer = idp.issuer;
  const resource = new URL(config.resource);
  if (![new URL(issuer), new URL(ras.issuer), resource].every(loopback)
    || resource.href !== config.resource || resource.pathname !== '/documents'
    || resource.href !== `${resource.origin}/documents`) {
    throw new Error('XAA broker requires HTTPS loopback peers and an exact /documents resource');
  }
  const scopes = [...config.allowedScopes];
  const profileId = digest([
    issuer, idp.clientId, idp.metadataUrl, idp.tokenEndpoint, idp.jwksUri,
    ras.issuer, ras.clientId, ras.metadataUrl, ras.tokenEndpoint,
    resource.href, ...[...scopes].sort(),
  ]);
  const userIdPrefix = `xaa_${profileId}_`;
  if (typeof getSubjectAssertion !== 'function') throw new Error('XAA broker requires an application session source');
  const client = new XaaClient<XaaBrokerSession>({
    ...config,
    getSubjectAssertion: async (session, signal) => {
      const assertion = await getSubjectAssertion(session, signal);
      if (assertion.issuer !== session.issuer || assertion.subject !== session.subject) {
        throw new XaaClientError('subject', 'invalid_subject');
      }
      return assertion;
    },
  });

  function userIdFor(session: XaaBrokerSession): string {
    const { tenantId, subject, sessionId } = session;
    if (session.issuer !== issuer || ![tenantId, subject, sessionId]
      .every((value) => typeof value === 'string' && value.length > 0 && value.length <= 1024)) {
      throw new XaaClientError('subject', 'invalid_subject');
    }
    return userIdPrefix + digest([tenantId, subject, sessionId]);
  }

  async function load(userId: string) {
    if (!userId.startsWith(userIdPrefix) || !/^[0-9a-f]{64}$/.test(userId.slice(userIdPrefix.length))) return null;
    const entry = await vault.getStored({ provider: XAA_SERVICE, userId });
    if (!entry?.expiresAt || !(entry.expiresAt.getTime() > Date.now())) return null;
    // The connection version is sealed with the bearer in the existing vault.
    // A replacement cannot lend its bearer to a token issued for the old row.
    const separator = entry.accessToken.indexOf(' ');
    const handle = entry.accessToken.slice(0, separator);
    const bearer = entry.accessToken.slice(separator + 1);
    if (separator !== 35 || !/^ch_[0-9a-f]{32}$/.test(handle) || !bearerToken.test(bearer)) {
      throw new Error('Invalid XAA credential envelope');
    }
    return { handle, entry: { ...entry, accessToken: bearer, expiresAt: entry.expiresAt } };
  }

  const pending = new Map<string, Promise<unknown>>();
  async function serialize<T>(userId: string, operation: () => Promise<T>): Promise<T> {
    const prior = pending.get(userId);
    const current = prior ? prior.catch(() => undefined).then(operation) : operation();
    pending.set(userId, current);
    try {
      return await current;
    } finally {
      if (pending.get(userId) === current) pending.delete(userId);
    }
  }

  async function connect(session: XaaBrokerSession) {
    const userId = userIdFor(session);
    const deadline = session.expiresAt.getTime();
    const binding = { ...session, expiresAt: new Date(deadline) };
    return serialize(userId, async () => {
      if (!Number.isFinite(deadline)) throw new XaaClientError('subject', 'invalid_subject');
      const current = await load(userId);
      const shortened = current && current.entry.expiresAt.getTime() > deadline;
      if (shortened) {
        // Keep existing grants tied to this version within the shorter deadline, even if renewal fails.
        await vault.store({
          provider: XAA_SERVICE, userId, accessToken: `${current.handle} ${current.entry.accessToken}`,
          expiresAt: new Date(deadline), scopes: current.entry.scopes,
        });
      }
      if (deadline <= Date.now()) throw new XaaClientError('subject', 'invalid_subject');
      if (current && !shortened) {
        return { userId, expiresAt: current.entry.expiresAt, scopes: current.entry.scopes ?? [] };
      }
      const acquisitionStartedAt = Date.now();
      const acquired = await client.acquire(binding, scopes);
      if (!bearerToken.test(acquired.access_token)) {
        throw new XaaClientError('resource', 'invalid_response');
      }
      const expiresAt = new Date(Math.min(deadline, acquisitionStartedAt + acquired.expires_in * 1000));
      if (expiresAt.getTime() <= Date.now()) throw new XaaClientError('subject', 'invalid_subject');
      const effectiveScopes = acquired.scope.split(' ');
      const handle = 'ch_' + randomUUID().replaceAll('-', '');
      // Require an audit record before making the verified exchange available to the broker.
      audit({
        id: 'evt_' + randomUUID().replaceAll('-', ''),
        timestamp: new Date(),
        actor: { type: 'agent', id: 'server-agent' },
        action: 'create',
        resource: { type: 'connection', id: `${XAA_SERVICE}/${userId}` },
        outcome: 'success',
        scopesGranted: effectiveScopes,
        correlationId: randomUUID(),
        metadata: { credentialSource: 'xaa', stage: 'exchange_verified' },
      });
      await vault.store({
        provider: XAA_SERVICE, userId, accessToken: `${handle} ${acquired.access_token}`,
        expiresAt, scopes: effectiveScopes,
      });
      return { userId, expiresAt, scopes: effectiveScopes };
    });
  }

  function disconnectUser(userId: string): Promise<void> {
    return serialize(userId, () => revoke(XAA_SERVICE, userId));
  }

  return {
    resource: resource.href, scopes, load, disconnectUser,
    application: {
      userIdFor, connect,
      disconnect: (session: XaaBrokerSession) => disconnectUser(userIdFor(session)),
    },
  };
}
