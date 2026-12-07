import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import Anthropic from '@anthropic-ai/sdk';
import type { BetaManagedAgentsCredential } from '@anthropic-ai/sdk/resources/beta/vaults/credentials';
import type { NarrowAccessToken, NarrowAccessTokenIssuer } from '../types.js';

export const workspaceId = 'wrkspc_Fixture';
export const vaultId = 'vlt_Fixture';
export const resource = 'https://mcp.example.test/mcp';
export const provider = 'google';
export const subject = 'fixture-user';
export const approvedScope = 'calendar.read';
export const refreshSecret = 'fixture-upstream-refresh-only-in-cred';

type JsonObject = Record<string, unknown>;
type Credential = BetaManagedAgentsCredential & {
  auth: Extract<BetaManagedAgentsCredential['auth'], { type: 'mcp_oauth' }>;
};
type EnvironmentCredential = BetaManagedAgentsCredential & {
  auth: Extract<BetaManagedAgentsCredential['auth'], { type: 'environment_variable' }>;
};

function send(res: ServerResponse, status: number, body: unknown, headers?: Record<string, string>) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}

export async function readJson(req: IncomingMessage): Promise<JsonObject> {
  req.setEncoding('utf8');
  let text = '';
  for await (const chunk of req) text += chunk;
  return text ? JSON.parse(text) : {};
}

export function barrier() {
  let entered = () => {};
  let release = () => {};
  return {
    entered: new Promise<void>((resolve) => { entered = resolve; }),
    released: new Promise<void>((resolve) => { release = resolve; }),
    enter: () => entered(),
    release: () => release(),
  };
}

export async function startHttpFixture() {
  const issued = new Map<string, NarrowAccessToken>();
  const credentials = new Map<string, Credential>();
  const cloudCredentials = new Map<string, EnvironmentCredential>();
  const deposited = new Map<string, string>();
  const writes: Array<{ operation: 'create' | 'update' | 'archive' | 'session' | 'event' | 'archive-session' | 'delete-session';
    id: string; body: JsonObject }> = [];
  const logs: unknown[] = [];
  const requests: string[] = [];
  const settings = {
    issuer: 'allow' as 'allow' | 'deny' | 'overlong' | 'wrong-scope' | 'wrong-resource' | 'wrong-subject' | 'wrong-provider' | 'expired',
    create: 'normal' as 'normal' | 'conflict-after-create' | 'lost-after-create' | 'error',
    archiveFails: false,
    mcpExpiryResponse: (expiresAt: string) => expiresAt,
    ignoreCloudPolicy: false,
    cloudCollisionOnCreate: false,
    rejectCloudRotation: false,
    onSession: undefined as ((body: JsonObject) => Promise<void>) | undefined,
    exerciseTimeOffset: 0,
    uploadBarrier: undefined as ReturnType<typeof barrier> | undefined,
    mintBarrier: undefined as ReturnType<typeof barrier> | undefined,
  };

  function addCredential(id: string, url: string, metadata: Credential['metadata'] = {}, targetVault = vaultId): Credential {
    const created = {
      id, archived_at: null, auth: { type: 'mcp_oauth', mcp_server_url: url },
      metadata, type: 'vault_credential', vault_id: targetVault,
      created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
    } satisfies Credential;
    credentials.set(id, created);
    return created;
  }

  function addCloudCredential(id: string, auth: EnvironmentCredential['auth'], metadata: Credential['metadata'] = {}, targetVault = vaultId): EnvironmentCredential {
    const created = {
      id, auth, metadata, archived_at: null, type: 'vault_credential', vault_id: targetVault,
      created_at: new Date().toISOString(), updated_at: new Date().toISOString(),
    } satisfies EnvironmentCredential;
    cloudCredentials.set(id, created);
    return created;
  }

  async function serve(req: IncomingMessage, res: ServerResponse) {
    const url = new URL(req.url ?? '/', 'http://fixture.local');
    const body = await readJson(req);
    requests.push(`${req.method} ${url.pathname}`);
    if (url.pathname === '/issuer/mint') {
      if (settings.mintBarrier) {
        settings.mintBarrier.enter();
        await settings.mintBarrier.released;
      }
      if (req.headers.authorization !== `Bearer ${refreshSecret}` || body.provider !== provider
        || body.subject !== subject || body.resource !== resource || !Array.isArray(body.scopes)
        || body.scopes.length !== 1 || body.scopes[0] !== approvedScope || typeof body.expiresBy !== 'number'
        || body.expiresBy <= Date.now() || settings.issuer === 'deny') {
        return send(res, 403, { error: refreshSecret });
      }
      const accessToken = `fixture-access-${randomUUID()}`;
      const token = {
        accessToken, subject, provider, resource, scopes: [approvedScope],
        expiresAt: Math.min(Date.now() + 15_000, body.expiresBy),
      };
      issued.set(accessToken, token);
      return send(res, 200, {
        ...token,
        ...(settings.issuer === 'overlong' ? { expiresAt: body.expiresBy + 1 } : {}),
        ...(settings.issuer === 'wrong-scope' ? { scopes: [approvedScope, 'calendar.write'] } : {}),
        ...(settings.issuer === 'wrong-resource' ? { resource: 'https://other.example.test/mcp' } : {}),
        ...(settings.issuer === 'wrong-subject' ? { subject: 'other-subject' } : {}),
        ...(settings.issuer === 'wrong-provider' ? { provider: 'other-provider' } : {}),
        ...(settings.issuer === 'expired' ? { expiresAt: Date.now() - 1 } : {}),
      });
    }
    if (url.pathname === '/issuer/exercise') {
      const token = issued.get(req.headers.authorization?.slice('Bearer '.length) ?? '');
      return send(res, token && token.subject === body.subject && token.resource === body.resource
        && token.scopes.some((scope) => scope === body.scope) && Date.now() + settings.exerciseTimeOffset < token.expiresAt ? 200 : 403, {});
    }

    if (req.headers['anthropic-beta'] !== 'managed-agents-2026-04-01'
      || req.headers['anthropic-workspace-id'] !== workspaceId) return send(res, 400, { error: 'missing_beta_or_workspace' });
    if (url.pathname === '/v1/sessions' && req.method === 'POST') {
      writes.push({ operation: 'session', id: 'sesn_Fixture', body });
      await settings.onSession?.(body);
      return send(res, 200, { id: 'sesn_Fixture', metadata: { untrusted: refreshSecret } });
    }
    if (url.pathname === '/v1/sessions/sesn_Fixture/archive' && req.method === 'POST') {
      writes.push({ operation: 'archive-session', id: 'sesn_Fixture', body });
      return send(res, 200, { id: 'sesn_Fixture', archived_at: new Date().toISOString() });
    }
    if (url.pathname === '/v1/sessions/sesn_Fixture' && req.method === 'DELETE') {
      writes.push({ operation: 'delete-session', id: 'sesn_Fixture', body });
      return send(res, 200, { id: 'sesn_Fixture', type: 'session_deleted' });
    }
    if (url.pathname === '/v1/sessions/sesn_Fixture/events' && req.method === 'POST') {
      writes.push({ operation: 'event', id: 'sesn_Fixture', body });
      return send(res, 200, {});
    }

    const path = /^\/v1\/vaults\/([^/]+)\/credentials(?:\/([^/]+)(\/archive)?)?$/.exec(url.pathname);
    if (!path) return send(res, 404, { error: 'fixture_route_not_found' });
    const [, pathVault, id, archiveSuffix] = path;
    const inVault = [...credentials.values(), ...cloudCredentials.values()].filter((credential) => credential.vault_id === pathVault);
    if (req.method === 'GET' && !id) {
      const visible = inVault.filter((credential) => credential.archived_at === null || url.searchParams.get('include_archived') === 'true');
      const index = Number(url.searchParams.get('page') ?? 0);
      return send(res, 200, { data: visible.slice(index, index + 1), next_page: index + 1 < visible.length ? String(index + 1) : null });
    }
    if (req.method === 'GET' && id && !archiveSuffix) {
      const found = inVault.find((entry) => entry.id === id);
      return send(res, found ? 200 : 404, found ?? {});
    }
    if (req.method !== 'POST') return send(res, 405, {});
    if (archiveSuffix) {
      writes.push({ operation: 'archive', id, body });
      if (settings.archiveFails) return send(res, 500, { error: { message: refreshSecret } });
      const found = credentials.get(id) ?? cloudCredentials.get(id);
      if (!found || found.vault_id !== pathVault) return send(res, 404, {});
      found.archived_at ??= new Date().toISOString();
      deposited.delete(id);
      return send(res, 200, found);
    }
    if (settings.uploadBarrier) {
      settings.uploadBarrier.enter();
      await settings.uploadBarrier.released;
    }
    const { auth } = body;
    if (auth && typeof auth === 'object' && 'type' in auth && auth.type === 'environment_variable') {
      if (!('secret_value' in auth) || typeof auth.secret_value !== 'string' || !('networking' in auth)
        || !auth.networking || typeof auth.networking !== 'object' || !('type' in auth.networking)
        || auth.networking.type !== 'limited' || !('allowed_hosts' in auth.networking)
        || !Array.isArray(auth.networking.allowed_hosts) || !auth.networking.allowed_hosts.every((host: unknown) => typeof host === 'string')
        || !('injection_location' in auth) || !auth.injection_location || typeof auth.injection_location !== 'object') {
        return send(res, 400, { error: 'bad_auth_payload' });
      }
      const networking = { type: 'limited' as const, allowed_hosts: auth.networking.allowed_hosts };
      const { injection_location: injection } = auth;
      const header = 'header' in injection && typeof injection.header === 'boolean' ? injection.header : undefined;
      const injectBody = 'body' in injection && typeof injection.body === 'boolean' ? injection.body : undefined;
      if (id) {
        writes.push({ operation: 'update', id, body });
        const found = cloudCredentials.get(id);
        if (!found || found.archived_at !== null || found.vault_id !== pathVault || 'secret_name' in auth) return send(res, 404, {});
        deposited.set(id, auth.secret_value);
        if (settings.rejectCloudRotation) return send(res, 502, { error: 'fixture_lost_reply' });
        if (!settings.ignoreCloudPolicy) {
          found.auth.networking = networking;
          found.auth.injection_location = {
            header: header ?? found.auth.injection_location.header, body: injectBody ?? found.auth.injection_location.body,
          };
        }
        return send(res, 200, found, { 'request-id': 'req_FixtureRotation' });
      }
      const addedId = `vcrd_${randomUUID().replaceAll('-', '')}`;
      writes.push({ operation: 'create', id: addedId, body });
      if (!('secret_name' in auth) || typeof auth.secret_name !== 'string') return send(res, 400, {});
      const secretName = auth.secret_name;
      if (settings.cloudCollisionOnCreate) {
        addCloudCredential('vcrd_RacingForeign', { type: 'environment_variable', secret_name: secretName,
          networking, injection_location: { header: true, body: false } }, {}, pathVault);
        return send(res, 409, { error: 'duplicate_secret' });
      }
      if (inVault.some((entry) => entry.archived_at === null && entry.auth.type === 'environment_variable'
        && entry.auth.secret_name === secretName)) return send(res, 409, { error: 'duplicate_secret' });
      const metadata = typeof body.metadata === 'object' && body.metadata !== null
        ? Object.fromEntries(Object.entries(body.metadata).filter(([, value]) => typeof value === 'string')) : {};
      const created = addCloudCredential(addedId, {
        type: 'environment_variable', secret_name: secretName, networking,
        injection_location: { header: header ?? false, body: injectBody ?? false },
      }, metadata, pathVault);
      deposited.set(addedId, auth.secret_value);
      if (settings.create === 'lost-after-create') return send(res, 502, { error: 'fixture_lost_reply' });
      return send(res, 200, created);
    }
    if (!auth || typeof auth !== 'object' || !('access_token' in auth) || typeof auth.access_token !== 'string'
      || !('expires_at' in auth) || typeof auth.expires_at !== 'string' || 'refresh' in auth
      || !('type' in auth) || auth.type !== 'mcp_oauth') {
      return send(res, 400, { error: 'bad_auth_payload' });
    }
    const expiresAt = settings.mcpExpiryResponse(auth.expires_at);
    if (id) {
      writes.push({ operation: 'update', id, body });
      const found = credentials.get(id);
      if (!found || found.archived_at !== null || found.vault_id !== pathVault) return send(res, 404, {});
      deposited.set(id, auth.access_token);
      found.auth.expires_at = expiresAt;
      return send(res, 200, found);
    }
    const addedId = `vcrd_${randomUUID().replaceAll('-', '')}`;
    writes.push({ operation: 'create', id: addedId, body });
    if (settings.create === 'error') return send(res, 500, { error: { message: auth.access_token + refreshSecret } });
    if (!('mcp_server_url' in auth) || typeof auth.mcp_server_url !== 'string') return send(res, 400, {});
    if (inVault.some((credential) => credential.archived_at === null && credential.auth.type === 'mcp_oauth'
      && credential.auth.mcp_server_url === auth.mcp_server_url)) {
      return send(res, 409, { error: { message: refreshSecret } });
    }
    const metadata = typeof body.metadata === 'object' && body.metadata !== null
      ? Object.fromEntries(Object.entries(body.metadata).filter(([, value]) => typeof value === 'string'))
      : {};
    const created = addCredential(addedId, auth.mcp_server_url, metadata, pathVault);
    created.auth.expires_at = expiresAt;
    deposited.set(addedId, auth.access_token);
    if (settings.create === 'conflict-after-create') return send(res, 409, { error: { message: refreshSecret } });
    if (settings.create === 'lost-after-create') return send(res, 502, { error: { message: refreshSecret } });
    return send(res, 200, created);
  }

  const server = createServer((req, res) => {
    void serve(req, res).catch(() => send(res, 500, { error: 'fixture_handler_failed' }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('fixture_address_missing');
  const baseURL = `http://127.0.0.1:${address.port}`;
  const log = (...args: unknown[]) => logs.push(args);
  const anthropic = new Anthropic({
    baseURL, apiKey: 'fixture-anthropic-key', maxRetries: 2, logLevel: 'debug',
    logger: { debug: log, info: log, warn: log, error: log },
  });
  const issuer: NarrowAccessTokenIssuer = {
    async mint(request) {
      const response = await fetch(`${baseURL}/issuer/mint`, {
        method: 'POST', headers: { authorization: `Bearer ${refreshSecret}`, 'content-type': 'application/json' },
        body: JSON.stringify(request), redirect: 'error',
      });
      if (!response.ok) throw new Error(await response.text());
      return response.json();
    },
  };
  return {
    anthropic, issuer, logs, settings, credentials, writes, requests, issued, addCredential, addCloudCredential, cloudCredentials,
    cloudSecret(id: string) { return deposited.get(id); },
    exercise(id: string, overrides: JsonObject = {}) {
      return fetch(`${baseURL}/issuer/exercise`, {
        method: 'POST', headers: { authorization: `Bearer ${deposited.get(id)}`, 'content-type': 'application/json' },
        body: JSON.stringify({ scope: approvedScope, subject, resource, ...overrides }),
      });
    },
    async close() {
      settings.uploadBarrier?.release();
      settings.mintBarrier?.release();
      const closed = once(server, 'close');
      server.close();
      server.closeAllConnections();
      await closed;
    },
  };
}
