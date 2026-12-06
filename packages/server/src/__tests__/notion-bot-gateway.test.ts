import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer as httpServer, type RequestListener } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CredGuard, urlAllowlistPolicy } from '@credninja/guard';
import { Cred, createDpopProof, generateAgentIdentity } from '@credninja/sdk';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ServerConfig } from '../config.js';
import { createServer } from '../server.js';

const ACCESS = `notion_access_fixture_${randomUUID()}`;
const REFRESH = `notion_refresh_fixture_${randomUUID()}`;
const TOKEN = `cred_at_${randomBytes(32).toString('hex')}`;
const BOT_ID = '29e5939c-f60b-40a5-b8ca-e53f5a2c444f';
const BOT_URL = 'https://api.notion.com/v1/users/me';
const SCOPES = ['notion.read'];
const BOT = { type: 'cred_delegation' as const, provider: 'notion', operations: ['notion.bot.get'] };
const botBody = () => ({ operation: 'notion.bot.get', admission_id: randomUUID() });
const cleanups: (() => void | Promise<void>)[] = [];

afterEach(async () => {
  for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
  vi.restoreAllMocks();
});

async function listen(listener: RequestListener) {
  const server = httpServer(listener);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert(address && typeof address === 'object');
  cleanups.push(() => new Promise<void>((resolve) => server.close(() => resolve())));
  return `http://127.0.0.1:${address.port}`;
}

async function setup(options: { off?: boolean; guardUrl?: string } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'cred-notion-bot-'));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  const received: { method?: string; path?: string; authorization?: string; version?: string | string[]; dpop?: string | string[] }[] = [];
  let botResult: RequestListener = (_req, res) => {
    res.setHeader('Authorization', `Bearer ${ACCESS}`);
    res.setHeader('X-Private-Header', REFRESH);
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ object: 'user', type: 'bot', id: BOT_ID, name: 'Private workspace', bot: { owner: { name: 'Alice' } } }));
  };
  const providerOrigin = await listen((req, res) => {
    received.push({ method: req.method, path: req.url, authorization: req.headers.authorization,
      version: req.headers['notion-version'], dpop: req.headers.dpop });
    botResult(req, res);
  });

  let active: ReturnType<typeof createServer>;
  const base = await listen((req, res) => active.app(req, res));
  const exerciseUrl = `${base}/exercise`;
  const gatewayConfig = { mode: 'dispatch', path: join(dir, 'admission.sqlite'), deploymentEpoch: 'notion-fixture',
    initialize: 'new', maxCallsPerSubject: 4, providerOrigin } satisfies NonNullable<ServerConfig['notionBotGateway']>;
  const config: ServerConfig = {
    host: '127.0.0.1', port: 0, redirectBaseUri: base,
    vaultStorage: 'sqlite', vaultPath: join(dir, 'vault.sqlite'), vaultPassphrase: 'local Notion gateway fixture',
    tofuStorage: 'file', tofuPath: join(dir, 'tofu.json'), adminToken: `cred_admin_${randomBytes(32).toString('hex')}`,
    agentRequestVerifier: (req) => req.headers.authorization === `Bearer ${TOKEN}`
      ? { ok: true, principal: { type: 'fixture', userId: 'alice' } } : { ok: false },
    requireBoundAgentUser: true, requireSubjectScopedPermissions: true,
    guard: new CredGuard({ policies: [urlAllowlistPolicy({ allowedUrls: { notion: [options.guardUrl ?? BOT_URL] } })] }),
    providers: [{ slug: 'notion', clientId: 'fixture', clientSecret: 'fixture', defaultScopes: SCOPES }],
  };
  active = createServer({ ...config, ...(options.off ? {} : { notionBotGateway: gatewayConfig }) });
  cleanups.push(() => active.closeNotionBotGateway?.());
  await active.vault.init();
  await active.vault.store({ provider: 'notion', userId: 'alice', accessToken: ACCESS, refreshToken: REFRESH, scopes: SCOPES });
  const agent = await generateAgentIdentity();
  const permission = await active.vault.createPermission({ subject: 'alice', agentId: agent.did, connectionId: 'notion',
    allowedScopes: SCOPES, requiresApproval: false, delegatable: false, maxDelegationDepth: 1, createdBy: 'fixture' });
  const sdk = new Cred({ baseUrl: base, agentToken: TOKEN });
  const root = { service: 'notion', userId: 'alice', appClientId: 'fixture', scopes: SCOPES };
  const { token } = await sdk.delegateHandle({ ...root, agentIdentity: agent, authorizationDetails: [BOT] });

  const proof = (body: unknown, delegationToken = token) => createDpopProof(agent, 'POST', exerciseUrl, delegationToken, body);
  async function send(body: unknown, dpop: string | null = proof(body), authorization = `DPoP ${token}`) {
    const response = await fetch(exerciseUrl, { method: 'POST', body: JSON.stringify(body),
      headers: { Authorization: authorization, 'Content-Type': 'application/json', ...(dpop ? { DPoP: dpop } : {}) } });
    return { status: response.status, body: await response.json(), headers: Object.fromEntries(response.headers) };
  }
  return { active, base, sdk, root, agent, token, permission, received, send, proof, config, gatewayConfig,
    respondWith(listener: RequestListener) { botResult = listener; } };
}

describe('Notion bot gateway', () => {
  it('injects the vault access token once and returns only a bounded projection and durable receipt', async () => {
    const logs = [vi.spyOn(console, 'error'), vi.spyOn(console, 'warn')];
    const f = await setup();
    const body = botBody();
    const proof = f.proof(body);
    const reply = await f.send(body, proof);
    expect(reply).toMatchObject({ status: 200, headers: { 'cache-control': 'no-store' }, body: {
      admission_id: body.admission_id, state: 'finalized', provider_status: 200, bot: { id: BOT_ID },
    } });
    expect(Object.keys(reply.body).sort()).toEqual(['admission_id', 'bot', 'provider_status', 'state']);
    expect((await f.send(body, proof)).status).toBe(401);
    const repeated = await f.send(body);
    const lookedUp = await f.send({ ...body, lookup: true });
    const receipt = { admission_id: body.admission_id, state: 'finalized', provider_status: 200 };
    expect(repeated.body).toEqual(receipt);
    expect(lookedUp.body).toEqual(receipt);
    expect(f.received).toEqual([{ method: 'GET', path: '/v1/users/me', authorization: `Bearer ${ACCESS}`,
      version: '2026-03-11', dpop: undefined }]);

    const events = f.active.vault.queryAuditEvents({ limit: 100 });
    const stages = events.filter((event) => event.metadata?.operation === 'notion.bot.get').map((event) => event.metadata?.stage);
    expect(new Set(stages)).toEqual(new Set(['authority_checked', 'admission_ready', 'provider_response']));
    expect(f.active.vault.verifyAuditChain()).toMatchObject({ ok: true, unchained: 0 });
    const visible = JSON.stringify([reply, repeated, lookedUp, events, logs.map((log) => log.mock.calls)]);
    for (const hidden of [ACCESS, REFRESH, 'Private workspace']) expect(visible).not.toContain(hidden);
  });

  it('rejects caller-selected targets and does not follow an upstream redirect', async () => {
    const f = await setup();
    const redirected: (string | undefined)[] = [];
    const otherOrigin = await listen((req, res) => { redirected.push(req.headers.authorization); res.writeHead(204).end(); });
    const body = botBody();
    for (const extra of [{ url: `${otherOrigin}/v1/users/me` }, { method: 'POST' }, { parameters: { path: '/v1/users' } }]) {
      expect((await f.send({ ...body, ...extra })).status).toBe(400);
    }
    expect(f.received).toHaveLength(0);
    expect(() => createServer({ ...f.config, notionBotGateway: { ...f.gatewayConfig, providerOrigin: 'https://api.github.com' } }))
      .toThrow('Invalid Notion bot gateway provider origin');
    f.respondWith((_req, res) => res.writeHead(302, { Location: `${otherOrigin}/stolen?token=${ACCESS}` }).end());
    const reply = await f.send(body);
    expect(reply.body).toEqual({ admission_id: body.admission_id, state: 'finalized', provider_status: 302 });
    expect(reply.headers.location).toBeUndefined();
    expect(redirected).toEqual([]);
    expect(f.received).toHaveLength(1);

    // The named capability has no path through the legacy broker.
    const legacy = { url: BOT_URL, method: 'GET' };
    const outbound = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('Unexpected provider fetch'));
    const refused = await request(f.active.app).post('/api/v1/use').set('Authorization', `DPoP ${f.token}`)
      .set('DPoP', createDpopProof(f.agent, 'POST', `${f.base}/api/v1/use`, f.token, legacy)).send(legacy).expect(403);
    expect(refused.body.error).toBe('capability_denied');
    expect(outbound).not.toHaveBeenCalled();
  });

  it('refuses reflected credentials, invalid bot identifiers and oversized provider bodies', async () => {
    const f = await setup();
    const bot = { object: 'user', type: 'bot', id: BOT_ID };
    for (const payload of [{ ...bot, extra: { [ACCESS]: REFRESH } }, { ...bot, id: 'bad identifier' }, { ...bot, extra: 'x'.repeat(34_000) }]) {
      f.respondWith((_req, res) => res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(payload)));
      const body = botBody();
      const reply = await f.send(body);
      expect(reply.body).toEqual({ admission_id: body.admission_id, state: 'unresolved' });
      expect(JSON.stringify(reply)).not.toContain(ACCESS);
      expect(JSON.stringify(reply)).not.toContain(REFRESH);
    }
    expect(f.received).toHaveLength(3);
  });

  it('requires enrollment, a body-bound DPoP proof and the exact named capability', async () => {
    const off = await setup({ off: true });
    expect(await off.send(botBody())).toMatchObject({ status: 404, body: { error: 'gateway_not_enrolled' } });
    expect(off.received).toHaveLength(0);

    const f = await setup();
    const body = botBody();
    expect((await f.send(body, null)).status).toBe(401);
    expect((await f.send(body, f.proof(botBody()))).status).toBe(401);
    expect((await f.send(body, f.proof(body), `Bearer ${f.token}`)).status).toBe(401);
    const scopeOnly = await f.sdk.delegateHandle({ ...f.root, agentIdentity: f.agent });
    expect(await f.send(body, f.proof(body, scopeOnly.token), `DPoP ${scopeOnly.token}`))
      .toMatchObject({ status: 403, body: { error: 'capability_denied' } });
    expect(f.received).toHaveLength(0);
  });

  it('enforces the Guard destination rule and current Permission scopes before dispatch', async () => {
    const blocked = await setup({ guardUrl: 'https://api.notion.com/v1/pages' });
    expect(await blocked.send(botBody())).toMatchObject({ status: 403, body: { policy: 'url-allowlist' } });
    expect(blocked.received).toHaveLength(0);

    const f = await setup();
    await expect(f.sdk.delegateHandle({ ...f.root, agentIdentity: await generateAgentIdentity(), authorizationDetails: [BOT] }))
      .rejects.toMatchObject({ code: 'permission_required' });
    await f.active.vault.updatePermission(f.permission.id, { allowedScopes: ['update_content'] });
    expect(await f.send(botBody())).toMatchObject({ status: 403, body: { error: 'scope_insufficient' } });
    expect(f.received).toHaveLength(0);
  });
});
