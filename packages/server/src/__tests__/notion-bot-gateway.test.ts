import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer as httpServer, type OutgoingHttpHeaders, type RequestListener } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { inspect } from 'node:util';
import { CredGuard, urlAllowlistPolicy } from '@credninja/guard';
import { Cred, createDpopProof, generateAgentIdentity, type NotionBotParams } from '@credninja/sdk';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ServerConfig } from '../config.js';
import { createServer } from '../server.js';

const ACCESS = `notion_access_fixture_${randomUUID()}`;
const REFRESH = `notion_refresh_fixture_${randomUUID()}`;
const TOKEN = `cred_at_${randomBytes(32).toString('hex')}`;
const ADMIN_TOKEN = `cred_admin_${randomBytes(32).toString('hex')}`;
const PROVIDER_CLIENT_SECRET = `notion_client_fixture_${randomUUID()}`;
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

async function setup(options: { off?: boolean; guardUrl?: string; nonce?: boolean } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'cred-notion-bot-'));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  const received: { method?: string; path?: string; vaultAccess: boolean; version?: string | string[]; dpop?: string | string[] }[] = [];
  let botResult: RequestListener = (_req, res) => {
    res.setHeader('Authorization', `Bearer ${ACCESS}`);
    res.setHeader('X-Private-Header', REFRESH);
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ object: 'user', type: 'bot', id: BOT_ID, name: 'Private workspace', bot: { owner: { name: 'Alice' } } }));
  };
  const providerOrigin = await listen((req, res) => {
    received.push({ method: req.method, path: req.url, vaultAccess: req.headers.authorization === `Bearer ${ACCESS}`,
      version: req.headers['notion-version'], dpop: req.headers.dpop });
    botResult(req, res);
  });

  let active: ReturnType<typeof createServer>;
  const exercises: {
    authorization?: string;
    proof?: string | string[];
    status: number;
    responseHeaders: OutgoingHttpHeaders;
  }[] = [];
  const base = await listen((req, res) => {
    if (req.url === '/exercise') res.once('finish', () => {
      exercises.push({ authorization: req.headers.authorization, proof: req.headers.dpop,
        status: res.statusCode, responseHeaders: res.getHeaders() });
    });
    active.app(req, res);
  });
  const exerciseUrl = `${base}/exercise`;
  const gatewayConfig = { mode: 'dispatch', path: join(dir, 'admission.sqlite'), deploymentEpoch: 'notion-fixture',
    initialize: 'new', maxCallsPerSubject: 4, providerOrigin } satisfies NonNullable<ServerConfig['notionBotGateway']>;
  const config: ServerConfig = {
    host: '127.0.0.1', port: 0, redirectBaseUri: base,
    vaultStorage: 'sqlite', vaultPath: join(dir, 'vault.sqlite'), vaultPassphrase: 'local Notion gateway fixture',
    tofuStorage: 'file', tofuPath: join(dir, 'tofu.json'), adminToken: ADMIN_TOKEN,
    agentRequestVerifier: (req) => req.headers.authorization === `Bearer ${TOKEN}`
      ? { ok: true, principal: { type: 'fixture', userId: 'alice' } } : { ok: false },
    requireBoundAgentUser: true, requireSubjectScopedPermissions: true,
    guard: new CredGuard({ policies: [urlAllowlistPolicy({ allowedUrls: { notion: [options.guardUrl ?? BOT_URL] } })] }),
    providers: [{ slug: 'notion', clientId: 'fixture', clientSecret: PROVIDER_CLIENT_SECRET, defaultScopes: SCOPES }],
    ...(options.nonce ? { useDpopNonceMode: 'single-process' } : {}),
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
  const grant = await sdk.delegateHandle({ ...root, agentIdentity: agent, authorizationDetails: [BOT] });
  const { token } = grant;
  const sandbox = { baseUrl: base, token, agentIdentity: { did: agent.did, privateKey: agent.privateKey } };
  const getBot = (params: Partial<NotionBotParams> = {}) => Cred.getNotionBot({ ...sandbox, admissionId: randomUUID(), ...params });

  const proof = (body: unknown, delegationToken = token) => createDpopProof(agent, 'POST', exerciseUrl, delegationToken, body);
  async function send(body: unknown, dpop: string | null = proof(body), authorization = `DPoP ${token}`) {
    const response = await fetch(exerciseUrl, { method: 'POST', body: JSON.stringify(body),
      headers: { Authorization: authorization, 'Content-Type': 'application/json', ...(dpop ? { DPoP: dpop } : {}) } });
    return { status: response.status, body: await response.json(), headers: Object.fromEntries(response.headers) };
  }
  return { active, base, sdk, root, agent, token, grant, permission, received, exercises, getBot, send, proof, config, gatewayConfig,
    respondWith(listener: RequestListener) { botResult = listener; } };
}

describe('Notion bot gateway', () => {
  it('exercises and reuses a durable admission over HTTP with only the sandbox handle and signing key', async () => {
    const logs = (['log', 'info', 'debug', 'warn', 'error'] as const).map((level) => vi.spyOn(console, level));
    const f = await setup({ nonce: true });
    const record = await f.active.vault.getDelegation(f.grant.delegationId);
    const consentId = record?.grant?.consentId;
    assert(consentId);
    expect(await f.active.vault.getConsent(consentId)).toMatchObject({
      subject: 'alice', agentDid: f.agent.did, service: 'notion', source: 'permission', capabilities: [BOT],
    });

    const admissionId = randomUUID();
    const receipt = { admission_id: admissionId, state: 'finalized', provider_status: 200 };
    const reply = await f.getBot({ admissionId });
    expect(reply).toEqual({ ...receipt, bot: { id: BOT_ID } });
    const repeated = await f.getBot({ admissionId });
    const lookedUp = await f.getBot({ admissionId, lookup: true });
    expect(repeated).toEqual(receipt);
    expect(lookedUp).toEqual(receipt);
    expect(f.received).toEqual([{ method: 'GET', path: '/v1/users/me', vaultAccess: true, version: '2026-03-11', dpop: undefined }]);

    expect(f.exercises.map(({ status }) => status)).toEqual([401, 200, 401, 200, 401, 200]);
    expect(f.exercises.every(({ authorization, proof }) => authorization === `DPoP ${f.token}` && typeof proof === 'string')).toBe(true);
    expect(new Set(f.exercises.map(({ proof }) => proof)).size).toBe(6);
    expect(f.exercises[1]?.responseHeaders['cache-control']).toBe('no-store');
    const usedProof = f.exercises[1]?.proof;
    assert(typeof usedProof === 'string');
    const replay = await f.send({ operation: 'notion.bot.get', admission_id: admissionId }, usedProof);
    expect(replay).toMatchObject({ status: 401, body: { error: 'invalid_dpop_proof' } });
    expect(f.received).toHaveLength(1);

    const events = f.active.vault.queryAuditEvents({ limit: 100 });
    const stages = events.filter((event) => event.metadata?.operation === 'notion.bot.get').map((event) => event.metadata?.stage);
    expect(stages.sort()).toEqual(['admission_ready', 'authority_checked', 'provider_response']);
    const audit = await fetch(`${f.base}/admin/audit/verify`, { headers: { Authorization: `Bearer ${ADMIN_TOKEN}` } });
    expect(audit.status).toBe(200);
    const chain: unknown = await audit.json();
    expect(chain).toMatchObject({ ok: true, entries: events.length, unchained: 0, head: { seq: events.length } });

    const visible = inspect({
      reply, repeated, lookedUp, replay, chain, events,
      auditHeaders: Object.fromEntries(audit.headers),
      exerciseHeaders: f.exercises.map(({ responseHeaders }) => responseHeaders),
      logs: logs.map((log) => log.mock.calls),
    }, { depth: null, maxArrayLength: null, maxStringLength: null, breakLength: Infinity });
    const key = Buffer.from(f.agent.privateKey);
    const hidden = {
      access: ACCESS, refresh: REFRESH, providerClient: PROVIDER_CLIENT_SECRET, launcherBearer: TOKEN, adminBearer: ADMIN_TOKEN,
      handle: f.token, proof: usedProof, keyHex: key.toString('hex'), keyBase64: key.toString('base64'),
      keyBase64Url: key.toString('base64url'), keyBytes: [...key].join(', '),
      keyBuffer: Array.from(key, (byte) => byte.toString(16).padStart(2, '0')).join(' '), workspaceName: 'Private workspace',
    };
    for (const [secret, value] of Object.entries(hidden)) expect(visible.includes(value), secret).toBe(false);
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
    expect(redirected).toHaveLength(0);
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
    await expect(f.getBot({ token: scopeOnly.token, admissionId: body.admission_id }))
      .rejects.toMatchObject({ statusCode: 403, code: 'capability_denied' });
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
    await expect(f.getBot()).rejects.toMatchObject({ statusCode: 403, code: 'scope_insufficient' });
    expect(f.received).toHaveLength(0);
  });

  it('refuses an invalid or expired Delegation Token before any provider dispatch', async () => {
    const f = await setup();
    await expect(f.getBot({ token: 'invalid-fixture-token' })).rejects.toMatchObject({ statusCode: 401, code: 'invalid_token' });
    vi.spyOn(Date, 'now').mockReturnValue(f.grant.expiresAt.getTime() + 1_000);
    await expect(f.getBot()).rejects.toMatchObject({
      statusCode: 401, code: 'invalid_token', message: 'The Delegation Token is not valid (expired)',
    });
    expect(f.received).toHaveLength(0);
  });

  it('does not forward the sandbox request when the configured Cred origin redirects', async () => {
    const f = await setup();
    let forwarded = 0;
    const destination = await listen((_req, res) => { forwarded++; res.writeHead(204).end(); });
    const redirecting = await listen((req, res) => {
      req.resume();
      res.writeHead(307, { Location: `${destination}/exercise` }).end();
    });
    await expect(f.getBot({ baseUrl: redirecting })).rejects.toMatchObject({ statusCode: 307 });
    expect(forwarded).toBe(0);
    expect(f.received).toHaveLength(0);
  });
});
