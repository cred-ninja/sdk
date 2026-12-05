import { afterEach, expect, it, vi } from 'vitest';
import request from 'supertest';
import Database from 'better-sqlite3';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createDpopProof } from '@credninja/sdk';
import { CredGuard } from '@credninja/guard';
import { createServer } from '../server.js';
import type { ServerConfig } from '../config.js';
import { actorTokenFor, delegateAs, exerciseAs, newAgent, type AgentIdentity, type App } from './token-helpers.js';

const admin = 'cred_admin_subject_permission_fixture';
const base = 'http://localhost:3456';
const scope = 'calendar.readonly';
const operation = { url: 'https://www.googleapis.com/calendar/v3/users/me/calendarList', method: 'GET' };
const adminHeader = { Authorization: `Bearer ${admin}` };
const directories: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of directories.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function fixtureConfig(overrides: Partial<ServerConfig> = {}): ServerConfig {
  const dir = mkdtempSync(join(tmpdir(), 'cred-subject-permissions-'));
  directories.push(dir);
  return {
    requireSubjectScopedPermissions: true,
    requireBoundAgentUser: true,
    port: 0,
    host: '127.0.0.1',
    vaultPassphrase: 'local-test-fixture',
    vaultStorage: 'sqlite',
    vaultPath: join(dir, 'vault.sqlite'),
    tofuStorage: 'file',
    tofuPath: join(dir, 'tofu.json'),
    adminToken: admin,
    agentRequestVerifier: (req) => {
      const token = req.headers.authorization;
      const userId = token === 'Bearer fixture-alice' ? 'alice'
        : token === 'Bearer fixture-bob' ? 'bob' : undefined;
      return userId
        ? { ok: true, principal: { type: 'custom', principalId: userId, userId } }
        : { ok: false, status: 401, error: 'fixture authentication required' };
    },
    providers: [{ slug: 'google', clientId: 'fixture', clientSecret: 'fixture', defaultScopes: [scope] }],
    redirectBaseUri: base,
    ...overrides,
  };
}

async function start(config: ServerConfig, options: { seed?: boolean } = {}) {
  const server = createServer(config);
  const { vault } = server;
  await vault.init();
  if (options.seed) {
    for (const userId of ['alice', 'bob']) {
      await vault.store({ provider: 'google', userId, accessToken: `fixture-${userId}`,
        expiresAt: new Date(Date.now() + 3600_000), scopes: [scope] });
    }
  }
  return server;
}

function grant(app: App, agent: AgentIdentity, subject?: string, fields: Record<string, unknown> = {}) {
  return request(app).post('/admin/permissions').set(adminHeader)
    .send({ agentId: agent.did, connectionId: 'google', allowedScopes: [scope], subject, ...fields });
}

function delegate(app: App, agent: AgentIdentity, userId: string, fields: Record<string, unknown> = {}) {
  return delegateAs(app, agent, { service: 'google', scopes: [scope], ...fields }, { bearer: `fixture-${userId}` });
}

it('keeps exact subject Permissions independent over the admin and delegation APIs', async () => {
  const config = fixtureConfig();
  const agent = await newAgent();
  const compat = await start({ ...config, requireSubjectScopedPermissions: false }, { seed: true });
  const legacy = await grant(compat.app, agent).expect(201);
  const alice = await grant(compat.app, agent, 'alice').expect(201);
  expect(alice.body.permission.subject).toBe('alice');
  await delegate(compat.app, agent, 'bob').expect(200);

  const { app } = await start(config);
  await grant(app, agent).expect(409);
  const getRow = (subject?: string) => request(app).get('/admin/permissions').set(adminHeader)
    .query({ agent_id: agent.did, connection_id: 'google', ...(subject ? { subject } : {}) });
  expect((await getRow().expect(200)).body.permission).toEqual(legacy.body.permission);
  expect((await getRow('alice').expect(200)).body.permission).toEqual(alice.body.permission);
  await getRow('bob').expect(404);
  await request(app).patch(`/admin/permissions/${alice.body.permission.id}`).set(adminHeader).send({ subject: 'bob' }).expect(400);
  await request(app).post('/api/v1/delegate').set('Authorization', 'Bearer fixture-alice')
    .send({ service: 'google', token_format: 'handle', agent_did: agent.did }).expect(401);
  expect((await delegate(app, agent, 'alice', { user_id: 'bob' }).expect(403)).body.error).toBe('user_id_mismatch');
  await delegate(app, agent, 'alice').expect(200);
  expect((await delegate(app, agent, 'bob').expect(403)).body.error).toBe('permission_required');
  const bob = await grant(app, agent, 'bob').expect(201);
  expect(bob.body.permission.id).not.toBe(alice.body.permission.id);
  await delegate(app, agent, 'bob').expect(200);
  await request(app).delete(`/admin/permissions/${alice.body.permission.id}`).set(adminHeader).expect(204);
  expect((await delegate(app, agent, 'alice').expect(403)).body.error).toBe('agent_access_revoked');
  await delegate(app, agent, 'bob').expect(200);
  await request(app).post(`/admin/permissions/${bob.body.permission.id}/restore`).set(adminHeader).send({ user_id: 'alice' }).expect(400);
  await grant(app, agent, 'bob').expect(201);
  expect((await delegate(app, agent, 'alice').expect(403)).body.error).toBe('agent_access_revoked');
  await grant(app, agent, 'alice').expect(201);
  await delegate(app, agent, 'alice').expect(200);
  await grant(app, agent, 'bob', { expiresAt: '2025-01-01T00:00:00Z' }).expect(201);
  expect((await delegate(app, agent, 'bob').expect(403)).body.error).toBe('permission_expired');
});

it('intersects a DID and its record ID within the subject, even when one exact row denies all scopes', async () => {
  const { app, vault } = await start(fixtureConfig(), { seed: true });
  const agent = await newAgent();
  const recordId = 'agt_subject_fixture';
  const now = new Date().toISOString();
  await vault.registerAgent({ id: recordId, name: 'fixture', did: agent.did, scopeCeiling: [],
    fingerprint: 'subject-fixture-key', status: 'active', createdBy: 'fixture', createdAt: now, updatedAt: now });
  await grant(app, agent, 'alice').expect(201);
  await grant(app, agent, 'bob').expect(201);
  await grant(app, agent, 'alice', { agentId: recordId, allowedScopes: [] }).expect(201);
  expect((await delegate(app, agent, 'alice').expect(403)).body.error).toBe('scope_escalation_denied');
  await delegate(app, agent, 'bob').expect(200);
});

it('projects only the exact subject scopes to Guard for an implicit scope request', async () => {
  const projected: string[][] = [];
  const guard = new CredGuard({ policies: [{ name: 'observe', evaluate: ({ requestedScopes }) => {
    projected.push(requestedScopes);
    return { decision: 'ALLOW', policy: 'observe' };
  } }] });
  const { app } = await start(fixtureConfig({ guard }), { seed: true });
  const agent = await newAgent();
  await grant(app, agent, 'alice').expect(201);
  await delegate(app, agent, 'alice', { scopes: undefined }).expect(200);
  await delegate(app, agent, 'bob', { scopes: undefined }).expect(403);
  expect(projected).toEqual([[scope], []]);
});

it('refuses old unscoped handles on cold restore and applies scoped narrowing to an issued handle', async () => {
  const config = fixtureConfig();
  const agent = await newAgent();
  const compat = await start({ ...config, requireSubjectScopedPermissions: false }, { seed: true });
  await grant(compat.app, agent).expect(201);
  const old = await delegate(compat.app, agent, 'alice').expect(200);
  const initial = await start(config);
  const row = (await grant(initial.app, agent, 'alice', { ttlOverride: 60 }).expect(201)).body.permission;
  const scoped = await delegate(initial.app, agent, 'alice').expect(200);
  expect(scoped.body.expires_in).toBeLessThanOrEqual(60);
  const reopened = await start(config);
  const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
  expect((await exerciseAs(reopened.app, agent, old.body.access_token, operation).expect(403)).body.error).toBe('scope_insufficient');
  await exerciseAs(reopened.app, agent, scoped.body.access_token, operation).expect(200);
  await request(initial.app).patch(`/admin/permissions/${row.id}`).set(adminHeader).send({ allowedScopes: [] }).expect(200);
  await exerciseAs(initial.app, agent, scoped.body.access_token, operation).expect(403);
  await exerciseAs(reopened.app, agent, scoped.body.access_token, operation).expect(403);
  expect(upstream).toHaveBeenCalledTimes(1);
  expect(new Headers(upstream.mock.calls[0]?.[1]?.headers).get('authorization')).toBe('Bearer fixture-alice');
});

it('scopes pending approval and redemption to their subject Permission', async () => {
  const { app } = await start(fixtureConfig(), { seed: true });
  const agent = await newAgent();
  const policy = { requiresApproval: true, approver: 'admin' };
  const alice = (await grant(app, agent, 'alice', policy).expect(201)).body.permission;
  await grant(app, agent, 'bob', policy).expect(201);
  const ask = (user: string) => request(app).post('/bc-authorize')
    .set('Authorization', `Bearer fixture-${user}`).set('DPoP', createDpopProof(agent, 'POST', `${base}/bc-authorize`))
    .send({ login_hint: user, service: 'google', agent_did: agent.did, scopes: [scope] });
  const askAlice = (await ask('alice').expect(200)).body.auth_req_id;
  const askBob = (await ask('bob').expect(200)).body.auth_req_id;
  await request(app).delete(`/admin/permissions/${alice.id}`).set(adminHeader).expect(204);
  await request(app).post(`/admin/approvals/${askBob}`).set(adminHeader).send({ decision: 'approve' }).expect(200);
  const poll = (user: string, id: string) => request(app).post('/api/v1/token')
    .set('Authorization', `Bearer fixture-${user}`).set('DPoP', createDpopProof(agent, 'POST', `${base}/api/v1/token`))
    .send({ grant_type: 'urn:openid:params:grant-type:ciba', auth_req_id: id });
  expect((await poll('alice', askAlice).expect(400)).body.error).toBe('access_denied');
  expect((await poll('alice', askBob).expect(403)).body.error).toBe('user_id_mismatch');
  await poll('bob', askBob).expect(200);
  const renewed = (await ask('bob').expect(200)).body.auth_req_id;
  await request(app).post(`/admin/approvals/${renewed}`).set(adminHeader).send({ decision: 'approve' }).expect(200);
  await grant(app, agent, 'bob', policy).expect(201);
  expect((await poll('bob', renewed).expect(400)).body.error).toBe('invalid_grant');
});

it('rechecks a scoped parent and child before redeeming a delegation grant', async () => {
  const { app } = await start(fixtureConfig({ requireExchangeDpop: true }), { seed: true });
  const parent = await newAgent();
  const child = await newAgent();
  const policy = { delegatable: true, maxDelegationDepth: 2 };
  await grant(app, parent, 'alice', policy).expect(201);
  await grant(app, child, 'alice', policy).expect(201);
  const root = (await delegate(app, parent, 'alice').expect(200)).body;
  const mint = () => request(app).post('/api/v1/subdelegate').set('Authorization', 'Bearer fixture-alice').send({
    parent_receipt: root.receipt, agent_did: child.did, service: 'google', exchange: 'grant',
    actor_token: actorTokenFor(parent, '/api/v1/subdelegate'),
  });
  const redeem = (subjectToken: string, withProof = true) => {
    const http = request(app).post('/api/v1/token').set('Authorization', 'Bearer fixture-alice');
    if (withProof) http.set('DPoP', createDpopProof(child, 'POST', `${base}/api/v1/token`));
    return http.send({ grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: subjectToken,
      subject_token_type: 'urn:credninja:params:oauth:token-type:delegation-grant',
      actor_token: actorTokenFor(child, '/api/v1/token'), actor_token_type: 'urn:ietf:params:oauth:token-type:jwt' });
  };
  const first = (await mint().expect(200)).body.delegation_grant;
  await redeem(first, false).expect(401);
  await redeem(first).expect(200);
  const next = (await mint().expect(200)).body.delegation_grant;
  await grant(app, parent, 'alice', policy).expect(201);
  expect((await redeem(next).expect(400)).body.error).toBe('invalid_grant');
  expect((await mint().expect(403)).body.error).toBe('permission_required');
});

it('migrates the pre-subject SQLite schema and keeps the legacy row on reopen', async () => {
  const config = fixtureConfig();
  const agent = await newAgent();
  const old = new Database(config.vaultPath);
  old.exec(`CREATE TABLE vault_permissions (
    id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, connection_id TEXT NOT NULL,
    allowed_scopes TEXT NOT NULL, rate_limit_max INTEGER, rate_limit_window_ms INTEGER,
    ttl_override INTEGER, requires_approval INTEGER NOT NULL, delegatable INTEGER NOT NULL,
    max_delegation_depth INTEGER NOT NULL, expires_at TEXT, created_at TEXT NOT NULL,
    created_by TEXT NOT NULL, UNIQUE(agent_id, connection_id)
  )`);
  const createdAt = '2025-01-01T00:00:00.000Z';
  old.prepare('INSERT INTO vault_permissions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
    .run('perm_legacy', agent.did, 'google', JSON.stringify([scope]), 4, 1000, 60, 2, 1, 2, null, createdAt, 'fixture');
  old.close();
  const { app } = await start(config);
  const alice = (await grant(app, agent, 'alice').expect(201)).body.permission;
  const reopened = await start(config);
  const legacy = await request(reopened.app).get('/admin/permissions').set(adminHeader)
    .query({ agent_id: agent.did, connection_id: 'google' }).expect(200);
  expect(legacy.body.permission).toMatchObject({ id: 'perm_legacy', rateLimit: { maxRequests: 4, windowMs: 1000 },
    ttlOverride: 60, requiresApproval: true, approver: 'admin', delegatable: true, maxDelegationDepth: 2, updatedAt: createdAt });
  expect(legacy.body.permission).not.toHaveProperty('subject');
  expect(await reopened.vault.getPermission(agent.did, 'google', 'alice')).toMatchObject({ id: alice.id, subject: 'alice' });
});

it('requires supported storage and a trusted user binding, with both legacy methods still registered', async () => {
  const config = fixtureConfig({ allowRawTokens: true });
  expect(() => createServer({ ...config, requireBoundAgentUser: false })).toThrow(/requireBoundAgentUser/);
  expect(() => createServer({ ...config, vaultStorage: 'file' })).toThrow(/requires SQLite/);
  const file = await start({ ...config, requireSubjectScopedPermissions: false, vaultStorage: 'file', vaultPath: `${config.vaultPath}.json` });
  await grant(file.app, await newAgent(), 'alice').expect(501);

  const { app } = await start(config, { seed: true });
  await request(app).get('/api/token/google').set('Authorization', 'Bearer fixture-alice').expect(403);
  await request(app).delete('/api/token/google').set('Authorization', 'Bearer fixture-alice').expect(204);
  await request(app).delete('/api/v1/connections/google').set('Authorization', 'Bearer fixture-bob').expect(204);
});
