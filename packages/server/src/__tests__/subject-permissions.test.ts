import { afterEach, expect, it, vi } from 'vitest';
import request from 'supertest';
import Database from 'better-sqlite3';
import { generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { decodeJwt } from 'jose';
import { Cred, createDpopProof } from '@credninja/sdk';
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
  vi.useRealTimers();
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

function requestChild(app: App, parent: AgentIdentity, child: AgentIdentity, receipt: string, exchange?: 'grant') {
  return request(app).post('/api/v1/subdelegate').set('Authorization', 'Bearer fixture-alice').send({
    parent_receipt: receipt, agent_did: child.did, service: 'google', exchange,
    actor_token: actorTokenFor(parent, '/api/v1/subdelegate'),
  });
}

function redeemGrant(app: App, recipient: AgentIdentity, subjectToken: string, withProof = true) {
  const http = request(app).post('/api/v1/token').set('Authorization', 'Bearer fixture-alice');
  if (withProof) http.set('DPoP', createDpopProof(recipient, 'POST', `${base}/api/v1/token`));
  return http.send({
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', subject_token: subjectToken,
    subject_token_type: 'urn:credninja:params:oauth:token-type:delegation-grant',
    actor_token: actorTokenFor(recipient, '/api/v1/token'), actor_token_type: 'urn:ietf:params:oauth:token-type:jwt',
  });
}

it('caps strict children and exchanged tokens at the recorded parent lifetime', async () => {
  const now = Math.floor(Date.now() / 1000) * 1000;
  vi.useFakeTimers({ toFake: ['Date'], now });
  const { app, vault } = await start(fixtureConfig({ requireExchangeDpop: true, delegationGrantTtlSeconds: 300 }));
  const parent = await newAgent();
  const child = await newAgent();
  const policy = { delegatable: true, maxDelegationDepth: 2, ttlOverride: 600 };
  await grant(app, parent, 'alice', policy).expect(201);
  await grant(app, child, 'alice', policy).expect(201);
  await vault.store({ provider: 'google', userId: 'alice', accessToken: 'fixture-short',
    expiresAt: new Date(now + 120_000), scopes: [scope] });
  const { body: root } = await delegate(app, parent, 'alice').expect(200);
  const deadline = now / 1000 + 120;
  expect((await vault.getDelegation(root.delegation_id))?.expiresAt).toBe(new Date(deadline * 1000).toISOString());
  await vault.store({ provider: 'google', userId: 'alice', accessToken: 'fixture-long',
    expiresAt: new Date(now + 600_000), scopes: [scope] });

  const { body: direct } = await requestChild(app, parent, child, root.receipt).expect(200);
  expect(decodeJwt(direct.receipt).exp).toBe(deadline);
  expect(decodeJwt(direct.access_token).exp).toBe(deadline);
  expect((await vault.getDelegation(direct.delegation_id))?.expiresAt).toBe(new Date(deadline * 1000).toISOString());
  const { body: pending } = await requestChild(app, parent, child, root.receipt, 'grant').expect(200);
  expect(pending.expires_in).toBe(120);
  const { body: exchanged } = await redeemGrant(app, child, pending.delegation_grant).expect(200);
  expect(decodeJwt(exchanged.access_token).exp).toBe(deadline);
});

async function registerAgentRecord(vault: Awaited<ReturnType<typeof start>>['vault'], agent: AgentIdentity, id: string) {
  const now = new Date().toISOString();
  await vault.registerAgent({ id, name: 'fixture', did: agent.did, scopeCeiling: [],
    fingerprint: `${id}-key`, status: 'active', createdBy: 'fixture', createdAt: now, updatedAt: now });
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
  await registerAgentRecord(vault, agent, recordId);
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

it('resolves the authenticated subject before Guard on the ordinary credential routes', async () => {
  const evaluated: string[] = [];
  const guard = new CredGuard({ policies: [{ name: 'observe', evaluate: ({ provider }) => {
    evaluated.push(provider);
    return { decision: 'ALLOW', policy: 'observe' };
  } }] });
  const { app } = await start(fixtureConfig({ guard, allowRawTokens: true,
    agentRequestVerifier: (req) => {
      if (req.headers.authorization === 'Bearer unbound') {
        return { ok: true, principal: { type: 'custom', principalId: 'fixture-unbound' } };
      }
      if (req.headers.authorization === 'Bearer fixture-alice') {
        return { ok: true, principal: { type: 'custom', principalId: 'alice', userId: 'alice' } };
      }
      return { ok: false, status: 401, error: 'fixture authentication required' };
    },
  }), { seed: true });
  const parent = await newAgent();
  const child = await newAgent();
  const policy = { delegatable: true, maxDelegationDepth: 2 };
  await grant(app, parent, 'alice', policy).expect(201);
  await grant(app, child, 'alice', policy).expect(201);
  const root = (await delegate(app, parent, 'alice').expect(200)).body;
  expect(evaluated.splice(0)).toEqual(['google']);

  const raw = (token: string, userId?: string) => request(app).get('/api/token/google')
    .set('Authorization', `Bearer ${token}`).query(userId ? { user_id: userId } : {});
  const childRequest = (token: string, userId?: string) => request(app).post('/api/v1/subdelegate')
    .set('Authorization', `Bearer ${token}`).send({ service: 'google', parent_receipt: root.receipt,
      agent_did: child.did, scopes: [scope], user_id: userId, actor_token: actorTokenFor(parent, '/api/v1/subdelegate') });
  const ask = (token: string, loginHint: string) => request(app).post('/bc-authorize')
    .set('Authorization', `Bearer ${token}`).set('DPoP', createDpopProof(child, 'POST', `${base}/bc-authorize`))
    .send({ login_hint: loginHint, service: 'google', agent_did: child.did, scopes: [scope] });

  await raw('invalid').expect(401);
  expect((await raw('unbound', 'alice').expect(403)).body.error).toBe('agent_user_binding_required');
  expect((await delegate(app, parent, 'alice', { user_id: 'bob' }).expect(403)).body.error).toBe('user_id_mismatch');
  expect((await childRequest('unbound', 'alice').expect(403)).body.error).toBe('agent_user_binding_required');
  expect((await ask('fixture-alice', 'bob').expect(403)).body.error).toBe('user_id_mismatch');
  await ask('fixture-alice', '').expect(400);
  await request(app).post('/api/v1/delegate').set('Authorization', 'Bearer unbound')
    .send({ connection_id: 'fixture-link', service: 'google' }).expect(400);
  expect(evaluated).toEqual([]);

  await raw('fixture-alice').expect(403);
  await childRequest('fixture-alice').expect(200);
  await grant(app, child, 'alice', { requiresApproval: true, approver: 'admin' }).expect(201);
  await ask('fixture-alice', 'alice').expect(200);
  expect(evaluated).toEqual(['google', 'google', 'google']);
});

it('refuses old unscoped handles on cold restore and applies scoped narrowing to an issued handle', async () => {
  const config = fixtureConfig();
  const agent = await newAgent();
  const recipient = await newAgent();
  const compatConfig = { ...config, requireSubjectScopedPermissions: undefined };
  const compat = await start(compatConfig, { seed: true });
  await grant(compat.app, agent, undefined, { delegatable: true, maxDelegationDepth: 1 }).expect(201);
  await grant(compat.app, recipient, undefined, { delegatable: true, maxDelegationDepth: 1 }).expect(201);
  const old = await delegate(compat.app, agent, 'alice').expect(200);
  const initial = await start(config);
  const row = (await grant(initial.app, agent, 'alice', { ttlOverride: 60 }).expect(201)).body.permission;
  const scoped = await delegate(initial.app, agent, 'alice').expect(200);
  expect(scoped.body.expires_in).toBeLessThanOrEqual(60);
  const reopened = await start(config);
  const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
  expect((await exerciseAs(reopened.app, agent, old.body.access_token, operation).expect(403)).body).toMatchObject({
    error: 'scope_insufficient', message: expect.stringMatching(/Reissue it from current authorization/),
  });
  await exerciseAs(reopened.app, agent, scoped.body.access_token, operation).expect(200);
  await request(initial.app).patch(`/admin/permissions/${row.id}`).set(adminHeader).send({ allowedScopes: [] }).expect(200);
  await exerciseAs(initial.app, agent, scoped.body.access_token, operation).expect(403);
  await exerciseAs(reopened.app, agent, scoped.body.access_token, operation).expect(403);
  const reopenedCompat = await start(compatConfig);
  await exerciseAs(reopenedCompat.app, agent, old.body.access_token, operation).expect(200);
  await requestChild(reopenedCompat.app, agent, recipient, old.body.receipt).expect(200);
  expect(upstream).toHaveBeenCalledTimes(2);
  expect(new Headers(upstream.mock.calls[0]?.[1]?.headers).get('authorization')).toBe('Bearer fixture-alice');
});

it('audits and returns the stable missing-grantor code through the cloud SDK', async () => {
  const listener = createHttpServer().listen(0, '127.0.0.1');
  try {
    await once(listener, 'listening');
    const address = listener.address();
    if (!address || typeof address === 'string') throw new Error('Expected a TCP listener');
    const baseUrl = `http://127.0.0.1:${address.port}`;
    const config = fixtureConfig({ redirectBaseUri: baseUrl });
    const parent = await newAgent();
    const child = await newAgent();
    const compat = await start({ ...config, requireSubjectScopedPermissions: false, allowAgentsWithoutPermission: true }, { seed: true });
    const issueRoot = (app: App) => delegateAs(app, parent, { service: 'google', scopes: [scope] }, { bearer: 'fixture-alice', base: baseUrl });
    const { body: old } = await issueRoot(compat.app).expect(200);
    const { app, vault } = await start(config);
    listener.on('request', app);
    const limits = { delegatable: true, maxDelegationDepth: 2 };
    await grant(app, child, 'alice', limits).expect(201);

    const cred = new Cred({ agentToken: 'fixture-alice', baseUrl });
    const params = { parentReceipt: old.receipt, agentDid: child.did, delegatorIdentity: parent, service: 'google', userId: 'alice', scopes: [scope] };
    const denied = {
      code: 'delegation_not_allowed', statusCode: 403,
      message: 'The delegating agent holds no Permission for this service and subject',
    };
    const warn = vi.spyOn(console, 'warn');
    await expect(cred.subDelegate(params)).rejects.toMatchObject(denied);
    await grant(app, parent, 'bob', limits).expect(201);
    await expect(cred.subDelegateGrant(params)).rejects.toMatchObject(denied);
    const denials = vault.queryAuditEvents({ action: 'deny', actorId: parent.did });
    expect(denials).toHaveLength(2);
    for (const event of denials) {
      expect(event).toMatchObject({
        outcome: 'denied', resource: { type: 'token', id: 'google/alice' }, scopesRequested: [scope],
        errorMessage: 'grantor_permission_missing', metadata: { parentDelegationId: old.delegation_id },
      });
    }

    await grant(app, parent, 'alice', limits).expect(201);
    await expect(cred.subDelegateHandle(params)).rejects.toMatchObject({
      code: 'permission_required', message: expect.stringMatching(/Reissue it from current authorization/),
    });
    const { body: root } = await issueRoot(app).expect(200);
    const fresh = { ...params, parentReceipt: root.receipt };
    await expect(cred.subDelegateHandle(fresh)).resolves.toMatchObject({ chainDepth: 1, scopes: [scope] });
    await expect(cred.subDelegateGrant(fresh)).resolves.toMatchObject({ chainDepth: 1, scopes: [scope], delegationGrant: expect.any(String) });
    expect(warn).not.toHaveBeenCalled();
  } finally {
    await new Promise<void>((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
  }
});

it.each(['DID', 'record ID'])('requires fresh root issuance after replacing the %s Permission', async (rowToReplace) => {
  const config = fixtureConfig();
  const { app, vault } = await start(config, { seed: true });
  const agent = await newAgent();
  const recordId = 'agt_root_fixture';
  await registerAgentRecord(vault, agent, recordId);
  const didRow = (await grant(app, agent, 'alice').expect(201)).body.permission;
  const recordRow = (await grant(app, agent, 'alice', { agentId: recordId }).expect(201)).body.permission;
  const { body: issued } = await delegate(app, agent, 'alice').expect(200);
  expect((await vault.getDelegation(issued.delegation_id))?.grant?.permissionIds).toEqual([didRow.id, recordRow.id].sort());

  const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
  await exerciseAs(app, agent, issued.access_token, operation).expect(200);
  const replaced = rowToReplace === 'DID' ? didRow : recordRow;
  const { body: patched } = await request(app).patch(`/admin/permissions/${replaced.id}`).set(adminHeader)
    .send({ allowedScopes: [] }).expect(200);
  expect(patched.permission.id).toBe(replaced.id);
  expect((await exerciseAs(app, agent, issued.access_token, operation).expect(403)).body.error).toBe('scope_insufficient');
  const replacement = (await grant(app, agent, 'alice', { agentId: replaced.agentId }).expect(201)).body.permission;
  expect(replacement.id).not.toBe(replaced.id);
  await exerciseAs(app, agent, issued.access_token, operation).expect(403);
  const reopened = await start(config);
  await exerciseAs(reopened.app, agent, issued.access_token, operation).expect(403);
  const fresh = (await delegate(reopened.app, agent, 'alice').expect(200)).body;
  await exerciseAs(reopened.app, agent, fresh.access_token, operation).expect(200);
  expect(upstream).toHaveBeenCalledTimes(2);
});

it('requires reissue when an earlier strict root has only one recorded Permission identity', async () => {
  const config = fixtureConfig({ requireExchangeDpop: true });
  const { app, vault } = await start(config, { seed: true });
  const parent = await newAgent();
  const child = await newAgent();
  const recipient = await newAgent();
  const recordId = 'agt_upgrade_fixture';
  const policy = { delegatable: true, maxDelegationDepth: 2 };
  await registerAgentRecord(vault, parent, recordId);
  await grant(app, parent, 'alice', policy).expect(201);
  await grant(app, parent, 'alice', { ...policy, agentId: recordId }).expect(201);
  await grant(app, child, 'alice', policy).expect(201);
  await grant(app, recipient, 'alice', policy).expect(201);
  const { body: root } = await delegate(app, parent, 'alice').expect(200);
  const { body: direct } = await requestChild(app, parent, child, root.receipt).expect(200);
  const { body: pending } = await requestChild(app, parent, child, root.receipt, 'grant').expect(200);
  expect((await vault.getDelegation(root.delegation_id))?.grant?.permissionIds).toHaveLength(2);
  expect((await vault.getDelegation(direct.delegation_id))?.grant?.permissionIds).toHaveLength(1);

  // Represent the earlier stored root shape while retaining the legitimately issued chain and its proofs.
  const database = new Database(config.vaultPath);
  try {
    const result = database.prepare("UPDATE vault_delegations SET grant_json = json_remove(grant_json, '$.permissionIds') WHERE id = ?")
      .run(root.delegation_id);
    expect(result.changes).toBe(1);
  } finally {
    database.close();
  }
  const reissue = expect.stringMatching(/Reissue it from current authorization/);
  const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
  expect((await exerciseAs(app, child, direct.access_token, operation).expect(403)).body).toMatchObject({
    error: 'scope_insufficient', message: reissue,
  });
  expect((await redeemGrant(app, child, pending.delegation_grant).expect(400)).body).toMatchObject({
    error: 'invalid_grant', error_description: reissue,
  });

  const reopened = await start(config);
  for (const { agent, token } of [{ agent: parent, token: root.access_token }, { agent: child, token: direct.access_token }]) {
    expect((await exerciseAs(reopened.app, agent, token, operation).expect(403)).body).toMatchObject({
      error: 'scope_insufficient', message: reissue,
    });
  }
  expect((await requestChild(reopened.app, parent, child, root.receipt).expect(403)).body).toMatchObject({
    error: 'permission_required', message: reissue,
  });
  expect((await requestChild(reopened.app, child, recipient, direct.receipt, 'grant').expect(403)).body).toMatchObject({
    error: 'permission_required', message: reissue,
  });
  expect((await redeemGrant(reopened.app, child, pending.delegation_grant).expect(400)).body.error).toBe('invalid_grant');
  expect(upstream).not.toHaveBeenCalled();

  const { body: freshRoot } = await delegate(reopened.app, parent, 'alice').expect(200);
  const { body: freshChild } = await requestChild(reopened.app, parent, child, freshRoot.receipt).expect(200);
  const { body: freshGrant } = await requestChild(reopened.app, child, recipient, freshChild.receipt, 'grant').expect(200);
  const { body: freshRecipient } = await redeemGrant(reopened.app, recipient, freshGrant.delegation_grant).expect(200);
  const restarted = await start(config);
  await exerciseAs(restarted.app, parent, freshRoot.access_token, operation).expect(200);
  await exerciseAs(restarted.app, child, freshChild.access_token, operation).expect(200);
  await exerciseAs(restarted.app, recipient, freshRecipient.access_token, operation).expect(200);
  expect(upstream).toHaveBeenCalledTimes(3);
});

it('records the TOFU Permission alongside both DID Permission identities when all authorize issuance', async () => {
  const { app, tofu, vault } = await start(fixtureConfig(), { seed: true });
  const agent = await newAgent();
  const recordId = 'agt_tofu_root_fixture';
  await registerAgentRecord(vault, agent, recordId);
  await tofu.init();
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const registration = await tofu.registerAgent({
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).subarray(-32), initialScopes: [scope],
  });
  const didRow = (await grant(app, agent, 'alice').expect(201)).body.permission;
  const recordRow = (await grant(app, agent, 'alice', { agentId: recordId }).expect(201)).body.permission;
  const tofuRow = (await grant(app, agent, 'alice', { agentId: `tofu:${registration.agentId}` }).expect(201)).body.permission;
  const payload = Buffer.from(JSON.stringify({
    service: 'google', userId: 'alice', appClientId: 'local', scopes: [scope], timestamp: new Date().toISOString(),
  }));
  const { body: issued } = await delegate(app, agent, 'alice', {
    tofu_fingerprint: registration.fingerprint,
    tofu_payload: payload.toString('base64'),
    tofu_signature: sign(null, payload, privateKey).toString('base64'),
  }).expect(200);
  expect((await vault.getDelegation(issued.delegation_id))?.grant?.permissionIds)
    .toEqual([tofuRow.id, didRow.id, recordRow.id].sort());
});

it('scopes pending approval, redemption and issued handles to their subject Permissions', async () => {
  const config = fixtureConfig();
  const { app, vault } = await start(config, { seed: true });
  const agent = await newAgent();
  const recordId = 'agt_ciba_fixture';
  await registerAgentRecord(vault, agent, recordId);
  const policy = { requiresApproval: true, approver: 'admin' };
  const alice = (await grant(app, agent, 'alice', policy).expect(201)).body.permission;
  const bob = (await grant(app, agent, 'bob', policy).expect(201)).body.permission;
  const bobRecord = (await grant(app, agent, 'bob', { agentId: recordId }).expect(201)).body.permission;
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
  const issued = (await poll('bob', askBob).expect(200)).body;
  expect((await vault.getDelegation(issued.delegation_id))?.grant?.permissionIds).toEqual([bob.id, bobRecord.id].sort());
  const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
  const reopened = await start(config);
  await exerciseAs(reopened.app, agent, issued.access_token, operation).expect(200);
  const renewed = (await ask('bob').expect(200)).body.auth_req_id;
  await request(app).post(`/admin/approvals/${renewed}`).set(adminHeader).send({ decision: 'approve' }).expect(200);
  await grant(app, agent, 'bob', policy).expect(201);
  expect((await poll('bob', renewed).expect(400)).body.error).toBe('invalid_grant');
  await exerciseAs(app, agent, issued.access_token, operation).expect(403);
  expect(upstream).toHaveBeenCalledTimes(1);
});

it.each(['root', 'child'])('checks both %s Permission identities on direct and pending child delegations', async (replaceAt) => {
  const { app, vault } = await start(fixtureConfig({ requireExchangeDpop: true }), { seed: true });
  const parent = await newAgent();
  const child = await newAgent();
  const policy = { delegatable: true, maxDelegationDepth: 2 };
  await registerAgentRecord(vault, parent, 'agt_parent_fixture');
  await registerAgentRecord(vault, child, 'agt_child_fixture');
  await grant(app, parent, 'alice', { ...policy, agentId: 'agt_parent_fixture' }).expect(201);
  await grant(app, parent, 'alice', policy).expect(201);
  const childRecord = (await grant(app, child, 'alice', { ...policy, agentId: 'agt_child_fixture' }).expect(201)).body.permission;
  const childDid = (await grant(app, child, 'alice', policy).expect(201)).body.permission;
  const root = (await delegate(app, parent, 'alice').expect(200)).body;
  const mint = (exchange?: 'grant') => requestChild(app, parent, child, root.receipt, exchange);
  const redeem = (subjectToken: string, withProof = true) => redeemGrant(app, child, subjectToken, withProof);
  const direct = (await mint().expect(200)).body;
  expect((await vault.getDelegation(direct.delegation_id))?.grant?.permissionIds).toEqual([childDid.id, childRecord.id].sort());
  const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () =>
    new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
  await exerciseAs(app, child, direct.access_token, operation).expect(200);
  const first = (await mint('grant').expect(200)).body.delegation_grant;
  await redeem(first, false).expect(401);
  await redeem(first).expect(200);
  const next = (await mint('grant').expect(200)).body.delegation_grant;
  await grant(app, replaceAt === 'root' ? parent : child, 'alice', policy).expect(201);
  expect((await redeem(next).expect(400)).body.error).toBe('invalid_grant');
  await exerciseAs(app, child, direct.access_token, operation).expect(403);
  expect(upstream).toHaveBeenCalledTimes(1);
  if (replaceAt === 'root') {
    expect((await mint().expect(403)).body.error).toBe('permission_required');
  } else {
    await redeem((await mint('grant').expect(200)).body.delegation_grant).expect(200);
  }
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
