import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import request from 'supertest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { CredGuard, type CredPolicy } from '@credninja/guard';
import { createServer } from '../server.js';
import type { ServerConfig } from '../config.js';
import { newAgent, delegateAs, exerciseAs, actorTokenFor, type AgentIdentity } from './token-helpers.js';

const TEST_TOKEN = `cred_at_${crypto.randomBytes(32).toString('hex')}`;
const TEST_ADMIN_TOKEN = `cred_admin_${crypto.randomBytes(32).toString('hex')}`;
const TEST_PASSPHRASE = 'test-passphrase-for-cascading-revocation';
const USERINFO_URL = 'https://www.googleapis.com/oauth2/v3/userinfo';

const BASE = 'http://localhost:3456';
const ROOT = await newAgent();
const MID = await newAgent();
const SIBLING = await newAgent();
const LEAF = await newAgent();

let tmpDir: string;

function makeTestConfig(overrides?: Partial<ServerConfig>): ServerConfig {
  return {
    port: 0,
    host: '127.0.0.1',
    vaultPassphrase: TEST_PASSPHRASE,
    vaultStorage: 'sqlite',
    vaultPath: path.join(tmpDir, 'vault.sqlite'),
    tofuStorage: 'sqlite',
    tofuPath: path.join(tmpDir, 'tofu.sqlite'),
    adminToken: TEST_ADMIN_TOKEN,
    agentToken: TEST_TOKEN,
   
    providers: [
      {
        slug: 'google',
        clientId: 'test-google-client-id',
        clientSecret: 'test-google-client-secret',
        defaultScopes: ['openid', 'email', 'profile'],
      },
    ],
    redirectBaseUri: BASE,
    ...overrides,
  };
}

async function setup(overrides?: Partial<ServerConfig>) {
  const { app, vault } = createServer(makeTestConfig(overrides));
  await vault.init();
  await vault.store({
    provider: 'google',
    userId: 'default',
    accessToken: 'ya29.test-access-token',
    scopes: ['openid', 'email', 'profile'],
  });

  const now = new Date().toISOString();
  for (const [name, did] of [['root', ROOT], ['mid', MID], ['sibling', SIBLING], ['leaf', LEAF]] as const) {
    await vault.registerAgent({
      id: `agt_${name}`,
      did: did.did,
      name: `${name}-agent`,
      fingerprint: `fp_${name}`,
      scopeCeiling: [],
      status: 'active',
      createdBy: 'admin',
      createdAt: now,
      updatedAt: now,
    });
    await vault.createPermission({
      agentId: `agt_${name}`,
      connectionId: 'google',
      allowedScopes: ['openid', 'email'],
      delegatable: true,
      maxDelegationDepth: 5,
      requiresApproval: false,
      createdBy: 'admin',
    });
  }

  return { app, vault };
}

type App = Awaited<ReturnType<typeof setup>>['app'];

interface Issued { delegation_id: string; receipt: string; access_token: string; agent: AgentIdentity }

async function delegateRoot(app: App, agent: AgentIdentity = ROOT, body: Record<string, unknown> = {}): Promise<Issued> {
  const res = await delegateAs(app, agent, { service: 'google', user_id: 'default', scopes: ['openid', 'email'], ...body }, { bearer: TEST_TOKEN, base: BASE });
  expect(res.status).toBe(200);
  return { ...(res.body as Omit<Issued, 'agent'>), agent };
}

/** The delegating agent proves itself with an actor token, as the SDK does. */
function subdelegate(app: App, parent: Issued, agent: AgentIdentity, body: Record<string, unknown> = {}) {
  return request(app)
    .post('/api/v1/subdelegate')
    .set('Authorization', `Bearer ${TEST_TOKEN}`)
    .send({
      parent_receipt: parent.receipt,
      actor_token: actorTokenFor(parent.agent, '/api/v1/subdelegate', BASE),
      agent_did: agent.did, service: 'google', user_id: 'default', appClientId: 'local', scopes: ['openid', 'email'],
      ...body,
    });
}

async function child(app: App, parent: Issued, agent: AgentIdentity): Promise<Issued> {
  const res = await subdelegate(app, parent, agent);
  expect(res.status).toBe(200);
  return { ...(res.body as Omit<Issued, 'agent'>), agent };
}

async function chain(app: App) {
  const root = await delegateRoot(app);
  const mid = await child(app, root, MID);
  const sibling = await child(app, root, SIBLING);
  const leaf = await child(app, mid, LEAF);
  for (const d of [mid, sibling, leaf]) expect(d.delegation_id).toMatch(/^del_/);
  return { root, mid, sibling, leaf };
}

/** Exercise a Delegation Token as the agent it is bound to. */
function use(app: App, d: Issued) {
  return exerciseAs(app, d.agent, d.access_token, { url: USERINFO_URL, method: 'GET' }, { base: BASE });
}

function revokeDelegation(app: App, delegationId: string, userId = 'default') {
  return request(app)
    .delete(`/api/v1/delegations/${delegationId}`)
    .query({ user_id: userId })
    .set('Authorization', `Bearer ${TEST_TOKEN}`);
}

function mockUpstream() {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(
    JSON.stringify({ sub: 'user-1' }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  ));
}

describe('cascading revocation', () => {
  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-cascade-'));
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('records parent linkage for every sub-delegation', async () => {
    const { app, vault } = await setup();
    const { root, mid, leaf } = await chain(app);

    await expect(vault.getDelegation(root.delegation_id)).resolves.toMatchObject({ parentId: null, agentDid: ROOT.did, chainDepth: 0 });
    await expect(vault.getDelegation(mid.delegation_id)).resolves.toMatchObject({ parentId: root.delegation_id, agentDid: MID.did, chainDepth: 1 });
    await expect(vault.getDelegation(leaf.delegation_id)).resolves.toMatchObject({ parentId: mid.delegation_id, agentDid: LEAF.did, chainDepth: 2 });
  });

  it('revoking the root revokes the whole 3-level chain and every token in it', async () => {
    const { app } = await setup();
    const { root, mid, sibling, leaf } = await chain(app);

    const res = await revokeDelegation(app, root.delegation_id);
    expect(res.status).toBe(200);
    expect(res.body.revoked_count).toBe(4);
    expect([...res.body.revoked_ids].sort()).toEqual(
      [root.delegation_id, mid.delegation_id, sibling.delegation_id, leaf.delegation_id].sort(),
    );
    expect(res.body.truncated).toBe(false);
    expect(res.body.elapsed_ms).toBeLessThan(5_000);

    const fetchSpy = mockUpstream();
    for (const d of [root, mid, sibling, leaf]) {
      const useRes = await use(app, d);
      expect(useRes.status).toBe(401);
      expect(useRes.body).toMatchObject({ error: 'delegation_revoked', revoked_ancestor_id: root.delegation_id });
    }
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('revoking a middle node leaves its parent and the parent\'s other children working', async () => {
    const { app } = await setup();
    const { root, mid, sibling, leaf } = await chain(app);

    const res = await revokeDelegation(app, mid.delegation_id);
    expect(res.status).toBe(200);
    expect([...res.body.revoked_ids].sort()).toEqual([mid.delegation_id, leaf.delegation_id].sort());

    mockUpstream();
    expect((await use(app, root)).status).toBe(200);
    expect((await use(app, sibling)).status).toBe(200);
    expect((await use(app, mid)).status).toBe(401);
    expect((await use(app, leaf)).status).toBe(401);
  });

  it('refuses a new sub-delegation from any revoked descendant receipt', async () => {
    const { app } = await setup();
    const { root, leaf } = await chain(app);
    await revokeDelegation(app, root.delegation_id);

    const res = await subdelegate(app, leaf, SIBLING);
    expect(res.status).toBe(401);
    expect(res.body).toMatchObject({ error: 'delegation_revoked', revoked_ancestor_id: root.delegation_id });
  });

  it('writes one revoke audit event per revoked delegation naming the root cause', async () => {
    const { app, vault } = await setup();
    const { root, mid, leaf } = await chain(app);
    await revokeDelegation(app, mid.delegation_id);

    const events = vault.queryAuditEvents({ action: 'revoke' })
      .filter((e) => e.metadata?.cause === `delegation:${mid.delegation_id}`);
    expect(events.map((e) => e.metadata?.delegationId).sort()).toEqual([mid.delegation_id, leaf.delegation_id].sort());
    const leafEvent = events.find((e) => e.metadata?.delegationId === leaf.delegation_id);
    expect(leafEvent?.metadata).toMatchObject({
      revokedAncestorId: mid.delegation_id,
      parentDelegationId: mid.delegation_id,
      cascadeDepth: 1,
    });
    expect(leafEvent?.resource).toEqual({ type: 'token', id: 'google/default' });
    expect(events.some((e) => e.metadata?.delegationId === root.delegation_id)).toBe(false);
    for (const event of events) {
      expect(event.metadata?.revocationTime).toBe(event.timestamp.toISOString());
    }
    const verification = await request(app).get('/admin/audit/verify').set('Authorization', `Bearer ${TEST_ADMIN_TOKEN}`);
    expect(verification.status).toBe(200);
    expect(verification.body.ok).toBe(true);
  });

  it('is idempotent and safe against duplicate revocation', async () => {
    const { app } = await setup();
    const { root } = await chain(app);
    expect((await revokeDelegation(app, root.delegation_id)).body.revoked_count).toBe(4);
    const again = await revokeDelegation(app, root.delegation_id);
    expect(again.status).toBe(200);
    expect(again.body).toMatchObject({ revoked_count: 0, revoked_ids: [] });
  });

  it('answers 404 for an unknown delegation or one owned by another user', async () => {
    const { app } = await setup();
    const { root } = await chain(app);
    expect((await revokeDelegation(app, 'del_does_not_exist')).status).toBe(404);
    expect((await revokeDelegation(app, root.delegation_id, 'someone-else')).status).toBe(404);
    mockUpstream();
    expect((await use(app, root)).status).toBe(200);
  });

  it('revoking an agent cascades to the delegations issued to it and below it', async () => {
    const { app, vault } = await setup();
    const { root, mid, sibling, leaf } = await chain(app);

    const res = await request(app)
      .delete('/admin/agents/agt_mid')
      .set('Authorization', `Bearer ${TEST_ADMIN_TOKEN}`);
    expect(res.status).toBe(204);

    mockUpstream();
    expect((await use(app, mid)).status).toBe(401);
    expect((await use(app, leaf)).status).toBe(401);
    expect((await use(app, root)).status).toBe(200);
    expect((await use(app, sibling)).status).toBe(200);

    const agentEvent = vault.queryAuditEvents({ action: 'revoke', resourceId: 'agt_mid' })[0];
    expect(agentEvent.metadata).toMatchObject({ revokedCount: 2 });
    const leafEvent = vault.queryAuditEvents({ action: 'revoke' })
      .find((e) => e.metadata?.delegationId === leaf.delegation_id);
    expect(leafEvent?.metadata).toMatchObject({ cause: 'agent:agt_mid', revokedAncestorId: mid.delegation_id });
  });

  it('refuses an in-flight leaf exercise when HTTP revocation completes during its Guard evaluation', async () => {
    let revokeDuringUse: (() => Promise<void>) | null = null;
    const revokeMidFlight: CredPolicy = {
      name: 'revoke-mid-flight',
      async evaluate(ctx) {
        if (ctx.metadata?.brokered && revokeDuringUse) await revokeDuringUse();
        return { decision: 'ALLOW', policy: 'revoke-mid-flight' };
      },
    };
    const { app } = await setup({ guard: new CredGuard({ policies: [revokeMidFlight] }) });
    const { root, leaf } = await chain(app);

    const acknowledgements: number[] = [];
    revokeDuringUse = async () => {
      const revoked = await revokeDelegation(app, root.delegation_id);
      acknowledgements.push(revoked.status);
    };
    const fetchSpy = mockUpstream();
    const res = await use(app, leaf);
    expect(acknowledgements).toEqual([200]);
    expect(res.status).toBe(401);
    expect(res.body).toMatchObject({ error: 'delegation_revoked', revoked_ancestor_id: root.delegation_id });
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it('observes root and leaf revocation refusal under concurrent exercise', async () => {
    const { app, vault } = await setup();
    const root = await delegateRoot(app);
    const mid = await child(app, root, MID);
    const leaf = await child(app, mid, LEAF);
    const unrelated = await delegateRoot(app, SIBLING);

    // Give the cascade breadth without minting a token for every stored row.
    const ids = [root.delegation_id, mid.delegation_id, leaf.delegation_id];
    let parents = [root.delegation_id];
    for (let depth = 1; depth <= 3; depth++) {
      const next: string[] = [];
      for (const parentId of parents) {
        for (let branch = 0; branch < 3; branch++) {
          const id = `${parentId}_fixture_${branch}`;
          await vault.recordDelegation({ id, parentId, service: 'google', userId: 'default', chainDepth: depth });
          ids.push(id);
          next.push(id);
        }
      }
      parents = next;
    }

    const upstream = mockUpstream();
    for (const delegation of [root, leaf]) expect((await use(app, delegation)).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(2);
    upstream.mockClear();

    const concurrency = 4;
    const loadAtUpstream = Promise.withResolvers<void>();
    const releaseLoad = Promise.withResolvers<void>();
    upstream.mockImplementation(async () => {
      if (upstream.mock.calls.length === concurrency) loadAtUpstream.resolve();
      await releaseLoad.promise;
      return Response.json({ sub: 'user-1' });
    });
    const load = Promise.all(Array.from({ length: concurrency }, () => use(app, unrelated).timeout(10_000)));
    try {
      await Promise.race([loadAtUpstream.promise, load]);
      expect(upstream).toHaveBeenCalledTimes(concurrency);

      const started = performance.now();
      const revoked = await revokeDelegation(app, root.delegation_id).timeout(5_000);
      const acknowledgementMs = performance.now() - started;
      // The two fresh probes run together after the acknowledgement. Their
      // response times are upper bounds on when refusal became observable.
      const probe = async (delegation: Issued) => {
        const res = await use(app, delegation).timeout(5_000);
        return { res, refusalMs: performance.now() - started };
      };
      const [target, descendant] = await Promise.all([probe(root), probe(leaf)]);
      if (process.env.CRED_TEST_LOG_REVOCATION === '1') {
        console.log(JSON.stringify({
          fixture: 'cascade', acknowledgementMs, handlerMs: revoked.body.elapsed_ms,
          targetRefusalMs: target.refusalMs, descendantRefusalMs: descendant.refusalMs,
          acknowledgementStatus: revoked.status, targetStatus: target.res.status, descendantStatus: descendant.res.status,
          revokedCount: revoked.body.revoked_count, upstreamCalls: upstream.mock.calls.length,
        }));
      }
      expect(revoked.status).toBe(200);
      expect(revoked.body).toMatchObject({ revoked_count: ids.length, truncated: false });
      expect([...revoked.body.revoked_ids].sort()).toEqual(ids.sort());
      for (const { res } of [target, descendant]) {
        expect(res.status).toBe(401);
        expect(res.body).toMatchObject({ error: 'delegation_revoked', revoked_ancestor_id: root.delegation_id });
      }
      expect(target.refusalMs).toBeLessThan(1_000);
      expect(descendant.refusalMs).toBeLessThan(5_000);
      expect(upstream).toHaveBeenCalledTimes(concurrency);
    } finally {
      releaseLoad.resolve();
      await load;
    }
    expect((await load).map((res) => res.status)).toEqual([200, 200, 200, 200]);
  }, 12_000);

  it('revokes a tree of 1,110 descendants well under 5 seconds', async () => {
    const { app, vault } = await setup();
    const root = await delegateRoot(app);

    let level = [root.delegation_id];
    for (let depth = 1; depth <= 3; depth++) {
      const next: string[] = [];
      for (const parentId of level) {
        for (let i = 0; i < 10; i++) {
          const id = `${parentId}_${i}`;
          await vault.recordDelegation({ id, parentId, service: 'google', userId: 'default', chainDepth: depth });
          next.push(id);
        }
      }
      level = next;
    }

    const started = performance.now();
    const res = await revokeDelegation(app, root.delegation_id);
    const wallMs = performance.now() - started;

    expect(res.status).toBe(200);
    expect(res.body.revoked_count).toBe(1_111);
    expect(res.body.elapsed_ms).toBeLessThan(5_000);
    expect(wallMs).toBeLessThan(5_000);
    await expect(vault.getDelegation(level[level.length - 1])).resolves.toMatchObject({
      status: 'revoked',
      revokedAncestorId: root.delegation_id,
    });
    // The watchdog also covers disk-backed fixture setup. The assertions above time revocation alone.
  }, 30_000);

  it('cascades the same way on the file vault backend', async () => {
    const { app, vault } = createServer(makeTestConfig({ vaultStorage: 'file', vaultPath: path.join(tmpDir, 'vault.json'), allowAgentsWithoutPermission: true }));
    await vault.init();
    await vault.store({ provider: 'google', userId: 'default', accessToken: 'ya29.test-access-token', scopes: ['openid', 'email'] });

    const agent = await newAgent();
    const res = await delegateAs(app, agent, { service: 'google', user_id: 'default', scopes: ['openid', 'email'] }, { bearer: TEST_TOKEN, base: BASE });
    expect(res.status).toBe(200);
    await vault.recordDelegation({ id: 'del_file_child', parentId: res.body.delegation_id, service: 'google', userId: 'default' });

    const revoke = await revokeDelegation(app, res.body.delegation_id);
    expect(revoke.body).toMatchObject({ revoked_count: 2 });
    expect((await use(app, { ...res.body, agent })).status).toBe(401);
  });
});

describe('attenuation at sub-delegation time', () => {
  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-attenuation-'));
  });

  afterEach(() => {
    vi.restoreAllMocks();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('rejects a child asking for a scope its parent does not hold', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app, ROOT, { scopes: ['openid'] });

    const res = await subdelegate(app, root, MID);
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('scope_escalation_denied');
  });

  it('never lets a child token outlive its parent receipt', async () => {
    const { app } = await setup({ receiptTtlSeconds: 30 });
    const root = await delegateRoot(app);
    const res = await subdelegate(app, root, MID);
    expect(res.status).toBe(200);
    expect(res.body.expires_in).toBeLessThanOrEqual(30);
  });

  it('rejects a child with a higher classification than its parent', async () => {
    const order = ['public', 'internal', 'confidential'];
    const { app } = await setup();
    const root = await delegateRoot(app, ROOT, { constraints: [{ key: 'classification', rank: 'internal', order }] });

    const res = await subdelegate(app, root, MID, {
      scopes: ['openid'], constraints: [{ key: 'classification', rank: 'confidential', order }],
    });
    expect(res.status).toBe(403);
    expect(res.body.code).toBe('constraint_escalation_denied');
  });
});
