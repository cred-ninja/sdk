import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync } from 'node:fs';
import { createServer as httpServer, type RequestListener } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import Database from 'better-sqlite3';
import request from 'supertest';
import { Cred, createDpopProof, generateAgentIdentity, type GitHubIssuePageParams } from '@credninja/sdk';
import { DurableBudgetStore } from '@credninja/vault';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createServer } from '../server.js';
import type { ServerConfig } from '../config.js';

const ACCESS = `github_provider_fixture_${randomUUID()}`;
const REFRESH = `github_refresh_fixture_${randomUUID()}`;
const TOKEN = `cred_at_${randomBytes(32).toString('hex')}`;
const LEGACY_URL = 'https://api.github.com/repos/acme/app/issues?page=1&per_page=2';
const SCOPE = ['repo'];
const LIST = { type: 'cred_delegation' as const, provider: 'github', operations: ['github.issues.list'], resources: ['repo:acme/app'] };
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

async function setup(
  initialMode: 'off' | 'dispatch' = 'dispatch', nonce = false, limit = 20,
  options: { storedScopes?: string[]; grantedScopes?: string[]; requiresApproval?: boolean } = {},
) {
  const dir = mkdtempSync(path.join(tmpdir(), 'cred-gateway-'));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  const sends: string[] = [];
  let pausedResponse: Promise<void> | undefined;
  function pauseNextResponse() {
    const gate = Promise.withResolvers<void>();
    pausedResponse = gate.promise;
    return gate.resolve;
  }
  const providerOrigin = await listen((req, res) => {
    const url = new URL(req.url ?? '', 'http://127.0.0.1');
    sends.push(url.pathname + url.search);
    if (req.method !== 'GET' || req.headers.authorization !== `Bearer ${ACCESS}` || url.pathname !== '/repos/acme/app/issues') {
      res.writeHead(403).end();
      return;
    }
    const page = Number(url.searchParams.get('page'));
    if (page === 9) { req.socket.destroy(); return; }
    if (page === 10) { res.writeHead(302, { Location: '/redirected' }).end(); return; }
    res.setHeader('Authorization', `Bearer ${ACCESS}`);
    res.setHeader('Content-Type', 'application/json');
    const data = page === 11 ? [{ nested: { [ACCESS]: REFRESH } }] : [{ number: page, state: 'open', title: 'One issue' }];
    const pause = pausedResponse;
    pausedResponse = undefined;
    if (pause) void pause.then(() => res.end(JSON.stringify(data)));
    else res.end(JSON.stringify(data));
  });

  let active: ReturnType<typeof createServer>;
  const base = await listen((req, res) => active.app(req, res));
  const vaultPath = path.join(dir, 'vault.sqlite');
  const budgetPath = path.join(dir, 'admission.sqlite');
  const config: ServerConfig = {
    port: 0, host: '127.0.0.1', vaultPassphrase: 'local gateway test passphrase', vaultStorage: 'sqlite', vaultPath,
    tofuStorage: 'file', tofuPath: path.join(dir, 'tofu.json'), adminToken: `cred_admin_${randomBytes(32).toString('hex')}`,
    agentRequestVerifier: (req) => req.headers.authorization === `Bearer ${TOKEN}`
      ? { ok: true, principal: { type: 'fixture', userId: 'alice' } } : { ok: false },
    requireBoundAgentUser: true, requireSubjectScopedPermissions: true,
    providers: [{ slug: 'github', clientId: 'local-fixture', clientSecret: 'local-fixture', defaultScopes: SCOPE }],
    redirectBaseUri: base, ...(nonce ? { useDpopNonceMode: 'single-process' } : {}),
  };
  async function restart(mode: 'off' | 'dispatch' | 'observe', initialize = false) {
    active?.closeGitHubIssueGateway?.();
    active = createServer({
      ...config,
      ...(mode !== 'off' ? { githubIssueGateway: {
        mode, path: budgetPath, deploymentEpoch: 'local-fixture', maxCallsPerSubject: limit, providerOrigin,
        ...(initialize ? { initialize: 'new' } : {}),
      } } : {}),
    });
    await active.vault.init();
  }
  cleanups.push(() => active?.closeGitHubIssueGateway?.());
  await restart(initialMode, initialMode === 'dispatch');
  const storeConnection = (scopes = options.storedScopes ?? SCOPE, expiresAt?: Date) => active.vault.store({
    provider: 'github', userId: 'alice', accessToken: ACCESS, refreshToken: REFRESH, scopes, expiresAt,
  });
  await storeConnection();
  const scopes = options.grantedScopes ?? SCOPE;
  const agentIdentity = await generateAgentIdentity();
  const permission = await active.vault.createPermission({ subject: 'alice', agentId: agentIdentity.did, connectionId: 'github',
    allowedScopes: scopes, requiresApproval: options.requiresApproval ?? false, approver: 'admin',
    delegatable: true, maxDelegationDepth: 3, createdBy: 'fixture' });
  const sdk = new Cred({ baseUrl: base, agentToken: TOKEN });
  const rootParams = { service: 'github', agentIdentity, userId: 'alice', appClientId: 'fixture', scopes };
  const delegated = options.requiresApproval ? undefined : await sdk.delegateHandle({ ...rootParams, authorizationDetails: [LIST] });
  const token = delegated?.token ?? '';
  const params = { token, agentIdentity, owner: 'Acme', repo: 'App', page: 1, perPage: 2 };
  const list = (options: Partial<GitHubIssuePageParams> = {}) => sdk.listGitHubIssues({ ...params, admissionId: randomUUID(), ...options });
  function query(dbPath: string, sql: string) {
    const db = new Database(dbPath, { fileMustExist: true });
    try { return db.prepare(sql).all(); } finally { db.close(); }
  }
  function execute(sql: string) {
    const db = new Database(vaultPath, { fileMustExist: true });
    try { db.exec(sql); } finally { db.close(); }
  }
  return { sends, config, restart, sdk, params, rootParams, list, delegated, permission, execute, query, budgetPath, vaultPath,
    pauseNextResponse, storeConnection, get app() { return active.app; }, get vault() { return active.vault; } };
}

describe('co-located GitHub issue page', () => {
  it('uses TypeScript proof and nonce controls, checks authority and scopes every page, and filters provider output', async () => {
    const logs = vi.spyOn(console, 'error');
    const f = await setup('dispatch', true);
    const admissionId = randomUUID();
    const first = await f.list({ admissionId });
    expect(first).toEqual({ admission_id: admissionId, provider_status: 200, state: 'finalized', issues: [{ number: 1, state: 'open' }] });
    await expect(f.list({ admissionId, lookup: true })).resolves.toEqual({ admission_id: admissionId, provider_status: 200, state: 'finalized' });
    await expect(f.list({ admissionId, page: 2 })).rejects.toMatchObject({ code: 'admission_conflict' });
    await expect(f.list({ page: 2 })).resolves.toMatchObject({ issues: [{ number: 2, state: 'open' }] });
    await expect(f.list({ repo: 'another' })).rejects.toMatchObject({ code: 'capability_denied' });
    await expect(f.list({ agentIdentity: await generateAgentIdentity() })).rejects.toMatchObject({ code: 'invalid_dpop_proof' });
    const other = await generateAgentIdentity();
    await f.vault.createPermission({ subject: 'alice', agentId: other.did, connectionId: 'github', allowedScopes: SCOPE,
      requiresApproval: false, delegatable: false, maxDelegationDepth: 1, createdBy: 'fixture' });
    const otherGrant = await f.sdk.delegateHandle({ service: 'github', agentIdentity: other,
      userId: 'alice', appClientId: 'fixture', scopes: SCOPE, authorizationDetails: [LIST] });
    await expect(f.list({ token: otherGrant.token, agentIdentity: other, admissionId, lookup: true }))
      .rejects.toMatchObject({ code: 'admission_not_found' });
    await expect(f.sdk.delegateHandle({ service: 'github', agentIdentity: f.params.agentIdentity,
      userId: 'bob', appClientId: 'fixture', scopes: SCOPE, authorizationDetails: [LIST] })).rejects.toMatchObject({ code: 'user_id_mismatch' });
    await expect(f.sdk.use({ ...f.params, url: LEGACY_URL, method: 'GET' })).rejects.toMatchObject({ code: 'typed_exercise_required' });
    expect(f.sends).toEqual(['/repos/acme/app/issues?page=1&per_page=2', '/repos/acme/app/issues?page=2&per_page=2']);
    const redirect = await f.list({ page: 10 });
    expect(redirect).toMatchObject({ state: 'finalized', provider_status: 302 });
    expect(f.sends).toHaveLength(3);
    const reflected = await f.list({ page: 11 });
    expect(reflected.state).toBe('unresolved');
    expect(f.sends).toHaveLength(4);
    const stages = f.query(f.vaultPath, "SELECT json_extract(metadata_json, '$.stage') AS stage FROM vault_audit_events WHERE json_extract(metadata_json, '$.operation') = 'github.issues.list'");
    expect(stages).toContainEqual({ stage: 'authority_checked' });
    expect(stages).toContainEqual({ stage: 'admission_ready' });
    expect(stages).toContainEqual({ stage: 'provider_response' });
    expect(stages).toContainEqual({ stage: 'outcome_unknown' });
    const visible = JSON.stringify([first, redirect, reflected, logs.mock.calls, f.query(f.vaultPath, 'SELECT * FROM vault_audit_events')]);
    expect(visible).not.toContain(ACCESS);
    expect(visible).not.toContain(REFRESH);
  });

  it('requires a proof over the exact request and forwards no provider headers', async () => {
    const f = await setup();
    const url = `${f.config.redirectBaseUri}/exercise`;
    const { token, agentIdentity } = f.params;
    const body = { operation: 'github.issues.list', resource: { owner: 'Acme', repo: 'App' }, parameters: { page: 1, per_page: 2 }, admission_id: randomUUID() };
    const send = (payload: unknown, proof?: string) => fetch(url, { method: 'POST', body: JSON.stringify(payload),
      headers: { Authorization: `DPoP ${token}`, 'Content-Type': 'application/json', ...(proof ? { DPoP: proof } : {}) } });
    expect((await send(body)).status).toBe(401);
    const proof = createDpopProof(agentIdentity, 'POST', url, token, body);
    expect((await send({ ...body, admission_id: randomUUID() }, proof)).status).toBe(401);
    expect(f.sends).toHaveLength(0);
    const reply = await send(body, createDpopProof(agentIdentity, 'POST', url, token, body));
    expect(reply.status).toBe(200);
    const output = JSON.stringify([Object.fromEntries(reply.headers), await reply.json()]);
    expect(output).not.toContain(ACCESS);
    expect(output).not.toContain(REFRESH);
    expect(reply.headers.has('authorization')).toBe(false);
  });

  it('defaults off, then rolls back ordinary use while retaining unresolved evidence and its charge', async () => {
    const f = await setup('off');
    await expect(f.list()).rejects.toMatchObject({ code: 'gateway_not_enrolled' });
    expect(f.sends).toHaveLength(0);
    expect(existsSync(f.budgetPath)).toBe(false);
    await f.restart('dispatch', true);
    const admissionId = randomUUID();
    await expect(f.list({ admissionId, page: 9 })).resolves.toMatchObject({ state: 'unresolved' });
    await f.restart('observe');
    await expect(f.list({ admissionId, page: 9, lookup: true })).resolves.toMatchObject({ state: 'unresolved' });
    await expect(f.list()).rejects.toMatchObject({ code: 'admission_not_found' });
    await expect(f.sdk.use({ ...f.params, url: LEGACY_URL, method: 'GET' })).resolves.toMatchObject({ status: 200 });
    expect(f.sends).toHaveLength(2);
    expect(f.query(f.budgetPath, 'SELECT reserved,charged FROM admission_accounts')).toEqual([{ reserved: 0, charged: 1 }]);
    expect(f.query(f.budgetPath, 'SELECT event FROM admission_transitions ORDER BY sequence')).toEqual([
      { event: 'reserved' }, { event: 'dispatch_claimed' }, { event: 'indeterminate' },
    ]);
    await f.vault.revokePermission(f.permission.id);
    await expect(f.list({ admissionId, page: 9, lookup: true })).rejects.toMatchObject({ statusCode: 403 });
    expect(f.sends).toHaveLength(2);
  });

  it('fails before reservation when the vault has no usable credential', async () => {
    const f = await setup();
    await f.vault.store({ provider: 'github', userId: 'alice', accessToken: ACCESS, scopes: SCOPE, expiresAt: new Date(0) });
    await expect(f.list()).rejects.toMatchObject({ code: 'gateway_unavailable' });
    expect(f.sends).toHaveLength(0);
    expect(f.query(f.budgetPath, 'SELECT * FROM admission_requests')).toHaveLength(0);
  });

  it('carries scope-only root reach through a direct child and an exchanged descendant', async () => {
    const scopes = ['github.read'];
    const f = await setup('dispatch', false, 20, { storedScopes: ['public_repo'], grantedScopes: scopes });
    const { agentIdentity } = f.params;
    const parent = await f.sdk.delegateHandle(f.rootParams);
    const parentReceipt = parent.receipt;
    assert(parentReceipt);
    expect((await f.vault.getDelegation(parent.delegationId))?.grant?.githubIssueReach).toBe('public');
    const child = await generateAgentIdentity();
    const grandchild = await generateAgentIdentity();
    for (const agent of [child, grandchild]) {
      await f.vault.createPermission({ subject: 'alice', agentId: agent.did, connectionId: 'github', allowedScopes: scopes,
        requiresApproval: false, delegatable: true, maxDelegationDepth: 3, createdBy: 'fixture' });
    }
    const issueChild = () => f.sdk.subDelegateHandle({
      parentReceipt, agentDid: child.did, delegatorIdentity: agentIdentity,
      service: 'github', scopes, userId: 'alice', appClientId: f.rootParams.appClientId, authorizationDetails: [LIST],
    });
    const childGrant = await issueChild();
    await expect(f.list({ token: childGrant.token, agentIdentity: child })).resolves.toMatchObject({ state: 'finalized' });
    await f.storeConnection(['repo']);
    const laterChild = await issueChild();
    assert(laterChild.receipt);
    expect((await f.vault.getDelegation(laterChild.delegationId))?.grant?.githubIssueReach).toBe('public');
    await expect(f.list({ token: laterChild.token, agentIdentity: child })).rejects.toMatchObject({ code: 'invalid_token' });
    const exchange = await f.sdk.subDelegateGrant({
      parentReceipt: laterChild.receipt, agentDid: grandchild.did, delegatorIdentity: child,
      service: 'github', scopes, userId: 'alice', appClientId: f.rootParams.appClientId,
    });
    const redeemed = await f.sdk.redeemDelegationGrant({ delegationGrant: exchange.delegationGrant, agentIdentity: grandchild });
    expect((await f.vault.getDelegation(redeemed.delegationId))?.grant?.githubIssueReach).toBe('public');
    await expect(f.list({ token: redeemed.token, agentIdentity: grandchild })).rejects.toMatchObject({ statusCode: 401 });
    expect(f.sends).toHaveLength(1);
  });

  it('requires a new root when a stored grant has only a legacy reach snapshot', async () => {
    const f = await setup();
    assert(f.delegated);
    f.execute(`UPDATE vault_delegations SET grant_json =
      json_set(json_remove(grant_json, '$.githubIssueReach'), '$.githubIssueCredentialScopes', json_array('repo'))`);
    await expect(f.list()).rejects.toMatchObject({ code: 'invalid_token' });
    expect(f.sends).toHaveLength(0);
    const fresh = await f.sdk.delegateHandle({ ...f.rootParams, authorizationDetails: [LIST] });
    await expect(f.list({ token: fresh.token })).resolves.toMatchObject({ state: 'finalized' });
  });

  it('requires fresh approval when the underlying GitHub reach widens and reuses matching approval', async () => {
    const scopes = ['github.read'];
    const f = await setup('dispatch', false, 20, { storedScopes: ['public_repo'], grantedScopes: scopes, requiresApproval: true });
    const base = f.config.redirectBaseUri;
    const { agentIdentity: agent } = f.params;
    async function requestApproval() {
      const result = await request(f.app).post('/bc-authorize').set('Authorization', `Bearer ${TOKEN}`)
        .set('DPoP', createDpopProof(agent, 'POST', `${base}/bc-authorize`))
        .send({ login_hint: 'alice', service: 'github', agent_did: agent.did, scopes, appClientId: 'fixture', authorization_details: [LIST] })
        .expect(200);
      const id = String(result.body.auth_req_id);
      await request(f.app).post(`/admin/approvals/${id}`).set('Authorization', `Bearer ${f.config.adminToken}`)
        .send({ decision: 'approve' }).expect(200);
      return id;
    }
    const poll = (id: string) => request(f.app).post('/api/v1/token').set('Authorization', `Bearer ${TOKEN}`)
      .set('DPoP', createDpopProof(agent, 'POST', `${base}/api/v1/token`))
      .send({ grant_type: 'urn:openid:params:grant-type:ciba', auth_req_id: id });
    const reuse = () => f.sdk.delegateHandle({ ...f.rootParams, authorizationDetails: [LIST] });

    const approved = await poll(await requestApproval()).expect(200);
    const reused = await reuse();
    expect((await f.vault.getDelegation(reused.delegationId))?.grant?.githubIssueReach).toBe('public');
    const pendingRedemption = await requestApproval();
    await f.storeConnection(['repo']);
    expect((await poll(pendingRedemption).expect(400)).body.error).toBe('invalid_grant');
    await expect(reuse()).rejects.toMatchObject({ code: 'approval_required' });
    await expect(f.list({ token: approved.body.access_token })).rejects.toMatchObject({ statusCode: 401 });
    expect(f.sends).toHaveLength(0);
    await poll(await requestApproval()).expect(200);
    const fresh = await reuse();
    expect((await f.vault.getDelegation(fresh.delegationId))?.grant?.githubIssueReach).toBe('private');
    await expect(f.list({ token: fresh.token })).resolves.toMatchObject({ state: 'finalized' });
  });

  it.each(['before claim', 'after claim'] as const)('rechecks credential expiry %s without a provider send', async (when) => {
    const f = await setup();
    const now = Date.now();
    const deadline = now + 60_000;
    await f.storeConnection(SCOPE, new Date(deadline));
    const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
    const claim = DurableBudgetStore.prototype.claim;
    vi.spyOn(DurableBudgetStore.prototype, 'claim').mockImplementationOnce(function (this: DurableBudgetStore, ...args) {
      if (when === 'before claim') clock.mockReturnValue(deadline);
      const result = claim.apply(this, args);
      if (when === 'after claim') clock.mockReturnValue(deadline);
      return result;
    });
    const admissionId = randomUUID();
    const state = when === 'before claim' ? 'cancelled' : 'unresolved';
    await expect(f.list({ admissionId })).resolves.toMatchObject({ state });
    await expect(f.list({ admissionId })).resolves.toMatchObject({ state });
    expect(f.sends).toHaveLength(0);
    expect(f.query(f.budgetPath, 'SELECT reserved,charged FROM admission_accounts'))
      .toEqual([{ reserved: 0, charged: when === 'before claim' ? 0 : 1 }]);
    if (when === 'before claim') {
      expect(f.query(f.budgetPath, 'SELECT reason FROM admission_requests')).toEqual([{ reason: 'expired' }]);
    }
  });

  it('carries a live Permission deadline through the gateway claim', async () => {
    const f = await setup();
    const now = Date.now();
    const deadline = now + 60_000;
    await f.vault.updatePermission(f.permission.id, { expiresAt: new Date(deadline) });
    const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
    const claim = DurableBudgetStore.prototype.claim;
    vi.spyOn(DurableBudgetStore.prototype, 'claim').mockImplementationOnce(function (this: DurableBudgetStore, ...args) {
      clock.mockReturnValue(deadline);
      return claim.apply(this, args);
    });
    await expect(f.list()).rejects.toMatchObject({ code: 'gateway_authority_changed' });
    expect(f.sends).toHaveLength(0);
    expect(f.query(f.budgetPath, 'SELECT reserved,charged FROM admission_accounts')).toEqual([{ reserved: 0, charged: 0 }]);
  });

  it('recovers a reservation through restart and fences competing fresh proofs on SQLite', async () => {
    const f = await setup('dispatch', false, 1);
    const admissionId = randomUUID();
    f.execute(`CREATE TRIGGER fail_required_audit BEFORE INSERT ON vault_audit_events
      WHEN json_extract(NEW.metadata_json, '$.stage') = 'admission_ready'
      BEGIN SELECT RAISE(ABORT, 'test audit unavailable'); END;`);
    await expect(f.list({ admissionId })).rejects.toMatchObject({ code: 'gateway_unavailable' });
    expect(f.sends).toHaveLength(0);
    expect(f.query(f.budgetPath, 'SELECT reserved,charged FROM admission_accounts')).toEqual([{ reserved: 1, charged: 0 }]);
    f.execute('DROP TRIGGER fail_required_audit');
    await f.restart('dispatch');
    const release = f.pauseNextResponse();
    const contenders = [f.list({ admissionId }), f.list({ admissionId })];
    try {
      await expect(Promise.race(contenders)).resolves.toMatchObject({ state: 'unresolved' });
    } finally {
      release();
    }
    const raced = await Promise.all(contenders);
    expect(raced.map((r) => r.state).sort()).toEqual(['finalized', 'unresolved']);
    expect(f.sends).toHaveLength(1);
    await f.restart('dispatch');
    await expect(f.list({ admissionId })).resolves.toMatchObject({ state: 'finalized' });
    await expect(f.list({ page: 2 })).rejects.toMatchObject({ code: 'gateway_budget_exceeded' });
    expect(f.sends).toHaveLength(1);
    expect(f.query(f.budgetPath, 'SELECT reserved,charged FROM admission_accounts')).toEqual([{ reserved: 0, charged: 1 }]);
    expect(f.query(f.budgetPath, 'SELECT event FROM admission_transitions ORDER BY sequence')).toEqual([
      { event: 'reserved' }, { event: 'dispatch_claimed' }, { event: 'finalized' },
    ]);
  });

  it.skipIf(!process.env.CRED_GATEWAY_PYTHON)('exercises the sync and async Python clients against the same HTTP fixture', async () => {
    const f = await setup('off', true);
    await f.restart('dispatch', true);
    const python = process.env.CRED_GATEWAY_PYTHON;
    assert(python);
    const pythonSdk = fileURLToPath(new URL('../../../sdk-python/', import.meta.url));
    const script = fileURLToPath(new URL('gateway-python-wire.py', import.meta.url));
    const input = {
      base: f.config.redirectBaseUri, bearer: TOKEN, token: f.params.token,
      identity: { did: f.params.agentIdentity.did, private_key_hex: Buffer.from(f.params.agentIdentity.privateKey).toString('hex') },
    };
    const client = promisify(execFile);
    const run = (mode: string) => client(python, [script, mode], { env: { ...process.env, PYTHONPATH: pythonSdk,
      CRED_GATEWAY_FIXTURE: JSON.stringify(input) } });
    await run('dispatch');
    await f.restart('observe');
    await run('observe');
    expect(f.sends).toEqual(['/repos/acme/app/issues?page=1&per_page=2', '/repos/acme/app/issues?page=2&per_page=2',
      '/repos/acme/app/issues?page=1&per_page=2']);
  });
});
