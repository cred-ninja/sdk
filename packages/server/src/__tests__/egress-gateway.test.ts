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
import { Cred, createDpopProof, generateAgentIdentity, type GitHubIssuePageParams } from '@credninja/sdk';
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

async function setup(initialMode: 'off' | 'dispatch' = 'dispatch', nonce = false, limit = 20) {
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
  await active.vault.store({ provider: 'github', userId: 'alice', accessToken: ACCESS, refreshToken: REFRESH, scopes: SCOPE });
  const agentIdentity = await generateAgentIdentity();
  const permission = await active.vault.createPermission({ subject: 'alice', agentId: agentIdentity.did, connectionId: 'github',
    allowedScopes: SCOPE, requiresApproval: false, delegatable: false, maxDelegationDepth: 1, createdBy: 'fixture' });
  const sdk = new Cred({ baseUrl: base, agentToken: TOKEN });
  const delegated = await sdk.delegateHandle({ service: 'github', agentIdentity, userId: 'alice', appClientId: 'fixture',
    scopes: SCOPE, authorizationDetails: [LIST] });
  const { token } = delegated;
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
  return { sends, config, restart, sdk, params, list, delegated, permission, execute, query, budgetPath, vaultPath, pauseNextResponse,
    get vault() { return active.vault; } };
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
