import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import request from 'supertest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createDpopProof } from '@credninja/sdk';
import type { ServerConfig } from '../config.js';
import { createServer } from '../server.js';
import { delegateAs, exerciseAs, newAgent, type AgentIdentity, type App } from './token-helpers.js';
import { cleanupDirs, delegateWithHttpSig, httpSigHeaders, send, trustDomain, txnIssuer, wimseServer } from './wimse-fixture.js';

const TOKEN = `cred_at_${crypto.randomBytes(32).toString('hex')}`;
const ADMIN = `cred_admin_${crypto.randomBytes(32).toString('hex')}`;
const BASE = 'http://localhost:3456';
const ISSUE_URL = 'https://api.github.com/repos/acme/app/issues/42';
const SCOPES = ['repo', 'read:user'];
const GITHUB_PROVIDER = { slug: 'github', clientId: 'github-fixture', clientSecret: 'fixture', defaultScopes: SCOPES };
const DRIVE = 'https://www.googleapis.com/auth/drive.readonly';
const BODY = { operation: 'github.issues.get', resource: { owner: 'acme', repo: 'app' }, parameters: { number: 42 } };
const dirs: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
  cleanupDirs();
});

async function setup(overrides: Partial<ServerConfig> = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-exercise-'));
  dirs.push(dir);
  const config: ServerConfig = {
    port: 0, host: '127.0.0.1', vaultPassphrase: 'test-passphrase-not-for-production', vaultStorage: 'sqlite',
    vaultPath: path.join(dir, 'vault.sqlite'), tofuStorage: 'file', tofuPath: path.join(dir, 'tofu.json'),
    adminToken: ADMIN, agentToken: TOKEN, allowAgentsWithoutPermission: true,
    providers: [
      GITHUB_PROVIDER,
      { slug: 'google', clientId: 'google-fixture', clientSecret: 'fixture', defaultScopes: [DRIVE] },
    ],
    redirectBaseUri: BASE, ...overrides,
  };
  const { app, vault } = createServer(config);
  await vault.init();
  await vault.store({ provider: 'github', userId: 'alice', accessToken: 'github-fixture-token', scopes: SCOPES });
  return { app, vault, config };
}

function details(operation: string = BODY.operation) {
  return [{ type: 'cred_delegation', provider: 'github', operations: [operation], resources: ['repo:acme/app'] }];
}

async function mint(app: App, agent: AgentIdentity, extra: Record<string, unknown> = {}) {
  const result = await delegateAs(app, agent, {
    service: 'github', user_id: 'alice', scopes: SCOPES, authorization_details: details(), ...extra,
  }, { bearer: TOKEN, base: BASE });
  expect(result.status).toBe(200);
  const token: unknown = result.body.access_token;
  const delegationId: unknown = result.body.delegation_id;
  assert(typeof token === 'string' && typeof delegationId === 'string');
  return { token, delegationId };
}

function submit(app: App, token: string, proof: string, body: Record<string, unknown>) {
  return request(app).post('/exercise').set('Authorization', `DPoP ${token}`).set('DPoP', proof).send(body);
}

function operate(app: App, agent: AgentIdentity, token: string, body: Record<string, unknown> = BODY) {
  return submit(app, token, createDpopProof(agent, 'POST', `${BASE}/exercise`, token, body), body);
}

function issueResponse() {
  return Response.json({ number: 42, title: 'Fixture issue' });
}

describe('POST /exercise', () => {
  it('requires reissue of an ordinary compatibility handle when strict Permissions are enabled', async () => {
    const { app, config } = await setup({
      allowAgentsWithoutPermission: undefined,
      requireBoundAgentUser: true,
      agentRequestVerifier: (req) => req.headers.authorization === `Bearer ${TOKEN}`
        ? { ok: true, principal: { type: 'custom', principalId: 'fixture', userId: 'alice' } }
        : { ok: false, status: 401, error: 'fixture authentication required' },
    });
    const agent = await newAgent();
    const permission = { agentId: agent.did, connectionId: 'github', allowedScopes: SCOPES };
    const grant = (target: App, subject?: string) => request(target).post('/admin/permissions')
      .set('Authorization', `Bearer ${ADMIN}`).send({ ...permission, subject }).expect(201);
    await grant(app);
    const old = await mint(app, agent);

    const strict = createServer({ ...config, requireSubjectScopedPermissions: true });
    await strict.vault.init();
    await grant(strict.app, 'alice');
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => issueResponse());
    expect((await operate(strict.app, agent, old.token).expect(403)).body).toMatchObject({
      error: 'scope_insufficient', message: expect.stringMatching(/Reissue it from current authorization/),
    });
    expect(upstream).not.toHaveBeenCalled();
    const fresh = await mint(strict.app, agent);
    await operate(strict.app, agent, fresh.token).expect(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('enforces the proof algorithm on both broker routes for a token issued before the restriction', async () => {
    const { app, config } = await setup();
    const agent = await newAgent();
    const { token } = await mint(app, agent);
    const restricted = createServer({ ...config, dpopAcceptedAlgs: ['ES256'], useDpopNonceMode: 'single-process' });
    await restricted.vault.init();
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => issueResponse());
    for (const [route, body] of [
      ['/exercise', BODY],
      ['/api/v1/use', { url: ISSUE_URL, method: 'GET' }],
    ] as const) {
      const submitProof = (target: App) => request(target).post(route)
        .set('Authorization', `DPoP ${token}`)
        .set('DPoP', createDpopProof(agent, 'POST', `${BASE}${route}`, token, body))
        .send(body);
      const refused = await submitProof(restricted.app);
      expect(refused.status).toBe(401);
      expect(refused.body.error).toBe('invalid_dpop_proof');
      expect(refused.headers['www-authenticate']).toBe('DPoP error="invalid_dpop_proof", algs="ES256"');
      expect(refused.headers).not.toHaveProperty('dpop-nonce');
      expect(upstream).not.toHaveBeenCalled();
      expect((await submitProof(app)).status).toBe(200);
      upstream.mockClear();
    }
    const absent = await request(restricted.app).post('/exercise').set('Authorization', `Bearer ${TOKEN}`).send(BODY);
    expect(absent.status).toBe(401);
    expect(absent.headers['www-authenticate']).toBe('DPoP algs="ES256"');
    const invalid = await request(restricted.app).post('/exercise').set('Authorization', 'DPoP invalid').send(BODY);
    expect(invalid.status).toBe(401);
    expect(invalid.headers['www-authenticate']).toBe('DPoP error="invalid_token", algs="ES256"');
  });

  it('applies the broker nonce profile before dispatching a typed operation', async () => {
    const { app } = await setup({ useDpopNonceMode: 'single-process' });
    const agent = await newAgent();
    const { token } = await mint(app, agent);
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => issueResponse());

    const challenge = await operate(app, agent, token);
    expect(challenge.status).toBe(401);
    expect(challenge.headers['www-authenticate']).toMatch(/use_dpop_nonce/);
    const nonce: unknown = challenge.headers['dpop-nonce'];
    assert(typeof nonce === 'string');
    expect(upstream).not.toHaveBeenCalled();

    const proof = createDpopProof(agent, 'POST', `${BASE}/exercise`, token, BODY, nonce);
    const reply = await submit(app, token, proof, BODY);
    expect(reply.status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('resolves the catalogue read and returns the same broker response as /api/v1/use', async () => {
    const { app, vault } = await setup({ allowUnclassifiedBrokerCalls: true });
    const agent = await newAgent();
    const { token } = await mint(app, agent);
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => issueResponse());

    const typed = await operate(app, agent, token).set('X-Client-Note', 'agent-only');
    const legacy = await exerciseAs(app, agent, token, { url: ISSUE_URL, method: 'GET' }, { base: BASE });
    expect(typed.status).toBe(200);
    expect(legacy.status).toBe(200);
    expect(typed.body).toEqual({ status: 200, ok: true, contentType: 'application/json', body: { number: 42, title: 'Fixture issue' } });
    expect(legacy.body).toEqual(typed.body);
    expect(upstream).toHaveBeenCalledTimes(2);
    expect(upstream).toHaveBeenNthCalledWith(1, ISSUE_URL, {
      method: 'GET', redirect: 'manual', body: undefined,
      headers: { Authorization: 'Bearer github-fixture-token', Accept: 'application/json', 'User-Agent': 'Cred-Server/1.0' },
    });
    const events = vault.queryAuditEvents({ limit: 20 });
    const brokered = events.filter((event) => event.metadata?.brokered === true);
    expect(brokered).toHaveLength(2);
    expect(brokered.filter((event) => event.metadata?.enforcementOptOuts !== undefined)).toHaveLength(1);
  });

  it('rejects unsupported operations, resource shapes and parameters before dispatch', async () => {
    const { app } = await setup();
    const agent = await newAgent();
    const { token } = await mint(app, agent);
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => issueResponse());

    for (const input of [
      { ...BODY, operation: 'github.repos.get' },
      { ...BODY, resource: 'repo:acme/app' },
      { ...BODY, resource: { ...BODY.resource, repo: '.' } },
      { ...BODY, parameters: { number: '42' } },
      { ...BODY, parameters: { number: 0 } },
      { ...BODY, parameters: { number: 1.5 } },
      { ...BODY, parameters: { number: 42, page: 1 } },
      { ...BODY, url: ISSUE_URL },
      { ...BODY, extra_headers: { Accept: 'application/json' } },
    ]) {
      const response = await operate(app, agent, token, input);
      expect(response.status).toBe(400);
      expect(response.body.error).toBe('invalid_request');
    }
    expect(upstream).not.toHaveBeenCalled();
  });

  it('checks the Delegation Token and binds the proof to the key, token, route and body', async () => {
    const { app } = await setup();
    const agent = await newAgent();
    const other = await newAgent();
    const { token } = await mint(app, agent);
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => issueResponse());

    const invalidToken = await operate(app, agent, 'invalid-token');
    expect(invalidToken.status).toBe(401);
    expect(invalidToken.body.error).toBe('invalid_token');

    const htu = `${BASE}/exercise`;
    for (const proof of [
      createDpopProof(other, 'POST', htu, token, BODY),
      createDpopProof(agent, 'POST', `${BASE}/api/v1/use`, token, BODY),
      createDpopProof(agent, 'POST', htu, 'another-token', BODY),
      createDpopProof(agent, 'POST', htu, token, { ...BODY, parameters: { number: 43 } }),
    ]) {
      const response = await submit(app, token, proof, BODY);
      expect(response.status).toBe(401);
      expect(response.body.error).toBe('invalid_dpop_proof');
    }
    expect(upstream).not.toHaveBeenCalled();

    const proof = createDpopProof(agent, 'POST', htu, token, BODY);
    expect((await submit(app, token, proof, BODY)).status).toBe(200);
    const repeated = await submit(app, token, proof, BODY);
    expect(repeated.status).toBe(401);
    expect(repeated.body.error).toBe('invalid_dpop_proof');
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('requires the provider, live scopes and catalogue capability including its resource', async () => {
    const { app, vault } = await setup({ allowAgentsWithoutPermission: false, allowUnclassifiedBrokerCalls: true });
    const agent = await newAgent();
    for (const [service, allowedScopes] of [['github', SCOPES], ['google', [DRIVE]]] as const) {
      await vault.createPermission!({
        agentId: agent.did, connectionId: service, allowedScopes: [...allowedScopes],
        delegatable: false, maxDelegationDepth: 0, requiresApproval: false, createdBy: 'admin',
      });
    }
    await vault.store({ provider: 'google', userId: 'alice', accessToken: 'google-fixture-token', scopes: [DRIVE] });
    const crossProvider = await delegateAs(app, agent, { service: 'google', user_id: 'alice', scopes: [DRIVE] }, { bearer: TOKEN, base: BASE });
    expect(crossProvider.status).toBe(200);
    const { token } = await mint(app, agent);
    const listing = await mint(app, agent, { authorization_details: details('github.issues.list') });
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => issueResponse());

    const wrongProvider = await operate(app, agent, crossProvider.body.access_token);
    expect(wrongProvider.status).toBe(403);
    expect(wrongProvider.body.error).toBe('exercise_not_supported');
    const wrongResource = await operate(app, agent, token, { ...BODY, resource: { owner: 'acme', repo: 'another' } });
    expect(wrongResource.status).toBe(403);
    expect(wrongResource.body.error).toBe('capability_denied');
    const wrongOperation = await operate(app, agent, listing.token);
    expect(wrongOperation.status).toBe(403);
    expect(wrongOperation.body.error).toBe('capability_denied');

    const permission = await vault.getPermission!(agent.did, 'github');
    expect(permission).not.toBeNull();
    const narrowed = await request(app).patch(`/admin/permissions/${permission!.id}`)
      .set('Authorization', `Bearer ${ADMIN}`).send({ allowedScopes: ['read:user'] });
    expect(narrowed.status).toBe(200);
    const wrongScope = await operate(app, agent, token);
    expect(wrongScope.status).toBe(403);
    expect(wrongScope.body.error).toBe('scope_insufficient');
    expect(upstream).not.toHaveBeenCalled();
  });

  it('shares the call budget and observes subsequent delegation revocation', async () => {
    const { app } = await setup();
    const agent = await newAgent();
    const { token, delegationId } = await mint(app, agent, { constraints: [{ key: 'max_calls', max_lifetime: 1 }] });
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => issueResponse());

    expect((await exerciseAs(app, agent, token, { url: ISSUE_URL, method: 'GET' }, { base: BASE })).status).toBe(200);
    const refused = await operate(app, agent, token);
    expect(refused.status).toBe(403);
    expect(refused.body).toMatchObject({ error: 'cumulative_constraint_exceeded', constraint: 'max_calls' });

    const revoked = await request(app).delete(`/api/v1/delegations/${delegationId}`)
      .query({ user_id: 'alice' }).set('Authorization', `Bearer ${TOKEN}`);
    expect(revoked.status).toBe(200);
    const afterRevocation = await operate(app, agent, token);
    expect(afterRevocation.status).toBe(401);
    expect(afterRevocation.body.error).toBe('delegation_revoked');
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('returns an upstream redirect without following it', async () => {
    const { app } = await setup();
    const agent = await newAgent();
    const { token } = await mint(app, agent);
    const upstream = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(new Response(null, {
      status: 302, headers: { location: 'https://example.test/elsewhere' },
    }));

    const response = await operate(app, agent, token);
    expect(response.status).toBe(200);
    expect(response.body).toEqual({ status: 302, ok: false, contentType: '', body: '' });
    expect(upstream).toHaveBeenCalledExactlyOnceWith(ISSUE_URL, expect.objectContaining({ redirect: 'manual' }));
  });

  it('restores a current credential after restart and refuses an expired one without refreshing', async () => {
    const { app, vault, config } = await setup();
    const agent = await newAgent();
    const { token } = await mint(app, agent);
    const restarted = createServer(config);
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => issueResponse());
    const wrongTarget = createDpopProof(agent, 'POST', `${BASE}/api/v1/use`, token, BODY);
    expect((await submit(restarted.app, token, wrongTarget, BODY)).status).toBe(401);
    expect(upstream).not.toHaveBeenCalled();
    expect((await operate(restarted.app, agent, token)).status).toBe(200);

    await vault.store({
      provider: 'github', userId: 'alice', accessToken: 'expired-fixture-token', refreshToken: 'fixture-refresh',
      expiresAt: new Date(Date.now() - 60_000), scopes: SCOPES,
    });
    const expired = await operate(restarted.app, agent, token);
    expect(expired.status).toBe(401);
    expect(expired.body.error).toBe('invalid_token');
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('requires a bound Txn-Token from a workload whose domain requires one', async () => {
    const domain = trustDomain('exercise.example');
    const workload = domain.workload();
    const issuer = txnIssuer(domain.name);
    const { app, agent, vault } = await wimseServer({
      domains: [domain], mapSubject: () => workload.subject,
      config: { providers: [GITHUB_PROVIDER, { slug: 'google', clientId: 'id', clientSecret: 'secret', defaultScopes: [] }] },
      txnTokens: { [domain.name]: issuer.trust({ scopeMap: { github: { 'issues.read': ['repo'] } } }) },
    });
    await vault.store({ provider: 'github', userId: 'default', accessToken: 'github-fixture-token', scopes: ['repo'] });
    await vault.createPermission!({
      agentId: agent.did, connectionId: 'github', allowedScopes: ['repo'], maxDelegationDepth: 0,
      delegatable: false, requiresApproval: false, createdBy: 'admin',
    });
    const transaction = issuer.mint({ scope: 'issues.read' });
    const minted = await delegateWithHttpSig(app, agent, workload, {
      service: 'github', scopes: ['repo'], authorization_details: details(),
    }, { 'txn-token': transaction });
    expect(minted.status).toBe(200);
    const token: unknown = minted.body.access_token;
    assert(typeof token === 'string');
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => issueResponse());
    const body = JSON.stringify(BODY);
    const call = (headers: Record<string, string>) => send(app, 'post', '/exercise', httpSigHeaders(workload, 'POST', '/exercise', {
      body,
      headers: {
        'content-type': 'application/json', authorization: `DPoP ${token}`,
        dpop: createDpopProof(agent, 'POST', `${BASE}/exercise`, token, BODY), ...headers,
      },
    }), body);

    expect((await call({})).status).toBe(400);
    expect(upstream).not.toHaveBeenCalled();
    expect((await call({ 'txn-token': transaction })).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
    const events = vault.queryAuditEvents({ limit: 20 });
    expect(events.find((event) => event.metadata?.brokered === true)?.metadata).toMatchObject({
      txn: expect.any(String), workload: { subject: workload.subject, trustDomain: domain.name, proof: 'http-sig' },
    });
  });
});
