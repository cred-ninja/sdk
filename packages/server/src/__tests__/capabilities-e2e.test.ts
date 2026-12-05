/**
 * Capabilities end to end: a Delegation Token narrowed to catalogue
 * operations and resources is held to them at exercise, and a child can
 * never widen them.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import request from 'supertest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import { createServer } from '../server.js';
import type { ServerConfig } from '../config.js';
import { newAgent, delegateAs, exerciseAs, actorTokenFor, type App, type AgentIdentity } from './token-helpers.js';

const TOKEN = `cred_at_${crypto.randomBytes(32).toString('hex')}`;
const BASE = 'http://localhost:3456';
const DRIVE = 'https://www.googleapis.com/auth/drive.readonly';
const FILE_URL = (id: string) => `https://www.googleapis.com/drive/v3/files/${id}`;
const dirs: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

async function setup(agents: AgentIdentity[] = []) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-cap-'));
  dirs.push(dir);
  const config: ServerConfig = {
    port: 0, host: '127.0.0.1', vaultPassphrase: 'test-passphrase-not-for-production', vaultStorage: 'sqlite',
    vaultPath: path.join(dir, 'vault.sqlite'), tofuStorage: 'file', tofuPath: path.join(dir, 'tofu.json'),
    adminToken: `cred_admin_${crypto.randomBytes(32).toString('hex')}`, agentToken: TOKEN, allowAgentsWithoutPermission: true,
    providers: [{ slug: 'google', clientId: 'cid', clientSecret: 'secret', defaultScopes: [DRIVE] }],
    redirectBaseUri: BASE,
  };
  const { app, vault } = createServer(config);
  await vault.init();
  await vault.store({ provider: 'google', userId: 'alice', accessToken: 'ya29.cap', expiresAt: new Date(Date.now() + 3600_000), scopes: [DRIVE] });
  for (const agent of agents) {
    await vault.createPermission!({
      agentId: agent.did, connectionId: 'google', allowedScopes: [DRIVE],
      delegatable: true, maxDelegationDepth: 3, requiresApproval: false, createdBy: 'admin',
    });
  }
  return app;
}

const fileOnly = (id: string) => [{ type: 'cred_delegation', provider: 'google', operations: ['drive.files.get'], resources: [`file:${id}`] }];

function mockUpstream() {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
}

function claimsOf(jws: string) {
  return JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8'));
}

async function delegateFile(app: App, agent: AgentIdentity, id = 'abc') {
  return delegateAs(app, agent, { service: 'google', user_id: 'alice', scopes: [DRIVE], authorization_details: fileOnly(id) }, { bearer: TOKEN, base: BASE });
}

describe('capabilities at issuance', () => {
  it('carries the requested capabilities in the token and the consent', async () => {
    const agent = await newAgent();
    const app = await setup();
    const res = await delegateFile(app, agent);
    expect(res.status).toBe(200);
    expect(claimsOf(res.body.access_token).authorization_details).toEqual(fileOnly('abc'));
  });

  it('carries a UTC capability deadline and rejects invalid deadlines', async () => {
    const agent = await newAgent();
    const app = await setup();
    const expires = new Date(Date.now() + 60_000).toISOString();
    for (const value of [
      expires,
      '2026-02-30T00:00:00Z',
      '2030-01-01T24:00:00Z',
      '2030-01-01T00:00:00+01:00',
      '2030-01-01T00:00:00.1234Z',
      2_000_000_000,
    ]) {
      const details = [{ ...fileOnly('abc')[0], expires: value }];
      const res = await delegateAs(app, agent, { service: 'google', user_id: 'alice', scopes: [DRIVE], authorization_details: details }, { bearer: TOKEN, base: BASE });
      if (value === expires) {
        expect(res.status).toBe(200);
        expect(claimsOf(res.body.access_token).authorization_details).toEqual(details);
      } else {
        expect(res.status).toBe(400);
        expect(res.body.error).toBe('invalid_authorization_details');
        expect(res.body.access_token).toBeUndefined();
      }
    }
  });

  it('refuses an unknown operation or an unsupported resource kind', async () => {
    const agent = await newAgent();
    const app = await setup();
    for (const details of [
      [{ type: 'cred_delegation', provider: 'google', operations: ['drive.files.delete'] }],
      [{ type: 'cred_delegation', provider: 'google', operations: ['drive.files.list'], resources: ['folder:abc'] }],
    ]) {
      const res = await delegateAs(app, agent, { service: 'google', user_id: 'alice', scopes: [DRIVE], authorization_details: details }, { bearer: TOKEN, base: BASE });
      expect(res.status).toBe(400);
      expect(res.body.error).toBe('invalid_authorization_details');
    }
  });
});

describe('capabilities at exercise', () => {
  it('refuses an expired capability on a live delegation token', async () => {
    const agent = await newAgent();
    const app = await setup();
    const expired = { ...fileOnly('abc')[0], expires: new Date(Date.now() - 1000).toISOString() };
    const delegated = await delegateAs(app, agent, {
      service: 'google', user_id: 'alice', scopes: [DRIVE], authorization_details: [expired, ...fileOnly('xyz')],
    }, { bearer: TOKEN, base: BASE });
    expect(delegated.status).toBe(200);
    const token = delegated.body.access_token;
    expect(claimsOf(token).exp * 1000).toBeGreaterThan(Date.now());
    const response = await exerciseAs(app, agent, token, { url: FILE_URL('abc'), method: 'GET' }, { base: BASE });
    expect(response.status).toBe(403);
    expect(response.body.error).toBe('capability_denied');
  });

  it('allows the named operation on the named file only', async () => {
    const agent = await newAgent();
    const app = await setup();
    const token = (await delegateFile(app, agent)).body.access_token;
    const upstream = mockUpstream();
    expect((await exerciseAs(app, agent, token, { url: FILE_URL('abc'), method: 'GET' }, { base: BASE })).status).toBe(200);
    const otherFile = await exerciseAs(app, agent, token, { url: FILE_URL('xyz'), method: 'GET' }, { base: BASE });
    expect(otherFile.status).toBe(403);
    expect(otherFile.body.error).toBe('capability_denied');
    const listing = await exerciseAs(app, agent, token, { url: 'https://www.googleapis.com/drive/v3/files', method: 'GET' }, { base: BASE });
    expect(listing.status).toBe(403);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('never lets a method override run a method the capability does not name', async () => {
    const agent = await newAgent();
    const app = await setup();
    const token = (await delegateFile(app, agent)).body.access_token;
    const upstream = mockUpstream();
    const viaHeader = await exerciseAs(app, agent, token, {
      url: FILE_URL('abc'), method: 'GET', extra_headers: { 'X-HTTP-Method-Override': 'DELETE' },
    }, { base: BASE });
    expect(viaHeader.status).toBe(400);
    expect(viaHeader.body.error).toBe('invalid_request');
    for (const key of ['$httpMethod', '_HttpMethod', '_method', 'X-HTTP-Method-Override', 'method']) {
      const viaQuery = await exerciseAs(app, agent, token, { url: `${FILE_URL('abc')}?${key}=DELETE`, method: 'GET' }, { base: BASE });
      expect(viaQuery.status).toBe(400);
    }
    expect(upstream).not.toHaveBeenCalled();
  });

  it('keeps a token issued without capabilities as broad as its scopes', async () => {
    const agent = await newAgent();
    const app = await setup();
    const token = (await delegateAs(app, agent, { service: 'google', user_id: 'alice', scopes: [DRIVE] }, { bearer: TOKEN, base: BASE })).body.access_token;
    mockUpstream();
    expect((await exerciseAs(app, agent, token, { url: FILE_URL('xyz'), method: 'GET' }, { base: BASE })).status).toBe(200);
  });
});

describe('capabilities across sub-delegation', () => {
  async function subdelegate(app: App, parentReceipt: string, delegator: AgentIdentity, child: AgentIdentity, body: Record<string, unknown> = {}) {
    return request(app).post('/api/v1/subdelegate').set('Authorization', `Bearer ${TOKEN}`).send({
      parent_receipt: parentReceipt, actor_token: actorTokenFor(delegator, '/api/v1/subdelegate', BASE),
      agent_did: child.did, service: 'google', user_id: 'alice', scopes: [DRIVE], ...body,
    });
  }

  it('passes a narrowed parent\'s capabilities down unchanged', async () => {
    const [root, child] = [await newAgent(), await newAgent()];
    const app = await setup([root, child]);
    const parent = await delegateFile(app, root);
    const sub = await subdelegate(app, parent.body.receipt, root, child);
    expect(sub.status).toBe(200);
    expect(claimsOf(sub.body.access_token).authorization_details).toEqual(fileOnly('abc'));
    mockUpstream();
    expect((await exerciseAs(app, child, sub.body.access_token, { url: FILE_URL('xyz'), method: 'GET' }, { base: BASE })).status).toBe(403);
  });

  it('inherits an omitted deadline and refuses a later deadline through multiple hops', async () => {
    const [root, child, grandchild] = await Promise.all([newAgent(), newAgent(), newAgent()]);
    const app = await setup([root, child, grandchild]);
    const base = fileOnly('abc')[0];
    const now = Date.now();
    const expires = new Date(now + 60_000).toISOString();
    const ancestor = await delegateAs(app, root, {
      service: 'google', user_id: 'alice', scopes: [DRIVE], authorization_details: [
        { ...base, expires },
        { ...base, expires: new Date(now + 30_000).toISOString() },
        { ...fileOnly('xyz')[0], expires: new Date(now + 90_000).toISOString() },
      ],
    }, { bearer: TOKEN, base: BASE });
    expect(ancestor.status).toBe(200);
    const inherited = await subdelegate(app, ancestor.body.receipt, root, child, { authorization_details: [base] });
    expect(inherited.status).toBe(200);
    expect(claimsOf(inherited.body.access_token).authorization_details).toEqual([{ ...base, expires }]);

    const later = new Date(Date.parse(expires) + 1000).toISOString();
    const widened = await subdelegate(app, inherited.body.receipt, child, grandchild, { authorization_details: [{ ...base, expires: later }] });
    expect(widened.status).toBe(403);
    expect(widened.body.error).toBe('capability_escalation_denied');

    const earlier = new Date(Date.parse(expires) - 1000).toISOString();
    const narrowed = await subdelegate(app, inherited.body.receipt, child, grandchild, { authorization_details: [{ ...base, expires: earlier }] });
    expect(narrowed.status).toBe(200);
    expect(claimsOf(narrowed.body.access_token).authorization_details).toEqual([{ ...base, expires: earlier }]);
  });

  it('refuses a destination prefix that only extends its parent\'s mid-segment', async () => {
    const [root, child] = [await newAgent(), await newAgent()];
    const app = await setup([root, child]);
    const parent = await delegateAs(app, root, {
      service: 'google', user_id: 'alice', scopes: [DRIVE], constraints: [{ key: 'destination', prefix: FILE_URL('a') }],
    }, { bearer: TOKEN, base: BASE });
    expect(parent.status).toBe(200);
    const wider = await subdelegate(app, parent.body.receipt, root, child, { constraints: [{ key: 'destination', prefix: FILE_URL('abc') }] });
    expect(wider.status).toBe(403);
    expect(wider.body.error).toBe('constraint_escalation_denied');
    const narrower = await subdelegate(app, parent.body.receipt, root, child, { constraints: [{ key: 'destination', prefix: `${FILE_URL('a')}/export` }] });
    expect(narrower.status).toBe(200);
  });

  it('refuses a child that asks for more than its parent', async () => {
    const [root, child] = [await newAgent(), await newAgent()];
    const app = await setup([root, child]);
    const parent = await delegateFile(app, root);
    for (const details of [fileOnly('xyz'), [{ type: 'cred_delegation', provider: 'google', operations: [DRIVE] }]]) {
      const sub = await subdelegate(app, parent.body.receipt, root, child, { authorization_details: details });
      expect(sub.status).toBe(403);
      expect(sub.body.error).toBe('capability_escalation_denied');
    }
  });
});

describe('GitHub capabilities end to end', () => {
  async function githubSetup(extra: Partial<ServerConfig> = {}) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-cap-gh-'));
    dirs.push(dir);
    const { app, vault } = createServer({
      port: 0, host: '127.0.0.1', vaultPassphrase: 'test-passphrase-not-for-production', vaultStorage: 'sqlite',
      vaultPath: path.join(dir, 'vault.sqlite'), tofuStorage: 'file', tofuPath: path.join(dir, 'tofu.json'),
      adminToken: `cred_admin_${crypto.randomBytes(32).toString('hex')}`, agentToken: TOKEN, allowAgentsWithoutPermission: true,
      providers: [{ slug: 'github', clientId: 'cid', clientSecret: 'secret', defaultScopes: ['repo'] }],
      redirectBaseUri: BASE, ...extra,
    });
    await vault.init();
    await vault.store({ provider: 'github', userId: 'alice', accessToken: 'gho_cap', scopes: ['repo', 'read:user'] });
    return app;
  }
  const delegateGh = (app: App, agent: AgentIdentity, details: unknown, extra: Record<string, unknown> = {}) => delegateAs(app, agent, {
    service: 'github', user_id: 'alice', scopes: ['repo', 'read:user'], authorization_details: details, ...extra,
  }, { bearer: TOKEN, base: BASE });

  it('holds a repository-narrowed token to that repository and those operations', async () => {
    const agent = await newAgent();
    const app = await githubSetup();
    const minted = await delegateGh(app, agent, [{ type: 'cred_delegation', provider: 'github', operations: ['github.issues.create'], resources: ['repo:acme/app'] }]);
    expect(minted.status).toBe(200);
    const upstream = mockUpstream();
    const call = (method: string, url: string) => exerciseAs(app, agent, minted.body.access_token, { url, method, ...(method === 'POST' ? { body: { title: 't' } } : {}) }, { base: BASE });
    expect((await call('POST', 'https://api.github.com/repos/Acme/App/issues')).status).toBe(200);
    expect((await call('POST', 'https://api.github.com/repos/victim/secret/issues')).status).toBe(403);
    expect((await call('DELETE', 'https://api.github.com/repos/acme/app')).status).toBe(403);
    expect((await call('GET', 'https://api.github.com/user')).status).toBe(403);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('refuses at issuance a scope operation beside a narrowed one, which would widen it', async () => {
    const agent = await newAgent();
    const app = await githubSetup();
    const res = await delegateGh(app, agent, [
      { type: 'cred_delegation', provider: 'github', operations: ['github.issues.list'], resources: ['repo:a/b'] },
      { type: 'cred_delegation', provider: 'github', operations: ['read:user'] },
    ]);
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('invalid_authorization_details');
  });

  it('refuses capabilities on a raw token instead of dropping them', async () => {
    const agent = await newAgent();
    const app = await githubSetup({ allowRawTokens: true });
    const res = await delegateGh(app, agent, [{ type: 'cred_delegation', provider: 'github', operations: ['github.issues.list'], resources: ['repo:a/b'] }], { token_format: 'raw' });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('invalid_authorization_details');
    expect(JSON.stringify(res.body)).not.toContain('gho_cap');
  });
});
