/**
 * Consent and CIBA (draft-sweeney-wimse-credential-delegation-02 Section 8):
 * approval-required permissions, the agent's CIBA poll flow, the built-in
 * approval page and the admin approver, consent reuse and re-consent, a
 * security event, and consent retention.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import request from 'supertest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto, { generateKeyPairSync, sign } from 'crypto';
import { createServer as createHttpServer } from 'node:http';
import { once } from 'node:events';
import { exportJWK, SignJWT } from 'jose';
import { createDpopProof } from '@credninja/sdk';
import { CredGuard, scopeFilterPolicy } from '@credninja/guard';
import { createServer } from '../server.js';
import type { ServerConfig } from '../config.js';
import { newAgent, delegateAs, exerciseAs, type App, type AgentIdentity } from './token-helpers.js';

const TOKEN = `cred_at_${crypto.randomBytes(32).toString('hex')}`;
const ADMIN = `cred_admin_${crypto.randomBytes(32).toString('hex')}`;
const BASE = 'http://localhost:3456';
const WEBHOOK = 'https://hooks.example/approvals';
const USERINFO = 'https://www.googleapis.com/oauth2/v3/userinfo';
const dirs: string[] = [];

afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of dirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

async function setup(
  agent: AgentIdentity,
  approver: 'subject' | 'admin' | 'both' | null,
  extra: Partial<ServerConfig> = {},
) {
  const dir = extra.vaultPath ? path.dirname(extra.vaultPath) : fs.mkdtempSync(path.join(os.tmpdir(), 'cred-ciba-'));
  if (!extra.vaultPath) dirs.push(dir);
  const server = createServer({
    port: 0, host: '127.0.0.1', vaultPassphrase: 'test-passphrase-not-for-production', vaultStorage: 'sqlite',
    vaultPath: path.join(dir, 'vault.sqlite'), tofuStorage: 'file', tofuPath: path.join(dir, 'tofu.json'),
    adminToken: ADMIN, agentToken: TOKEN,
    providers: [{ slug: 'google', clientId: 'cid', clientSecret: 'secret', defaultScopes: ['openid', 'email'] }],
    redirectBaseUri: BASE, approvalWebhookUrl: WEBHOOK, ...extra,
  });
  await server.vault.init();
  await server.vault.store({ provider: 'google', userId: 'alice', accessToken: 'ya29.ciba', expiresAt: new Date(Date.now() + 3600_000), scopes: ['openid', 'email'] });
  if (approver) {
    await server.vault.createPermission!({
      agentId: agent.did, connectionId: 'google', allowedScopes: ['openid', 'email'],
      delegatable: false, maxDelegationDepth: 0, requiresApproval: true, approver, createdBy: 'admin',
    });
  }
  return server;
}

/** Capture webhook posts; answer upstream API calls with a small JSON body. */
function mockNetwork() {
  const hooks: Array<Record<string, any>> = [];
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (url, init) => {
    if (String(url) === WEBHOOK) {
      hooks.push(JSON.parse(String(init?.body)));
      return new Response(null, { status: 204 });
    }
    return new Response('{"sub":"alice"}', { status: 200, headers: { 'content-type': 'application/json' } });
  });
  return hooks;
}

const delegate = (app: App, agent: AgentIdentity, scopes = ['openid']) =>
  delegateAs(app, agent, { service: 'google', user_id: 'alice', scopes }, { bearer: TOKEN, base: BASE });

function bcAuthorize(app: App, agent: AgentIdentity, body: Record<string, unknown> = {}) {
  return request(app).post('/bc-authorize').set('Authorization', `Bearer ${TOKEN}`)
    .set('DPoP', createDpopProof(agent, 'POST', `${BASE}/bc-authorize`))
    .send({ login_hint: 'alice', service: 'google', agent_did: agent.did, scopes: ['openid'], binding_message: 'K7-42', ...body });
}

function poll(app: App, agent: AgentIdentity, authReqId: string) {
  return request(app).post('/api/v1/token').set('Authorization', `Bearer ${TOKEN}`)
    .set('DPoP', createDpopProof(agent, 'POST', `${BASE}/api/v1/token`))
    .send({ grant_type: 'urn:openid:params:grant-type:ciba', auth_req_id: authReqId });
}

async function approveViaLink(app: App, approveUrl: string, decision: 'approve' | 'deny') {
  const url = new URL(approveUrl);
  const page = await request(app).get(`${url.pathname}${url.search}`);
  expect(page.status).toBe(200);
  expect(page.text).toContain('K7-42');
  return request(app).post(url.pathname).type('form').send({ sig: url.searchParams.get('sig'), decision });
}

const claimsOf = (jws: string) => JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8'));

describe('Cred CIBA poll profile', () => {
  it('withholds the agent DID from Guard and refuses authorization before notifying the subject when the algorithm is excluded', async () => {
    const agent = await newAgent();
    const seen: Array<string | undefined> = [];
    const guard = new CredGuard({ policies: [{
      name: 'record-did',
      evaluate: (ctx) => {
        seen.push(ctx.agentDid);
        return { decision: 'ALLOW', policy: 'record-did' };
      },
    }] });
    const { app } = await setup(agent, 'subject', { guard, dpopAcceptedAlgs: ['ES256'] });
    const hooks = mockNetwork();
    const denied = await bcAuthorize(app, agent);
    expect(denied.status).toBe(401);
    expect(denied.body.error).toBe('invalid_dpop_proof');
    expect(denied.headers['www-authenticate']).toBe('DPoP error="invalid_dpop_proof", algs="ES256"');
    expect(seen).toEqual([undefined]);
    expect(hooks).toHaveLength(0);
  });

  it('advertises the Cred approval endpoints through agent discovery', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'admin');
    const response = await request(app).get('/api/v1/providers').set('Authorization', `Bearer ${TOKEN}`);
    expect(response.status).toBe(200);
    expect(response.body.approval).toEqual({
      profile: 'cred-ciba-poll-v1',
      backchannel_authentication_endpoint: `${BASE}/bc-authorize`,
      token_endpoint: `${BASE}/api/v1/token`,
      grant_type: 'urn:openid:params:grant-type:ciba',
      approval_state: 'process',
    });
  });

  it('validates the request and returns pending, slow-down, and expiration over HTTP', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'admin');
    const invalid = await bcAuthorize(app, agent, { binding_message: 'a'.repeat(101) });
    expect(invalid.status).toBe(400);
    expect(invalid.body.error).toBe('invalid_binding_message');

    const asked = await bcAuthorize(app, agent);
    expect(asked.status).toBe(200);
    const { auth_req_id: authReqId, expires_in: expiresIn } = asked.body;
    expect((await poll(app, agent, authReqId)).body.error).toBe('authorization_pending');
    expect((await poll(app, agent, authReqId)).body.error).toBe('slow_down');

    vi.spyOn(Date, 'now').mockReturnValue(Date.now() + (expiresIn + 1) * 1000);
    const expired = await poll(app, agent, authReqId);
    expect(expired.status).toBe(400);
    expect(expired.body.error).toBe('expired_token');
  });

  it('requires a new approval request after restart with the same vault', async () => {
    const agent = await newAgent();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-ciba-restart-'));
    dirs.push(dir);
    const paths = { vaultPath: path.join(dir, 'vault.sqlite'), tofuPath: path.join(dir, 'tofu.json') };
    const original = await setup(agent, 'admin', paths);
    const asked = await bcAuthorize(original.app, agent);
    expect(asked.status).toBe(200);

    const restarted = await setup(agent, null, paths);
    const polled = await poll(restarted.app, agent, asked.body.auth_req_id);
    expect(polled.status).toBe(400);
    expect(polled.body.error).toBe('invalid_grant');
    expect((await bcAuthorize(restarted.app, agent)).status).toBe(200);
  });
});

describe('external CIBA over HTTP', () => {
  const key = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const otherKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const clientId = 'approval-client';
  const clientSecret = 'fixture-client-secret';
  const tokenCases = [
    { name: 'valid ID token', valid: true },
    { name: 'missing ID token', missing: true },
    { name: 'different subject', claims: { sub: 'another-user' } },
    { name: 'different audience', claims: { aud: 'another-client' } },
    { name: 'different authorized party', claims: { azp: 'another-client' } },
    { name: 'different issuer', claims: { iss: 'https://other.example' } },
    { name: 'expired ID token', claims: { exp: 1 } },
    { name: 'stale issuance', claims: { iat: 1 } },
    { name: 'untrusted signing key', untrusted: true },
  ];

  it.each(tokenCases)('handles $name before recording approval', async (testCase) => {
    const jwk = { ...await exportJWK(key.publicKey), kid: 'fixture-rsa', use: 'sig', alg: 'RS256' };
    const requests: Array<{ url: string | undefined; body: URLSearchParams; authorization: string | undefined }> = [];
    let idToken: string | undefined;
    const op = createHttpServer(async (req, res) => {
      req.setEncoding('utf8');
      let body = '';
      for await (const chunk of req) body += chunk;
      requests.push({ url: req.url, body: new URLSearchParams(body), authorization: req.headers.authorization });
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/bc') res.end(JSON.stringify({ auth_req_id: 'op-request', expires_in: 30, interval: 1 }));
      else if (req.url === '/token') res.end(JSON.stringify({ id_token: idToken }));
      else if (req.url === '/keys') res.end(JSON.stringify({ keys: [jwk] }));
      else { res.statusCode = 404; res.end('{}'); }
    });
    op.listen(0, '127.0.0.1');
    await once(op, 'listening');
    try {
      const address = op.address();
      if (!address || typeof address === 'string') throw new Error('Missing OP fixture port');
      const issuer = `http://127.0.0.1:${address.port}`;
      const agent = await newAgent();
      const { app, vault } = await setup(agent, 'subject', {
        approvalWebhookUrl: undefined,
        cibaProvider: {
          backchannelAuthenticationEndpoint: `${issuer}/bc`,
          tokenEndpoint: `${issuer}/token`,
          jwksUri: `${issuer}/keys`,
          issuer,
          clientId,
          clientSecret,
        },
      });
      if (!testCase.missing) {
        const now = Math.floor(Date.now() / 1000);
        idToken = await new SignJWT({ iss: issuer, sub: 'alice', aud: clientId, iat: now, exp: now + 60, ...testCase.claims })
          .setProtectedHeader({ alg: 'RS256', kid: jwk.kid })
          .sign(testCase.untrusted ? otherKey.privateKey : key.privateKey);
      }

      const asked = await bcAuthorize(app, agent);
      expect(asked.status).toBe(200);
      const authReqId = asked.body.auth_req_id;
      const issued = await vi.waitFor(async () => {
        const result = await poll(app, agent, authReqId);
        if (testCase.valid) expect(result.body.token_type).toBe('DPoP');
        else expect(result.body.error).toBe('access_denied');
        return result;
      }, { interval: 100, timeout: 4_000 });

      if (testCase.valid) {
        const consent = await vault.getConsent(claimsOf(issued.body.access_token).consent_id);
        expect(consent).toMatchObject({ source: 'ciba', subject: 'alice', agentDid: agent.did });
        expect((await poll(app, agent, authReqId)).body.error).toBe('invalid_grant');
      } else {
        expect(issued.body.access_token).toBeUndefined();
        expect((await delegate(app, agent)).body.error).toBe('approval_required');
      }
      const [start, token] = requests;
      const clientAuth = `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString('base64')}`;
      expect(start).toMatchObject({ url: '/bc', authorization: clientAuth });
      expect(Object.fromEntries(start.body)).toEqual({ scope: 'openid', login_hint: 'alice', binding_message: 'K7-42' });
      expect(token).toMatchObject({ url: '/token', authorization: clientAuth });
      expect(Object.fromEntries(token.body)).toEqual({ grant_type: 'urn:openid:params:grant-type:ciba', auth_req_id: 'op-request' });
      expect(requests.filter((r) => r.url === '/keys')).toEqual(testCase.missing ? [] : [
        expect.objectContaining({ authorization: undefined }),
      ]);
    } finally {
      const closed = once(op, 'close');
      op.close();
      await closed;
    }
  });
});

describe('approval-required permissions', () => {
  it('refuse a direct delegation and point at the CIBA endpoint', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'subject');
    mockNetwork();
    const res = await delegate(app, agent);
    expect(res.status).toBe(403);
    expect(res.body).toMatchObject({ error: 'approval_required', backchannel_authentication_endpoint: `${BASE}/bc-authorize` });
  });

  it('end the request and say so when the subject\'s channel fails', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'subject');
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('webhook unreachable'));
    const res = await bcAuthorize(app, agent);
    expect(res.status).toBe(502);
    expect(res.body.error).toBe('approval_unavailable');
  });

  it('refuse an approval request when no channel can ask the subject', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'subject', { approvalWebhookUrl: undefined });
    const res = await bcAuthorize(app, agent);
    expect(res.status).toBe(503);
  });
});

describe('the subject approves through the built-in page', () => {
  it('issues the token on approval, records a CIBA consent, and reuses it until asked for more', async () => {
    const agent = await newAgent();
    const { app, vault } = await setup(agent, 'subject', { dpopAcceptedAlgs: ['EdDSA'] });
    const hooks = mockNetwork();
    const asked = await bcAuthorize(app, agent);
    expect(asked.status).toBe(200);
    expect(asked.body).toMatchObject({ auth_req_id: expect.any(String), interval: 5 });
    expect((await poll(app, agent, asked.body.auth_req_id)).body.error).toBe('authorization_pending');
    expect(hooks).toHaveLength(1);
    expect(hooks[0]).toMatchObject({ type: 'cred.approval_requested', subject: 'alice', agent_did: agent.did, binding_message: 'K7-42' });

    expect((await approveViaLink(app, hooks[0]!.approve_url, 'approve')).status).toBe(200);
    expect((await approveViaLink(app, hooks[0]!.approve_url, 'approve').catch(() => ({ status: 404 }))).status).not.toBe(200);

    const issued = await poll(app, agent, asked.body.auth_req_id);
    expect(issued.status).toBe(200);
    expect(issued.body.token_type).toBe('DPoP');
    const consent = await vault.getConsent(claimsOf(issued.body.access_token).consent_id);
    expect(consent).toMatchObject({ source: 'ciba', subject: 'alice', agentDid: agent.did });
    expect((await poll(app, agent, asked.body.auth_req_id)).body.error).toBe('invalid_grant');

    expect((await delegate(app, agent)).status).toBe(200);
    expect((await delegate(app, agent, ['openid', 'email'])).body.error).toBe('approval_required');
  });

  it('reports a denial to the polling agent', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'subject');
    const hooks = mockNetwork();
    const asked = await bcAuthorize(app, agent);
    await approveViaLink(app, hooks[0]!.approve_url, 'deny');
    expect((await poll(app, agent, asked.body.auth_req_id)).body.error).toBe('access_denied');
  });

  it('answers only the agent whose key asked', async () => {
    const [agent, other] = [await newAgent(), await newAgent()];
    const { app } = await setup(agent, 'subject');
    const hooks = mockNetwork();
    const asked = await bcAuthorize(app, agent);
    await approveViaLink(app, hooks[0]!.approve_url, 'approve');
    const stolen = await poll(app, other, asked.body.auth_req_id);
    expect(stolen.status).toBe(401);
    expect(stolen.body.access_token).toBeUndefined();
    expect((await poll(app, agent, asked.body.auth_req_id)).status).toBe(200);
  });

  it('refuses a forged approval link', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'subject');
    const hooks = mockNetwork();
    await bcAuthorize(app, agent);
    const url = new URL(hooks[0]!.approve_url);
    expect((await request(app).get(`${url.pathname}?sig=forged`)).status).toBe(404);
    expect((await request(app).post(url.pathname).type('form').send({ sig: 'forged', decision: 'approve' })).status).toBe(404);
  });
});

describe('an admin approves', () => {
  it('lists the request for admins and issues on their approval, with no subject channel needed', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'admin', { approvalWebhookUrl: undefined });
    mockNetwork();
    const asked = await bcAuthorize(app, agent);
    expect(asked.status).toBe(200);
    const listed = await request(app).get('/admin/approvals').set('Authorization', `Bearer ${ADMIN}`);
    expect(listed.body.approvals.map((a: any) => a.auth_req_id)).toContain(asked.body.auth_req_id);
    expect((await request(app).post(`/admin/approvals/${asked.body.auth_req_id}`).set('Authorization', `Bearer ${TOKEN}`).send({ decision: 'approve' })).status).toBe(401);
    expect((await request(app).post(`/admin/approvals/${asked.body.auth_req_id}`).set('Authorization', `Bearer ${ADMIN}`).send({ decision: 'approve' })).status).toBe(200);
    expect((await poll(app, agent, asked.body.auth_req_id)).status).toBe(200);
  });

  it('needs both the subject and an admin under approver both', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'both');
    const hooks = mockNetwork();
    const asked = await bcAuthorize(app, agent);
    await approveViaLink(app, hooks[0]!.approve_url, 'approve');
    expect((await poll(app, agent, asked.body.auth_req_id)).body.error).toMatch(/authorization_pending|slow_down/);
    await request(app).post(`/admin/approvals/${asked.body.auth_req_id}`).set('Authorization', `Bearer ${ADMIN}`).send({ decision: 'approve' });
    expect((await poll(app, agent, asked.body.auth_req_id)).status).toBe(200);
  });
});

describe('a security event', () => {
  it('revokes consents: issued tokens are refused and the next request asks again', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'subject');
    const hooks = mockNetwork();
    const asked = await bcAuthorize(app, agent);
    await approveViaLink(app, hooks[0]!.approve_url, 'approve');
    const token = (await poll(app, agent, asked.body.auth_req_id)).body.access_token;
    expect((await exerciseAs(app, agent, token, { url: USERINFO, method: 'GET' }, { base: BASE })).status).toBe(200);
    const revoked = await request(app).post('/admin/consents/revoke').set('Authorization', `Bearer ${ADMIN}`)
      .send({ agent_did: agent.did, reason: 'key compromise' });
    expect(revoked.body.revoked_count).toBe(1);
    const refused = await exerciseAs(app, agent, token, { url: USERINFO, method: 'GET' }, { base: BASE });
    expect(refused.status).toBe(401);
    expect(refused.body.error).toBe('consent_revoked');
    expect((await delegate(app, agent)).body.error).toBe('approval_required');
  });
});

describe('consent retention', () => {
  it('refuses a retention under 90 days at startup', async () => {
    const agent = await newAgent();
    await expect(setup(agent, null, { consentRetentionDays: 89 })).rejects.toThrow(/at least 90/);
  });

  it('purges only consents past retention, and audits the purge', async () => {
    const agent = await newAgent();
    const { app, vault, purgeExpiredConsents } = await setup(agent, null, { allowAgentsWithoutPermission: true });
    mockNetwork();
    const minted = await delegate(app, agent);
    const consentId = claimsOf(minted.body.access_token).consent_id;
    expect(await purgeExpiredConsents(Date.now() + 89 * 86_400_000)).toBe(0);
    expect(await purgeExpiredConsents(Date.now() + 91 * 86_400_000)).toBe(1);
    expect(await vault.getConsent(consentId)).toBeNull();
    const events = vault.queryAuditEvents({ limit: 50 }) as Array<{ metadata?: Record<string, unknown> }>;
    expect(events.some((e) => e.metadata?.stage === 'consent_retention_purge' && e.metadata?.count === 1)).toBe(true);
  });

  it('keeps old consent evidence during a live delegation and audits only deleted records', async () => {
    const agent = await newAgent();
    const { app, vault, purgeExpiredConsents } = await setup(agent, 'admin');
    mockNetwork();
    const now = Math.floor(Date.now() / 1000) * 1000;

    vi.useFakeTimers({ toFake: ['Date'], now: now - 91 * 86_400_000 });
    try {
      // Older records can omit expiry and are still eligible for reuse under the existing CIBA policy.
      const oldConsent = await vault.recordConsent({
        id: 'consent_old', subject: 'alice', agentDid: agent.did, service: 'google',
        capabilities: [{ type: 'cred_delegation', provider: 'google', operations: ['openid'] }],
        source: 'ciba', approvedBy: 'admin', expiresAt: null,
        chainContext: { appClientId: 'local', constraints: [], approver: 'admin' },
      });
      const unrelated = await vault.recordConsent({ ...oldConsent, id: 'consent_unrelated', source: 'permission' });
      vi.setSystemTime(now);

      const issued = await delegate(app, agent);
      expect(issued.status).toBe(200);
      const claims = claimsOf(issued.body.access_token);
      expect(claims.consent_id).toBe(oldConsent.id);
      expect((await exerciseAs(app, agent, issued.body.access_token, { url: USERINFO, method: 'GET' }, { base: BASE })).status).toBe(200);

      expect(await purgeExpiredConsents()).toBe(1);
      expect(await vault.getConsent(oldConsent.id)).toEqual(oldConsent);
      expect(await vault.getConsent(unrelated.id)).toBeNull();
      expect(await purgeExpiredConsents(claims.exp * 1000 - 1)).toBe(0);
      expect(await purgeExpiredConsents(claims.exp * 1000)).toBe(1);
      expect(await vault.getConsent(oldConsent.id)).toBeNull();
      const events = vault.queryAuditEvents({ limit: 50 }) as Array<{ metadata?: Record<string, unknown> }>;
      expect(events.filter((event) => event.metadata?.stage === 'consent_retention_purge').map((event) => event.metadata?.count)).toEqual([1, 1]);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('review regressions', () => {
  async function approved(app: App, agent: AgentIdentity, hooks: Array<Record<string, any>>, body: Record<string, unknown> = {}) {
    const asked = await bcAuthorize(app, agent, body);
    expect(asked.status).toBe(200);
    await approveViaLink(app, hooks.at(-1)!.approve_url, 'approve');
    return asked.body.auth_req_id as string;
  }

  it('a revocation ends the approval: after a restore the agent is asked for again', async () => {
    const agent = await newAgent();
    const { app, vault } = await setup(agent, 'subject');
    const hooks = mockNetwork();
    const id = await approved(app, agent, hooks);
    const redeemed = await poll(app, agent, id);
    expect(redeemed.status).toBe(200);
    expect((await delegate(app, agent)).status).toBe(200);

    expect((await request(app).delete(`/api/v1/delegations/${redeemed.body.delegation_id}`).set('Authorization', `Bearer ${TOKEN}`).query({ user_id: 'alice' })).status).toBe(200);
    const permission = await vault.getPermission!(agent.did, 'google');
    const restored = await request(app).post(`/admin/permissions/${permission!.id}/restore`).set('Authorization', `Bearer ${ADMIN}`).send({});
    expect(restored.status).toBe(200);
    expect((await vault.getPermission!(agent.did, 'google'))?.requiresApproval).toBe(true);
    const again = await delegate(app, agent);
    expect(again.status).toBe(403);
    expect(again.body.error).toBe('approval_required');
  });

  it('a redeemed approval is itself an audit event', async () => {
    const agent = await newAgent();
    const { app, vault } = await setup(agent, 'subject');
    const hooks = mockNetwork();
    const id = await approved(app, agent, hooks);
    expect((await poll(app, agent, id)).status).toBe(200);
    const events = vault.queryAuditEvents({ limit: 50 }) as Array<{ metadata?: Record<string, unknown> }>;
    expect(events.some((e) => e.metadata?.stage === 'ciba_redemption')).toBe(true);
  });

  it('with the revocation opt-out, redeeming through a hold is marked', async () => {
    const agent = await newAgent();
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { app, vault } = await setup(agent, 'subject', { allowRedelegationAfterRevocation: true });
    warn.mockRestore();
    const hooks = mockNetwork();
    const id = await approved(app, agent, hooks);
    await vault.recordAgentRevocations([{ agentId: agent.did, service: 'google', userId: 'alice', cause: 'delegation:x', revokedAt: new Date().toISOString() }]);
    expect((await poll(app, agent, id)).status).toBe(200);
    const events = vault.queryAuditEvents({ limit: 50 }) as Array<{ metadata?: Record<string, unknown> }>;
    expect(events.find((e) => e.metadata?.stage === 'ciba_redemption')?.metadata?.enforcementOptOuts).toEqual(['redelegation_after_revocation']);
  });

  it('TOFU fields beside a gated did:key do not step around its approval', async () => {
    const agent = await newAgent();
    const server = await setup(agent, 'subject');
    await server.tofu.init();
    mockNetwork();
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const registration = await server.tofu.registerAgent({
      publicKey: new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }).subarray(-32)), initialScopes: ['openid'],
    });
    const payload = Buffer.from(JSON.stringify({ service: 'google', userId: 'alice', appClientId: 'local', scopes: ['openid'], timestamp: new Date().toISOString() }));
    const res = await delegateAs(server.app, agent, {
      service: 'google', user_id: 'alice', scopes: ['openid'],
      tofu_fingerprint: registration.fingerprint, tofu_payload: payload.toString('base64'), tofu_signature: sign(null, payload, privateKey).toString('base64'),
    }, { bearer: TOKEN, base: BASE });
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('approval_required');
  });

  it('an agent bound to one user cannot ask for another through login_hint', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'subject', {
      agentRequestVerifier: () => ({ ok: true as const, principal: { type: 'custom' as const, principalId: 'agent-1', userId: 'bob' } }),
    });
    const hooks = mockNetwork();
    const res = await bcAuthorize(app, agent);
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('user_id_mismatch');
    expect(hooks).toHaveLength(0);
  });

  it('refuses a suspended agent, and an approval whose agent was revoked before redemption', async () => {
    const agent = await newAgent();
    const { app, vault } = await setup(agent, 'subject');
    const hooks = mockNetwork();
    const now = new Date().toISOString();
    await vault.registerAgent!({ id: 'agt_ciba', did: agent.did, name: 'ciba', fingerprint: 'fp_ciba', scopeCeiling: [], status: 'suspended', createdBy: 'admin', createdAt: now, updatedAt: now });
    const suspended = await bcAuthorize(app, agent);
    expect(suspended.status).toBe(403);
    expect(suspended.body.error).toBe('agent_suspended');

    const other = await newAgent();
    const second = await setup(other, 'subject');
    await second.vault.registerAgent!({ id: 'agt_other', did: other.did, name: 'other', fingerprint: 'fp_other', scopeCeiling: [], status: 'active', createdBy: 'admin', createdAt: now, updatedAt: now });
    const authReqId = await approved(second.app, other, hooks);
    await second.vault.revokeAgent('agt_other');
    const redeemed = await poll(second.app, other, authReqId);
    expect(redeemed.status).toBe(400);
    expect(redeemed.body.error).toBe('invalid_grant');
  });

  it('refuses scopes past the agent ceiling or the Permission at /bc-authorize', async () => {
    const agent = await newAgent();
    const { app, vault } = await setup(agent, 'subject');
    mockNetwork();
    const permission = await vault.getPermission!(agent.did, 'google');
    await vault.updatePermission!(permission!.id, { allowedScopes: ['openid'] });
    const res = await bcAuthorize(app, agent, { scopes: ['email'] });
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('scope_escalation_denied');
  });

  it('refuses an approval request with ceilings /delegate would refuse', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'subject');
    const hooks = mockNetwork();
    const res = await bcAuthorize(app, agent, { constraints: [{ key: 'calls', max: 5 }] });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('invalid_constraints');
    expect(hooks).toHaveLength(0);
  });

  it('applies Guard policy at /bc-authorize, as at /api/v1/delegate', async () => {
    const agent = await newAgent();
    const guard = new CredGuard({ policies: [scopeFilterPolicy({ allowedScopes: { google: ['openid'] } })] });
    const { app } = await setup(agent, 'subject', { guard });
    const hooks = mockNetwork();
    const res = await bcAuthorize(app, agent, { scopes: ['email'] });
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('Request denied by guard policy');
    expect(hooks).toHaveLength(0);
    expect((await bcAuthorize(app, agent, { scopes: ['openid'] })).status).toBe(200);
    const asked = hooks.length;
    const unnamed = await bcAuthorize(app, agent, { scopes: undefined });
    expect(unnamed.status).toBe(403);
    expect(unnamed.body.policy).toBe('scope-filter');
    const direct = await delegateAs(app, agent, { service: 'google', user_id: 'alice' }, { bearer: TOKEN, base: BASE });
    expect(direct.status).toBe(403);
    expect(direct.body.policy).toBe('scope-filter');
    expect(hooks).toHaveLength(asked);
  });

  it('ends the request with 502 when the webhook answers with an error', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'subject');
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('down', { status: 503 }));
    const res = await bcAuthorize(app, agent);
    expect(res.status).toBe(502);
    expect(res.body.error).toBe('approval_unavailable');
    const listed = await request(app).get('/admin/approvals').set('Authorization', `Bearer ${ADMIN}`);
    expect(listed.body.approvals).toHaveLength(0);
  });

  it('PATCH requiresApproval:true keeps the approver already set', async () => {
    const agent = await newAgent();
    const { app, vault } = await setup(agent, 'both');
    const permission = await vault.getPermission!(agent.did, 'google');
    const patched = await request(app).patch(`/admin/permissions/${permission!.id}`).set('Authorization', `Bearer ${ADMIN}`).send({ requiresApproval: true });
    expect(patched.status).toBe(200);
    expect((await vault.getPermission!(agent.did, 'google'))?.approver).toBe('both');
  });

  it('holds an approval-gated permission to its rate limit', async () => {
    const agent = await newAgent();
    const { app, vault } = await setup(agent, 'subject');
    mockNetwork();
    const permission = await vault.getPermission!(agent.did, 'google');
    await vault.updatePermission!(permission!.id, { rateLimit: { maxRequests: 1, windowMs: 60_000 } });
    expect((await delegate(app, agent)).body.error).toBe('approval_required');
    const limited = await delegate(app, agent);
    expect(limited.status).toBe(429);
    expect(limited.body.error).toBe('rate_limited');
  });

  it('holds that limit when the requests straddle a clock minute', async () => {
    const agent = await newAgent();
    const { app, vault } = await setup(agent, 'subject');
    mockNetwork();
    const permission = await vault.getPermission!(agent.did, 'google');
    await vault.updatePermission!(permission!.id, { rateLimit: { maxRequests: 1, windowMs: 60_000 } });
    const boundary = Date.now() + 60_000 - (Date.now() % 60_000);
    vi.useFakeTimers({ toFake: ['Date'], now: boundary - 1 });
    try {
      expect((await delegate(app, agent)).body.error).toBe('approval_required');
      vi.setSystemTime(boundary + 1);
      const limited = await delegate(app, agent);
      expect(limited.status).toBe(429);
      expect(limited.body.error).toBe('rate_limited');
    } finally {
      vi.useRealTimers();
    }
  });

  it('reuses a consent only under ceilings at least as tight and the same app client', async () => {
    const agent = await newAgent();
    const { app } = await setup(agent, 'subject');
    const hooks = mockNetwork();
    const authReqId = await approved(app, agent, hooks, { constraints: [{ key: 'request_bytes', max: 1000 }] });
    expect((await poll(app, agent, authReqId)).status).toBe(200);
    const withCeiling = (constraints: unknown[], extra: Record<string, unknown> = {}) =>
      delegateAs(app, agent, { service: 'google', user_id: 'alice', scopes: ['openid'], constraints, ...extra }, { bearer: TOKEN, base: BASE });
    expect((await withCeiling([])).body.error).toBe('approval_required');
    expect((await withCeiling([{ key: 'request_bytes', max: 2000 }])).body.error).toBe('approval_required');
    expect((await withCeiling([{ key: 'request_bytes', max: 500 }], { appClientId: 'other-app' })).body.error).toBe('approval_required');
    expect((await withCeiling([{ key: 'request_bytes', max: 500 }])).status).toBe(200);
  });

  it('requires fresh approval when a reusable consent expires', async () => {
    const agent = await newAgent();
    const { app, vault } = await setup(agent, 'subject', { cibaConsentTtlSeconds: 60 });
    const hooks = mockNetwork();
    const initial = await poll(app, agent, await approved(app, agent, hooks));
    expect(initial.status).toBe(200);
    const consentId = claimsOf(initial.body.access_token).consent_id;
    const consent = await vault.getConsent(consentId);
    const expiresAt = Date.parse(consent?.expiresAt ?? '');
    expect(Number.isFinite(expiresAt)).toBe(true);

    vi.useFakeTimers({ toFake: ['Date'], now: expiresAt - 1 });
    try {
      const reused = await delegate(app, agent);
      expect(reused.status).toBe(200);
      expect(claimsOf(reused.body.access_token).consent_id).toBe(consentId);

      vi.setSystemTime(expiresAt);
      const expired = await delegate(app, agent);
      expect(expired.status).toBe(403);
      expect(expired.body).toMatchObject({ error: 'approval_required', backchannel_authentication_endpoint: `${BASE}/bc-authorize` });
      expect(expired.body).not.toHaveProperty('access_token');

      const renewed = await poll(app, agent, await approved(app, agent, hooks));
      expect(renewed.status).toBe(200);
      expect(hooks).toHaveLength(2);
      expect(claimsOf(renewed.body.access_token).consent_id).not.toBe(consentId);
    } finally {
      vi.useRealTimers();
    }
  });

  it('refuses to redeem once the Permission is removed, and a security event ends unredeemed approvals', async () => {
    const agent = await newAgent();
    const { app, vault } = await setup(agent, 'subject');
    const hooks = mockNetwork();
    const first = await approved(app, agent, hooks);
    const permission = await vault.getPermission!(agent.did, 'google');
    await vault.revokePermission!(permission!.id);
    expect((await poll(app, agent, first)).body.error).toBe('invalid_grant');

    const other = await newAgent();
    const second = await setup(other, 'subject');
    const pending = await approved(second.app, other, hooks);
    const revoked = await request(second.app).post('/admin/consents/revoke').set('Authorization', `Bearer ${ADMIN}`).send({ agent_did: other.did });
    expect(revoked.body.cancelled_approvals).toEqual([pending]);
    expect((await poll(second.app, other, pending)).body.error).toBe('access_denied');
  });
});
