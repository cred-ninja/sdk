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
import Database from 'better-sqlite3';
import { exportJWK, SignJWT } from 'jose';
import { createDpopProof } from '@credninja/sdk';
import { CredGuard, scopeFilterPolicy } from '@credninja/guard';
import { createServer } from '../server.js';
import type { ServerConfig } from '../config.js';
import { createVerificationKey, mintDelegationToken } from '@credninja/attenuation';
import { actorTokenFor, newAgent, delegateAs, exerciseAs, type App, type AgentIdentity } from './token-helpers.js';
import type { ApprovalBrowserIdentity } from '../browser-approval.js';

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
  const vaultPath = extra.vaultPath ?? path.join(dir, 'vault.sqlite');
  const server = createServer({
    port: 0, host: '127.0.0.1', vaultPassphrase: 'test-passphrase-not-for-production', vaultStorage: 'sqlite',
    vaultPath, tofuStorage: 'file', tofuPath: path.join(dir, 'tofu.json'),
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
  return { ...server, vaultPath };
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

function bcAuthorize(app: App, agent: AgentIdentity, body: Record<string, unknown> = {}, base = BASE) {
  return request(app).post('/bc-authorize').set('Authorization', `Bearer ${TOKEN}`)
    .set('DPoP', createDpopProof(agent, 'POST', `${base}/bc-authorize`))
    .send({ login_hint: 'alice', service: 'google', agent_did: agent.did, scopes: ['openid'], binding_message: 'K7-42', ...body });
}

function poll(app: App, agent: AgentIdentity, authReqId: string, base = BASE) {
  return request(app).post('/api/v1/token').set('Authorization', `Bearer ${TOKEN}`)
    .set('DPoP', createDpopProof(agent, 'POST', `${base}/api/v1/token`))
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
        ...(testCase.valid ? {
          approvalBrowserOidc: {
            issuer, clientId, clientSecret, jwksUri: `${issuer}/keys`,
            authorizationEndpoint: `${issuer}/authorization`, tokenEndpoint: `${issuer}/token`,
            resolveAccount: () => { throw new Error('External CIBA should not use the browser account resolver'); },
          },
        } : {}),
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

describe('strict built-in browser approval', () => {
  const base = 'https://cred.example';
  const redirectUri = `${base}/approve/oidc/callback`;
  const opSubject = 'op-account-42';
  const clientId = 'browser:client';
  const clientSecret = 'fixture secret+';
  const signingKey = generateKeyPairSync('rsa', { modulusLength: 2048 });

  // Loopback stands in for the notification service and configured OIDC provider.
  // Supertest manually carries browser cookies for the advertised HTTPS origin.
  async function strictFixture(options: {
    approver?: 'subject' | 'both';
    tokenClaims?: Record<string, unknown>;
    withoutIdToken?: boolean;
    signingKeyOverride?: typeof signingKey.privateKey;
  } = {}) {
    const jwk = { ...await exportJWK(signingKey.publicKey), kid: 'browser-key', alg: 'RS256' };
    const codes = new Map<string, { challenge: string; nonce: string }>();
    const approvals: string[] = [];
    const identityLookups: ApprovalBrowserIdentity[] = [];
    let mappedAccount: string | null | Error = 'alice';
    let exchanges = 0;
    const op = createHttpServer(async (req, res) => {
      const url = new URL(req.url ?? '/', issuer);
      if (url.pathname === '/authorization' && req.method === 'GET') {
        const { searchParams } = url;
        const challenge = searchParams.get('code_challenge');
        const state = searchParams.get('state');
        const nonce = searchParams.get('nonce');
        if (!challenge || !state || !nonce || searchParams.get('code_challenge_method') !== 'S256'
          || searchParams.get('client_id') !== clientId || searchParams.get('redirect_uri') !== redirectUri
          || searchParams.get('scope') !== 'openid' || searchParams.get('response_type') !== 'code') {
          res.writeHead(400).end();
          return;
        }
        const code = crypto.randomUUID();
        codes.set(code, { challenge, nonce });
        res.writeHead(302, { Location: `${redirectUri}?${new URLSearchParams({ code, state })}` }).end();
        return;
      }
      if (url.pathname === '/jwks' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ keys: [jwk] }));
        return;
      }
      req.setEncoding('utf8');
      let body = '';
      for await (const chunk of req) body += chunk;
      if (url.pathname === '/notify' && req.method === 'POST') {
        approvals.push(JSON.parse(body).approve_url);
        res.writeHead(204).end();
        return;
      }
      if (url.pathname === '/token' && req.method === 'POST') {
        exchanges++;
        const params = new URLSearchParams(body);
        const code = params.get('code') ?? '';
        const grant = codes.get(code);
        const basic = `Basic ${Buffer.from('browser%3Aclient:fixture+secret%2B').toString('base64')}`;
        const challenge = crypto.createHash('sha256').update(params.get('code_verifier') ?? '').digest('base64url');
        if (!grant || grant.challenge !== challenge || req.headers.authorization !== basic
          || params.get('redirect_uri') !== redirectUri || params.get('grant_type') !== 'authorization_code') {
          res.writeHead(400).end();
          return;
        }
        codes.delete(code);
        const now = Math.floor(Date.now() / 1000);
        const token = options.withoutIdToken ? {} : {
          id_token: await new SignJWT({
            iss: issuer, aud: clientId, sub: opSubject, nonce: grant.nonce, iat: now, exp: now + 120,
            ...options.tokenClaims,
          }).setProtectedHeader({ alg: 'RS256', kid: jwk.kid }).sign(options.signingKeyOverride ?? signingKey.privateKey),
        };
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(token));
        return;
      }
      res.writeHead(404).end();
    });
    op.listen(0, '127.0.0.1');
    await once(op, 'listening');
    const address = op.address();
    if (!address || typeof address === 'string') throw new Error('Missing browser OP fixture port');
    const issuer = `http://127.0.0.1:${address.port}`;
    cleanups.push(async () => {
      const closed = once(op, 'close');
      op.close();
      op.closeAllConnections();
      await closed;
    });
    const agent = await newAgent();
    const config: Partial<ServerConfig> = {
      redirectBaseUri: base, approvalWebhookUrl: `${issuer}/notify`, approvalBrowserOidc: {
        issuer, clientId, clientSecret, authorizationEndpoint: `${issuer}/authorization`,
        tokenEndpoint: `${issuer}/token`, jwksUri: `${issuer}/jwks`,
        async resolveAccount(identity) {
          identityLookups.push(identity);
          if (mappedAccount instanceof Error) throw mappedAccount;
          return identity.issuer === issuer && identity.subject === opSubject ? mappedAccount : null;
        },
      },
    };
    const server = await setup(agent, options.approver ?? 'subject', config);
    return {
      ...server, agent, config, issuer, identityLookups,
      setMapping(account: string | null | Error) { mappedAccount = account; },
      exchanges: () => exchanges,
      async ask() {
        const asked = await bcAuthorize(server.app, agent, {}, base);
        expect(asked.status).toBe(200);
        const link = new URL(approvals[approvals.length - 1]!);
        expect(link.pathname).toBe(`/approve/${asked.body.auth_req_id}`);
        expect(link.origin).toBe(base);
        return { id: asked.body.auth_req_id, link };
      },
    };
  }

  const cleanups: Array<() => Promise<void>> = [];
  afterEach(async () => {
    await Promise.all(cleanups.splice(0).map(close => close()));
  });

  async function beginLogin(app: App, link: URL) {
    const login = await request(app).get(`${link.pathname}${link.search}`);
    expect(login.status).toBe(303);
    expect(login.headers['cache-control']).toBe('no-store');
    expect(login.headers['referrer-policy']).toBe('no-referrer');
    const cookie = login.headers['set-cookie'][0];
    expect(cookie).toMatch(/^__Host-cred-approval-/);
    expect(cookie).toMatch(/; Path=\/;/);
    expect(cookie).toMatch(/; HttpOnly; Secure; SameSite=Lax/);
    const authorization = await fetch(login.headers.location, { redirect: 'manual' });
    expect(authorization.status).toBe(302);
    const target = new URL(authorization.headers.get('location')!);
    expect(`${target.origin}${target.pathname}`).toBe(redirectUri);
    return { cookie: cookie.split(';')[0], callback: `${target.pathname}${target.search}` };
  }

  async function openApproval(app: App, link: URL) {
    const login = await beginLogin(app, link);
    const callback = await request(app).get(login.callback).set('Cookie', login.cookie);
    expect(callback.status).toBe(303);
    expect(callback.headers.location).toBe(`${link.origin}${link.pathname}`);
    const cookie = callback.headers['set-cookie'][0].split(';')[0];
    expect(cookie).not.toBe(login.cookie);
    const page = await request(app).get(link.pathname).set('Cookie', cookie);
    expect(page.status).toBe(200);
    expect(page.text).toContain('K7-42');
    expect(page.text).toContain(`action="${link.origin}${link.pathname}"`);
    const csrf = /name="csrf" value="([A-Za-z0-9_-]+)"/.exec(page.text)?.[1];
    expect(csrf).toBeTruthy();
    return { cookie, csrf };
  }

  it.each(['approve', 'deny'] as const)('records a verified %s decision through the browser and agent endpoints', async decision => {
    const fixture = await strictFixture();
    const { app, agent, issuer, identityLookups } = fixture;
    const { id, link } = await fixture.ask();
    const session = await openApproval(app, link);
    const result = await request(app).post(link.pathname).set('Cookie', session.cookie).type('form').send({ decision, csrf: session.csrf });
    expect(result.status).toBe(200);
    expect(result.headers['set-cookie'][0]).toContain('Expires=Thu, 01 Jan 1970');
    expect(identityLookups).toEqual([{ issuer, subject: opSubject }, { issuer, subject: opSubject }]);
    expect(fixture.exchanges()).toBe(1);
    const unproved = await request(app).post('/api/v1/token').set('Authorization', `Bearer ${TOKEN}`)
      .send({ grant_type: 'urn:openid:params:grant-type:ciba', auth_req_id: id });
    expect(unproved.status).toBe(401);
    const polled = await poll(app, agent, id, base);
    if (decision === 'approve') {
      expect(polled.body.token_type).toBe('DPoP');
      const consent = await fixture.vault.getConsent(claimsOf(polled.body.access_token).consent_id);
      expect(consent).toMatchObject({ subject: 'alice', source: 'ciba', approvedBy: 'oidc:alice' });
    } else {
      expect(polled.body.error).toBe('access_denied');
    }
  });

  it('requires the login cookie before exchanging the code and CSRF before applying a decision', async () => {
    const fixture = await strictFixture();
    const { app, agent, identityLookups } = fixture;
    const { id, link } = await fixture.ask();
    const signedLinkOnly = await request(app).post(link.pathname).type('form').send({ decision: 'approve', sig: link.searchParams.get('sig') });
    expect(signedLinkOnly.status).toBe(401);
    const { callback } = await beginLogin(app, link);
    expect((await request(app).get(callback)).status).toBe(401);
    expect(fixture.exchanges()).toBe(0);
    const session = await openApproval(app, link);
    const response = await request(app).post(link.pathname).set('Cookie', session.cookie).type('form').send({ decision: 'approve' });
    expect(response.status).toBe(403);
    expect(response.body.error).toBe('approval_csrf_invalid');
    expect(identityLookups).toHaveLength(1);
    expect((await poll(app, agent, id, base)).body.error).toBe('authorization_pending');
  });

  it.each([
    ['missing ID token', { withoutIdToken: true }],
    ['issuer mismatch', { tokenClaims: { iss: 'https://issuer.example' } }],
    ['audience mismatch', { tokenClaims: { aud: 'another-client' } }],
    ['nonce mismatch', { tokenClaims: { nonce: 'another-login' } }],
    ['untrusted signature', { signingKeyOverride: generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey }],
  ] satisfies Array<[string, NonNullable<Parameters<typeof strictFixture>[0]>]>)('refuses a %s before resolving the local account', async (_, options) => {
    const fixture = await strictFixture(options);
    const { app, agent, identityLookups } = fixture;
    const { id, link } = await fixture.ask();
    const login = await beginLogin(app, link);
    const response = await request(app).get(login.callback).set('Cookie', login.cookie);
    expect(response.status).toBe(401);
    expect(response.body.error).toBe('approval_authentication_required');
    expect(response.headers['set-cookie']).toBeUndefined();
    expect(identityLookups).toEqual([]);
    expect((await poll(app, agent, id, base)).body.error).toBe('authorization_pending');
  });

  it('checks the account during login and again at the decision', async () => {
    const fixture = await strictFixture();
    const { app, agent } = fixture;
    const { id, link } = await fixture.ask();
    fixture.setMapping('bob');
    const login = await beginLogin(app, link);
    const response = await request(app).get(login.callback).set('Cookie', login.cookie);
    expect(response.status).toBe(403);
    expect(response.body.error).toBe('approval_account_mismatch');
    fixture.setMapping('alice');
    const session = await openApproval(app, link);
    const decide = () => request(app).post(link.pathname).set('Cookie', session.cookie).type('form').send({ decision: 'approve', csrf: session.csrf });
    fixture.setMapping(null);
    expect((await decide()).body.error).toBe('approval_account_mismatch');
    fixture.setMapping(new Error('fixture account store offline'));
    const unavailable = await decide();
    expect(unavailable.status).toBe(503);
    expect(unavailable.body.error).toBe('approval_identity_unavailable');
    expect((await poll(app, agent, id, base)).body.error).toBe('authorization_pending');
  });

  it('binds the decision to one request and still requires separate admin authentication', async () => {
    const fixture = await strictFixture({ approver: 'both' });
    const { app, agent } = fixture;
    const first = await fixture.ask();
    const second = await fixture.ask();
    const session = await openApproval(app, first.link);
    const subjectDecision = (link: URL) => request(app).post(link.pathname).set('Cookie', session.cookie).type('form').send({ decision: 'approve', csrf: session.csrf });
    expect((await subjectDecision(second.link)).status).toBe(401);
    expect((await subjectDecision(first.link)).status).toBe(200);
    expect((await subjectDecision(first.link)).status).toBe(401);
    expect((await poll(app, agent, first.id, base)).body.error).toBe('authorization_pending');

    const adminDecision = () => request(app).post(`/admin/approvals/${first.id}`).set('Cookie', session.cookie).send({ decision: 'approve' });
    expect((await adminDecision()).status).toBe(401);
    expect((await adminDecision().set('Authorization', `Bearer ${ADMIN}`)).status).toBe(200);
    expect((await poll(app, agent, first.id, base)).body.token_type).toBe('DPoP');
    expect((await poll(app, agent, second.id, base)).body.error).toBe('authorization_pending');
  });

  it.each(['subject', 'admin'] as const)('commits the strict %s decision only after its audit write', async (role) => {
    const { app, agent, vault, vaultPath, ask } = await strictFixture({ approver: role === 'admin' ? 'both' : 'subject' });
    const { id, link } = await ask();
    const session = await openApproval(app, link);
    const decideSubject = () => request(app).post(link.pathname).set('Cookie', session.cookie).type('form')
      .send({ decision: 'approve', csrf: session.csrf });
    const decideAdmin = () => request(app).post(`/admin/approvals/${id}`).set('Authorization', `Bearer ${ADMIN}`)
      .send({ decision: 'approve' });
    if (role === 'admin') await decideSubject().expect(200);
    const decide = role === 'subject' ? decideSubject : decideAdmin;
    const db = new Database(vaultPath, { fileMustExist: true });
    try {
      db.exec(`CREATE TRIGGER reject_approval_audit BEFORE INSERT ON vault_audit_events
        WHEN json_extract(NEW.metadata_json, '$.stage') = 'approval_decided'
        BEGIN SELECT RAISE(ABORT, 'fixture decision audit unavailable'); END;`);
      const failed = await decide().expect(500);
      expect(failed.headers['set-cookie']).toBeUndefined();
      db.exec('DROP TRIGGER reject_approval_audit');
      expect((await poll(app, agent, id, base)).body.error).toBe('authorization_pending');
      await decide().expect(200);
      const decisions = vault.queryAuditEvents({ limit: 20 }).filter((event) =>
        event.metadata?.stage === 'approval_decided' && event.metadata.authReqId === id);
      expect(decisions.filter((event) => event.metadata?.role === role)).toHaveLength(1);
      expect((await poll(app, agent, id, base)).body.token_type).toBe('DPoP');
    } finally {
      db.close();
    }
  });

  it('drops browser sessions and pending requests on restart with the same vault', async () => {
    const fixture = await strictFixture();
    const { id, link } = await fixture.ask();
    const session = await openApproval(fixture.app, link);
    const existing = dirs.at(-1)!;
    const { app } = await setup(fixture.agent, null, {
      ...fixture.config, vaultPath: path.join(existing, 'vault.sqlite'), tofuPath: path.join(existing, 'tofu.json'),
    });
    expect((await request(app).post(link.pathname).set('Cookie', session.cookie).type('form').send({ decision: 'approve', csrf: session.csrf })).status).toBe(404);
    expect((await poll(app, fixture.agent, id, base)).body.error).toBe('invalid_grant');
    expect((await bcAuthorize(app, fixture.agent, {}, base)).status).toBe(200);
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

describe('finite consent (cibaConsentTtlSeconds)', () => {
  const GITHUB_SCOPES = ['repo', 'read:user'];
  const ISSUE = { operation: 'github.issues.get', resource: { owner: 'acme', repo: 'app' }, parameters: { number: 42 } };
  const GRANT_ENDED = 'The delegation grant is unknown, expired, or already redeemed';
  const GRANT_CONSENT_ENDED = 'The consent behind this grant has expired';

  afterEach(() => vi.useRealTimers());

  /** Fake the clock at a whole second, before the server exists, so its grant store shares it. */
  function startClock(): number {
    const start = Math.floor(Date.now() / 1000) * 1000;
    vi.useFakeTimers({ toFake: ['Date'], now: start });
    return start;
  }

  /** A receipt signer the test holds, so it can sign what the server signed before the cap. */
  function heldSigner() {
    const { privateKey } = generateKeyPairSync('ed25519');
    const signer = { alg: 'EdDSA' as const, kid: 'finite-consent', sign: (input: Uint8Array) => crypto.sign(null, input, privateKey) };
    return { signer, config: { receiptSigner: signer, receiptVerificationKeys: [createVerificationKey(privateKey, 'finite-consent')] } };
  }

  /**
   * The same claims, signed by the deployment's key, with the lifetime a
   * token got before issuance was capped at its consent's deadline.
   */
  function uncappedCopy(token: string, signer: ReturnType<typeof heldSigner>['signer'], exp: number) {
    return mintDelegationToken({ ...claimsOf(token), exp }, signer);
  }

  /**
   * A chain under one CIBA approval: an admin approves the root at a whole
   * second, so its consent ends 60 seconds later (the deadline). Each
   * recipient holds the delegatable Permission the 2.x hop checks require.
   */
  async function approvedChain(extra: Partial<ServerConfig> = {}) {
    const start = startClock();
    const root = await newAgent();
    const child = await newAgent();
    const grandchild = await newAgent();
    const server = await setup(root, null, {
      approvalWebhookUrl: undefined, cibaConsentTtlSeconds: 60, requireExchangeDpop: true, ...extra,
    });
    const { app, vault } = server;
    await vault.createPermission!({
      agentId: root.did, connectionId: 'google', allowedScopes: ['openid'], delegatable: true,
      maxDelegationDepth: 2, requiresApproval: true, approver: 'admin', createdBy: 'admin',
    });
    for (const recipient of [child, grandchild]) {
      await vault.createPermission!({
        agentId: recipient.did, connectionId: 'google', allowedScopes: ['openid'], delegatable: true,
        maxDelegationDepth: 2, requiresApproval: false, createdBy: 'admin',
      });
    }
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ sub: 'alice' }));

    const asked = await bcAuthorize(app, root);
    expect(asked.status).toBe(200);
    await request(app).post(`/admin/approvals/${asked.body.auth_req_id}`).set('Authorization', `Bearer ${ADMIN}`)
      .send({ decision: 'approve' }).expect(200);
    const polled = await poll(app, root, asked.body.auth_req_id);
    expect(polled.status).toBe(200);
    const deadline = start + 60_000;
    const consentId: string = claimsOf(polled.body.access_token).consent_id;

    const subdelegate = (from: AgentIdentity, receipt: string, to: AgentIdentity, exchange?: 'grant') =>
      request(app).post('/api/v1/subdelegate').set('Authorization', `Bearer ${TOKEN}`).send({
        parent_receipt: receipt,
        actor_token: actorTokenFor(from, '/api/v1/subdelegate', BASE),
        agent_did: to.did, service: 'google', user_id: 'alice', scopes: ['openid'],
        ...(exchange ? { exchange } : {}),
      });
    const redeem = (to: AgentIdentity, grant: string, as: { actor?: AgentIdentity; proof?: AgentIdentity | null; headers?: Record<string, string> } = {}) => {
      const exchange = request(app).post('/api/v1/token').set('Authorization', `Bearer ${TOKEN}`);
      const prover = as.proof === undefined ? to : as.proof;
      if (prover) exchange.set('DPoP', createDpopProof(prover, 'POST', `${BASE}/api/v1/token`));
      for (const [name, value] of Object.entries(as.headers ?? {})) exchange.set(name, value);
      return exchange.type('form').send({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token_type: 'urn:credninja:params:oauth:token-type:delegation-grant',
        subject_token: grant,
        actor_token_type: 'urn:ietf:params:oauth:token-type:jwt',
        actor_token: actorTokenFor(as.actor ?? to, '/api/v1/token', BASE),
      });
    };
    const use = (agent: AgentIdentity, token: string) => exerciseAs(app, agent, token, { url: USERINFO, method: 'GET' }, { base: BASE });
    return { ...server, start, root, child, grandchild, approved: polled.body, deadline, consentId, subdelegate, redeem, use, upstream };
  }

  it('caps the CIBA root token, receipt and record at the consent deadline', async () => {
    const { vault, approved, deadline, consentId } = await approvedChain();
    expect(await vault.getConsent(consentId)).toMatchObject({ source: 'ciba', expiresAt: new Date(deadline).toISOString() });
    expect(claimsOf(approved.receipt).exp).toBe(deadline / 1000);
    expect(claimsOf(approved.access_token).exp).toBe(deadline / 1000);
    expect(approved.expires_in).toBe(60);
    expect(Date.parse((await vault.getDelegation(approved.delegation_id))!.expiresAt!)).toBe(deadline);
  });

  it('caps a token issued under the reused approval, and asks again at the deadline', async () => {
    const { app, root, deadline, consentId } = await approvedChain();
    vi.setSystemTime(deadline - 10_000);
    const reused = await delegate(app, root);
    expect(reused.status).toBe(200);
    expect(claimsOf(reused.body.access_token)).toMatchObject({ consent_id: consentId, exp: deadline / 1000 });
    expect(claimsOf(reused.body.receipt).exp).toBe(deadline / 1000);
    expect(reused.body.expires_in).toBe(10);

    vi.setSystemTime(deadline);
    const expired = await delegate(app, root);
    expect(expired.status).toBe(403);
    expect(expired.body.error).toBe('approval_required');
    expect(expired.body.access_token).toBeUndefined();
  });

  it('records a child consent that inherits the deadline and names its parent, and refuses a child at and after it', async () => {
    const { vault, root, child, approved, deadline, consentId, subdelegate, upstream } = await approvedChain();
    const issued = await subdelegate(root, approved.receipt, child);
    expect(issued.status).toBe(200);
    const childConsentId: string = claimsOf(issued.body.access_token).consent_id;
    expect(childConsentId).not.toBe(consentId);
    expect(await vault.getConsent(childConsentId)).toMatchObject({
      source: 'delegation', subject: 'alice', agentDid: child.did, approvedBy: root.did,
      expiresAt: new Date(deadline).toISOString(),
      chainContext: { delegationId: issued.body.delegation_id, parentDelegationId: approved.delegation_id, chainDepth: 1, parentConsentId: consentId },
    });
    expect((await vault.getDelegation(issued.body.delegation_id))?.grant?.consentId).toBe(childConsentId);
    expect(claimsOf(issued.body.receipt).exp).toBe(deadline / 1000);
    expect(claimsOf(issued.body.access_token).exp).toBe(deadline / 1000);
    expect(issued.body.expires_in).toBe(60);
    expect(Date.parse((await vault.getDelegation(issued.body.delegation_id))!.expiresAt!)).toBe(deadline);

    vi.setSystemTime(deadline - 1000);
    const last = await subdelegate(root, approved.receipt, child);
    expect(last.status).toBe(200);
    expect(last.body.expires_in).toBe(1);
    expect(claimsOf(last.body.access_token).exp).toBe(deadline / 1000);

    for (const at of [deadline, deadline + 59_000]) {
      vi.setSystemTime(at);
      const refused = await subdelegate(root, approved.receipt, child);
      expect(refused.status).toBe(403);
      expect(refused.body).toEqual({ error: 'consent_expired', message: expect.any(String) });
    }
    const events = vault.queryAuditEvents({ limit: 100 }) as Array<{ action?: string; errorMessage?: string }>;
    expect(events.filter((e) => e.action === 'deny' && e.errorMessage === 'consent_expired')).toHaveLength(2);
    expect(upstream).not.toHaveBeenCalled();
  });

  it('caps a delegation grant and its token at the deadline, and redemption at the deadline names the consent', async () => {
    const { vault, root, child, approved, deadline, consentId, subdelegate, redeem, upstream } = await approvedChain({ delegationGrantTtlSeconds: 300 });
    const grants: string[] = [];
    for (let i = 0; i < 3; i += 1) {
      const grant = await subdelegate(root, approved.receipt, child, 'grant');
      expect(grant.status).toBe(200);
      expect(grant.body.expires_in).toBe(60);
      grants.push(grant.body.delegation_grant);
    }

    vi.setSystemTime(deadline - 1000);
    const issued = await redeem(child, grants[0]!);
    expect(issued.status).toBe(200);
    expect(claimsOf(issued.body.receipt).exp).toBe(deadline / 1000);
    expect(claimsOf(issued.body.access_token).exp).toBe(deadline / 1000);
    expect(issued.body.expires_in).toBe(1);
    expect(await vault.getConsent(claimsOf(issued.body.access_token).consent_id)).toMatchObject({
      source: 'delegation', agentDid: child.did, expiresAt: new Date(deadline).toISOString(), chainContext: { parentConsentId: consentId },
    });

    // The grant expires with the consent: its redemption names the consent.
    vi.setSystemTime(deadline);
    const refused = await redeem(child, grants[1]!);
    expect(refused.status).toBe(400);
    expect(refused.body).toEqual({ error: 'invalid_grant', error_description: GRANT_CONSENT_ENDED });
    vi.setSystemTime(deadline + 30_000);
    expect((await redeem(child, grants[2]!)).body).toEqual({ error: 'invalid_grant', error_description: GRANT_CONSENT_ENDED });
    expect((await redeem(child, grants[2]!)).body).toEqual({ error: 'invalid_grant', error_description: GRANT_ENDED });
    expect(upstream).not.toHaveBeenCalled();
  });

  it('caps a redeemed token at its own grant when the grant ends first, and names the consent at the deadline', async () => {
    const { root, child, approved, start, deadline, subdelegate, redeem } = await approvedChain({ delegationGrantTtlSeconds: 20 });
    const first = await subdelegate(root, approved.receipt, child, 'grant');
    const second = await subdelegate(root, approved.receipt, child, 'grant');
    expect(first.body.expires_in).toBe(20);

    vi.setSystemTime(start + 19_000);
    const issued = await redeem(child, first.body.delegation_grant);
    expect(issued.status).toBe(200);
    expect(claimsOf(issued.body.access_token).exp).toBe(start / 1000 + 20);
    expect(issued.body.expires_in).toBe(1);

    // The grant's own window ends before the consent: the ordinary refusal.
    vi.setSystemTime(start + 20_000);
    expect((await redeem(child, second.body.delegation_grant)).body).toEqual({ error: 'invalid_grant', error_description: GRANT_ENDED });

    // A grant issued 15 seconds before the deadline ends with the consent.
    vi.setSystemTime(deadline - 15_000);
    const third = await subdelegate(root, approved.receipt, child, 'grant');
    expect(third.body.expires_in).toBe(15);
    vi.setSystemTime(deadline);
    expect((await redeem(child, third.body.delegation_grant)).body).toEqual({ error: 'invalid_grant', error_description: GRANT_CONSENT_ENDED });
  });

  it('names the consent at redemption only to the grant\'s own agent, proven as a redemption requires', async () => {
    let boundUser: string | undefined;
    const { root, child, approved, deadline, subdelegate, redeem, upstream } = await approvedChain({
      agentRequestVerifier: () => ({ ok: true as const, principal: { type: 'custom' as const, principalId: 'fixture', ...(boundUser ? { userId: boundUser } : {}) } }),
    });
    const grant = await subdelegate(root, approved.receipt, child, 'grant');
    expect(grant.body.expires_in).toBe(60);

    vi.setSystemTime(deadline);
    const generic = { error: 'invalid_grant', error_description: GRANT_ENDED };
    // Another agent's actor token and proof, the right actor token without
    // the required DPoP proof or with another key's, and a caller bound to
    // another user: each gets the generic refusal, and the grant stays.
    expect((await redeem(child, grant.body.delegation_grant, { actor: root, proof: root })).body).toEqual(generic);
    expect((await redeem(child, grant.body.delegation_grant, { proof: null })).body).toEqual(generic);
    expect((await redeem(child, grant.body.delegation_grant, { proof: root })).body).toEqual(generic);
    boundUser = 'bob';
    expect((await redeem(child, grant.body.delegation_grant)).body).toEqual(generic);
    boundUser = 'alice';
    expect((await redeem(child, grant.body.delegation_grant)).body).toEqual({ error: 'invalid_grant', error_description: GRANT_CONSENT_ENDED });
    // That refusal ends the retained grant.
    expect((await redeem(child, grant.body.delegation_grant)).body).toEqual(generic);
    expect(upstream).not.toHaveBeenCalled();
  });

  it('carries the deadline and the consent lineage to a grandchild, issued directly or through a grant', async () => {
    const { vault, root, child, grandchild, approved, deadline, consentId, subdelegate, redeem } = await approvedChain();
    const middle = await subdelegate(root, approved.receipt, child);
    expect(middle.status).toBe(200);
    const middleConsentId: string = claimsOf(middle.body.access_token).consent_id;
    const direct = await subdelegate(child, middle.body.receipt, grandchild);
    expect(direct.status).toBe(200);
    expect(claimsOf(direct.body.receipt).exp).toBe(deadline / 1000);
    expect(claimsOf(direct.body.access_token).exp).toBe(deadline / 1000);
    const directConsentId: string = claimsOf(direct.body.access_token).consent_id;
    expect(new Set([consentId, middleConsentId, directConsentId]).size).toBe(3);
    expect(await vault.getConsent(directConsentId)).toMatchObject({
      source: 'delegation', agentDid: grandchild.did, expiresAt: new Date(deadline).toISOString(),
      chainContext: { chainDepth: 2, parentConsentId: middleConsentId, parentDelegationId: middle.body.delegation_id },
    });
    const grant = await subdelegate(child, middle.body.receipt, grandchild, 'grant');
    expect(grant.status).toBe(200);
    const laterGrant = await subdelegate(child, middle.body.receipt, grandchild, 'grant');
    expect(laterGrant.status).toBe(200);

    vi.setSystemTime(deadline - 1000);
    const last = await subdelegate(child, middle.body.receipt, grandchild);
    expect(last.status).toBe(200);
    expect(last.body.expires_in).toBe(1);
    const staged = await redeem(grandchild, grant.body.delegation_grant);
    expect(staged.status).toBe(200);
    expect(staged.body.expires_in).toBe(1);
    expect(await vault.getConsent(claimsOf(staged.body.access_token).consent_id)).toMatchObject({
      agentDid: grandchild.did, expiresAt: new Date(deadline).toISOString(), chainContext: { parentConsentId: middleConsentId },
    });

    vi.setSystemTime(deadline);
    const refused = await subdelegate(child, middle.body.receipt, grandchild);
    expect(refused.status).toBe(403);
    expect(refused.body.error).toBe('consent_expired');
    const redeemed = await redeem(grandchild, laterGrant.body.delegation_grant);
    expect(redeemed.status).toBe(400);
    expect(redeemed.body).toEqual({ error: 'invalid_grant', error_description: GRANT_CONSENT_ENDED });
  });

  it('ends every descendant when the root agent\'s consent is revoked after the children are issued', async () => {
    const { app, root, child, grandchild, approved, consentId, subdelegate, redeem, use, upstream } = await approvedChain();
    const middle = await subdelegate(root, approved.receipt, child);
    const leaf = await subdelegate(child, middle.body.receipt, grandchild);
    const grant = await subdelegate(root, approved.receipt, child, 'grant');
    const staged = await redeem(child, grant.body.delegation_grant);
    expect([middle.status, leaf.status, staged.status]).toEqual([200, 200, 200]);
    const holders = [[root, approved.access_token], [child, middle.body.access_token], [grandchild, leaf.body.access_token], [child, staged.body.access_token]] as const;
    for (const [agent, token] of holders) expect((await use(agent, token)).status).toBe(200);
    const calls = upstream.mock.calls.length;

    // The documented security event matches the consents of the chain's root agent.
    const revoked = await request(app).post('/admin/consents/revoke').set('Authorization', `Bearer ${ADMIN}`)
      .send({ agent_did: root.did, reason: 'key compromise' });
    expect(revoked.body.revoked_ids).toEqual([consentId]);
    // The reason is given only to a sender proving the bound key.
    const unproven = await use(child, approved.access_token);
    expect(unproven.status).toBe(401);
    expect(unproven.body.error).toBe('invalid_dpop_proof');
    for (const [agent, token] of holders) {
      const refused = await use(agent, token);
      expect(refused.status).toBe(401);
      expect(refused.body).toMatchObject({ error: 'consent_revoked', reason: 'key compromise' });
    }
    expect(upstream).toHaveBeenCalledTimes(calls);
  });

  it('ends every descendant when the parent delegation is revoked after the children are issued', async () => {
    const { app, root, child, grandchild, approved, subdelegate, use, upstream } = await approvedChain();
    const middle = await subdelegate(root, approved.receipt, child);
    const leaf = await subdelegate(child, middle.body.receipt, grandchild);
    expect((await use(grandchild, leaf.body.access_token)).status).toBe(200);
    const calls = upstream.mock.calls.length;

    const revoked = await request(app).delete(`/api/v1/delegations/${middle.body.delegation_id}`)
      .set('Authorization', `Bearer ${TOKEN}`).query({ user_id: 'alice' });
    expect(revoked.status).toBe(200);
    for (const [agent, token] of [[child, middle.body.access_token], [grandchild, leaf.body.access_token]] as const) {
      const refused = await use(agent, token);
      expect(refused.status).toBe(401);
      expect(refused.body).toMatchObject({ error: 'delegation_revoked', revoked_ancestor_id: middle.body.delegation_id });
    }
    expect((await use(root, approved.access_token)).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(calls + 1);
  });

  it('refuses issuance and redemption against revoked consent before retrieving credentials', async () => {
    const { app, vault, root, child, approved, subdelegate, redeem } = await approvedChain();
    const pending = await subdelegate(root, approved.receipt, child, 'grant');
    expect(pending.status).toBe(200);

    await request(app).post('/admin/consents/revoke').set('Authorization', `Bearer ${ADMIN}`)
      .send({ agent_did: root.did, reason: 'user consent withdrawn' }).expect(200);
    const readCredential = vi.spyOn(vault, 'get');
    for (const exchange of [undefined, 'grant'] as const) {
      const response = await subdelegate(root, approved.receipt, child, exchange);
      expect(response.status).toBe(401);
      expect(response.body.error).toBe('consent_revoked');
    }
    const response = await redeem(child, pending.body.delegation_grant);
    expect(response.status).toBe(400);
    expect(response.body).toEqual({ error: 'invalid_grant', error_description: 'The consent behind this grant was revoked' });
    expect(readCredential).not.toHaveBeenCalled();
  });

  it('uses current consent at the ordinary provider dispatch boundary', async () => {
    const { vault, root, approved, use, upstream } = await approvedChain();
    expect((await use(root, approved.access_token)).status).toBe(200);
    const alreadyDispatched = upstream.mock.calls.length;
    const getStored = vault.getStored.bind(vault);
    vi.spyOn(vault, 'getStored').mockImplementationOnce(async (options) => {
      const stored = await getStored(options);
      await vault.revokeConsents({ agentDid: root.did }, 'user consent withdrawn');
      return stored;
    });
    const response = await use(root, approved.access_token);
    expect(response.status).toBe(401);
    expect(response.body.error).toBe('consent_revoked');
    expect(upstream).toHaveBeenCalledTimes(alreadyDispatched);
  });

  it('answers consent_expired for use at and after the deadline, for capped and earlier tokens alike', async () => {
    const held = heldSigner();
    const { app, root, child, approved, start, deadline, subdelegate, redeem, use, upstream } = await approvedChain({ ...held.config, delegationGrantTtlSeconds: 20 });
    const issuedChild = await subdelegate(root, approved.receipt, child);
    expect(issuedChild.status).toBe(200);
    const shortGrant = await subdelegate(root, approved.receipt, child, 'grant');
    const short = await redeem(child, shortGrant.body.delegation_grant);
    expect(short.status).toBe(200);
    expect(claimsOf(short.body.access_token).exp).toBe(start / 1000 + 20);
    const uncapped = uncappedCopy(approved.access_token, held.signer, deadline / 1000 + 600);
    const uncappedChild = uncappedCopy(issuedChild.body.access_token, held.signer, deadline / 1000 + 600);
    const holders = [[root, approved.access_token], [child, issuedChild.body.access_token], [root, uncapped], [child, uncappedChild]] as const;

    vi.setSystemTime(deadline - 1000);
    for (const [agent, token] of holders) expect((await use(agent, token)).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(4);

    for (const at of [deadline, deadline + 300_000]) {
      vi.setSystemTime(at);
      for (const [agent, token] of holders) {
        const refused = await use(agent, token);
        expect(refused.status).toBe(401);
        expect(refused.body).toEqual({ error: 'consent_expired', message: expect.any(String) });
      }
    }

    // The reason is given only to a sender proving the bound key: an expired
    // token presented without that proof keeps the generic refusal, and a
    // live one the DPoP refusal.
    vi.setSystemTime(deadline);
    const withoutProof = (token: string) => request(app).post('/api/v1/use').set('Authorization', `DPoP ${token}`).send({ url: USERINFO, method: 'GET' });
    for (const response of [await use(child, approved.access_token), await withoutProof(approved.access_token), await use(root, issuedChild.body.access_token)]) {
      expect(response.status).toBe(401);
      expect(response.body.error).toBe('invalid_token');
    }
    for (const response of [await use(child, uncapped), await withoutProof(uncappedChild)]) {
      expect(response.status).toBe(401);
      expect(response.body.error).toBe('invalid_dpop_proof');
    }

    // A token whose own lifetime ended first, and tokens that do not
    // authenticate, keep the generic refusal.
    const otherKey = generateKeyPairSync('ed25519').privateKey;
    const forged = mintDelegationToken(claimsOf(approved.access_token), { alg: 'EdDSA', kid: 'finite-consent', sign: (input: Uint8Array) => crypto.sign(null, input, otherKey) });
    const foreign = mintDelegationToken({ ...claimsOf(approved.access_token), iss: 'https://elsewhere.example' }, held.signer);
    for (const [agent, token] of [[child, short.body.access_token], [root, forged], [root, foreign], [root, 'not.a.token']] as const) {
      const refused = await use(agent, token);
      expect(refused.status).toBe(401);
      expect(refused.body.error).toBe('invalid_token');
      expect(refused.headers['www-authenticate']).toMatch(/error="invalid_token"/);
    }
    expect(upstream).toHaveBeenCalledTimes(4);
  });

  it.each(['entry', 'dispatch'])('applies the consent deadline at typed exercise %s', async (boundary) => {
    const held = heldSigner();
    startClock();
    const agent = await newAgent();
    const { app, vault } = await setup(agent, null, {
      approvalWebhookUrl: undefined, cibaConsentTtlSeconds: 60, ...held.config,
      providers: [
        { slug: 'google', clientId: 'cid', clientSecret: 'secret', defaultScopes: ['openid', 'email'] },
        { slug: 'github', clientId: 'github-fixture', clientSecret: 'fixture', defaultScopes: GITHUB_SCOPES },
      ],
    });
    await vault.store({ provider: 'github', userId: 'alice', accessToken: 'github-fixture-token', scopes: GITHUB_SCOPES });
    await vault.createPermission!({
      agentId: agent.did, connectionId: 'github', allowedScopes: GITHUB_SCOPES, delegatable: false,
      maxDelegationDepth: 0, requiresApproval: true, approver: 'admin', createdBy: 'admin',
    });
    const upstream = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ number: 42, title: 'Fixture issue' }));

    const asked = await bcAuthorize(app, agent, {
      service: 'github', scopes: GITHUB_SCOPES,
      authorization_details: [{ type: 'cred_delegation', provider: 'github', operations: ['github.issues.get'], resources: ['repo:acme/app'] }],
    });
    expect(asked.status).toBe(200);
    await request(app).post(`/admin/approvals/${asked.body.auth_req_id}`).set('Authorization', `Bearer ${ADMIN}`)
      .send({ decision: 'approve' }).expect(200);
    const approved = await poll(app, agent, asked.body.auth_req_id);
    expect(approved.status).toBe(200);
    const deadline = Date.now() + 60_000;
    expect(claimsOf(approved.body.access_token).exp).toBe(deadline / 1000);
    const uncapped = uncappedCopy(approved.body.access_token, held.signer, deadline / 1000 + 600);
    const operate = (token: string) => request(app).post('/exercise').set('Authorization', `DPoP ${token}`)
      .set('DPoP', createDpopProof(agent, 'POST', `${BASE}/exercise`, token, ISSUE)).send(ISSUE);

    vi.setSystemTime(deadline - 1000);
    expect((await operate(approved.body.access_token)).status).toBe(200);
    expect((await operate(uncapped)).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(2);

    if (boundary === 'dispatch') {
      const getStored = vault.getStored.bind(vault);
      vi.spyOn(vault, 'getStored').mockImplementationOnce(async (options) => {
        const stored = await getStored(options);
        vi.setSystemTime(deadline);
        return stored;
      });
      const refused = await operate(approved.body.access_token);
      expect(refused.status).toBe(401);
      expect(refused.body.error).toBe('consent_expired');
      expect(upstream).toHaveBeenCalledTimes(2);
      return;
    }

    vi.setSystemTime(deadline);
    for (const token of [approved.body.access_token, uncapped]) {
      const refused = await operate(token);
      expect(refused.status).toBe(401);
      expect(refused.body).toEqual({ error: 'consent_expired', message: expect.any(String) });
    }
    const withoutProof = (token: string) => request(app).post('/exercise').set('Authorization', `DPoP ${token}`).send(ISSUE);
    expect((await withoutProof(approved.body.access_token)).body.error).toBe('invalid_token');
    expect((await withoutProof(uncapped)).body.error).toBe('invalid_dpop_proof');
    expect(upstream).toHaveBeenCalledTimes(2);
  });

  it('refuses issuance, redemption and use when a consent cannot be read, without an upstream call', async () => {
    const { vault, root, child, approved, consentId, subdelegate, redeem, use, upstream } = await approvedChain();
    const grant = await subdelegate(root, approved.receipt, child, 'grant');
    expect(grant.status).toBe(200);
    const stored = await vault.getConsent(consentId);
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const read = vi.spyOn(vault, 'getConsent').mockRejectedValue(new Error('consent store unavailable'));

    expect((await use(root, approved.access_token)).status).toBeGreaterThanOrEqual(500);
    const issued = await subdelegate(root, approved.receipt, child);
    expect(issued.status).toBeGreaterThanOrEqual(500);
    expect(issued.body.access_token).toBeUndefined();
    const redeemed = await redeem(child, grant.body.delegation_grant);
    expect(redeemed.status).toBeGreaterThanOrEqual(500);
    expect(redeemed.body.access_token).toBeUndefined();

    read.mockResolvedValue({ ...stored!, expiresAt: 'not-a-time' });
    expect((await use(root, approved.access_token)).status).toBeGreaterThanOrEqual(500);
    const unreadable = await subdelegate(root, approved.receipt, child);
    expect(unreadable.status).toBeGreaterThanOrEqual(500);
    expect(unreadable.body.access_token).toBeUndefined();
    expect(upstream).not.toHaveBeenCalled();
  });

  it('refuses use, issuance and redemption when a consent record is missing from durable storage', async () => {
    const { vault, root, child, approved, consentId, subdelegate, redeem, use, upstream } = await approvedChain();
    const issued = await subdelegate(root, approved.receipt, child);
    expect(issued.status).toBe(200);
    const grant = await subdelegate(root, approved.receipt, child, 'grant');
    expect(grant.status).toBe(200);
    const childConsentId: string = claimsOf(issued.body.access_token).consent_id;
    const stored = await vault.getConsent(childConsentId);
    const real = vault.getConsent.bind(vault);
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const read = vi.spyOn(vault, 'getConsent');

    // SQLite keeps every consent a token names, so a missing one is authority that cannot be read.
    read.mockImplementation(async (id) => (id === consentId ? null : real(id)));
    expect((await use(root, approved.access_token)).status).toBeGreaterThanOrEqual(500);
    expect((await use(child, issued.body.access_token)).status).toBeGreaterThanOrEqual(500);
    const refusedHop = await subdelegate(root, approved.receipt, child);
    expect(refusedHop.status).toBeGreaterThanOrEqual(500);
    expect(refusedHop.body.access_token).toBeUndefined();
    const refusedRedemption = await redeem(child, grant.body.delegation_grant);
    expect(refusedRedemption.status).toBeGreaterThanOrEqual(500);
    expect(refusedRedemption.body.access_token).toBeUndefined();

    read.mockImplementation(async (id) => (id === childConsentId ? null : real(id)));
    expect((await use(child, issued.body.access_token)).status).toBeGreaterThanOrEqual(500);
    read.mockImplementation(async (id) => (id === childConsentId ? { ...stored!, chainContext: { ...stored!.chainContext, parentConsentId: 42 } } : real(id)));
    expect((await use(child, issued.body.access_token)).status).toBeGreaterThanOrEqual(500);
    expect(upstream).not.toHaveBeenCalled();
  });

  it('keeps a lost consent record as the file backend\'s compatibility path only', async () => {
    // The file backend keeps consent records in memory and has no Permission
    // storage, so it never holds a CIBA approval's finite consent; a restart
    // loses its records. SQLite keeps every record a token names.
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ sub: 'alice' }));
    for (const vaultStorage of ['file', 'sqlite'] as const) {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-ciba-lost-'));
      dirs.push(dir);
      const agent = await newAgent();
      const { app, vault } = await setup(agent, null, {
        approvalWebhookUrl: undefined, allowAgentsWithoutPermission: true, vaultStorage,
        vaultPath: path.join(dir, vaultStorage === 'file' ? 'vault.json' : 'vault.sqlite'),
      });
      const issued = await delegate(app, agent);
      expect(issued.status).toBe(200);
      expect(await vault.getConsent(claimsOf(issued.body.access_token).consent_id)).not.toBeNull();
      vi.spyOn(vault, 'getConsent').mockResolvedValue(null);
      const used = await exerciseAs(app, agent, issued.body.access_token, { url: USERINFO, method: 'GET' }, { base: BASE });
      if (vaultStorage === 'file') expect(used.status).toBe(200);
      else expect(used.status).toBeGreaterThanOrEqual(500);
    }
  });

  it('leaves a non-expiring approval and a Permission consent as they were', async () => {
    const start = startClock();
    const root = await newAgent();
    const child = await newAgent();
    const plain = await newAgent();
    const { app, vault } = await setup(root, null, { approvalWebhookUrl: undefined, requireExchangeDpop: true });
    await vault.createPermission!({
      agentId: root.did, connectionId: 'google', allowedScopes: ['openid'], delegatable: true,
      maxDelegationDepth: 1, requiresApproval: true, approver: 'admin', createdBy: 'admin',
    });
    await vault.createPermission!({
      agentId: child.did, connectionId: 'google', allowedScopes: ['openid'], delegatable: true,
      maxDelegationDepth: 1, requiresApproval: false, createdBy: 'admin',
    });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async () => Response.json({ sub: 'alice' }));

    // A CIBA consent recorded before consents carried an expiry.
    await vault.recordConsent({
      id: 'consent_unbounded', subject: 'alice', agentDid: root.did, service: 'google',
      capabilities: [{ type: 'cred_delegation', provider: 'google', operations: ['openid'] }],
      source: 'ciba', approvedBy: 'admin', expiresAt: null,
      chainContext: { appClientId: 'local', constraints: [], approver: 'admin' },
    });
    const issued = await delegate(app, root);
    expect(issued.status).toBe(200);
    expect(claimsOf(issued.body.access_token).consent_id).toBe('consent_unbounded');
    expect(issued.body.expires_in).toBe(900);
    vi.setSystemTime(start + 120_000);
    expect((await exerciseAs(app, root, issued.body.access_token, { url: USERINFO, method: 'GET' }, { base: BASE })).status).toBe(200);
    const hop = (exchange?: 'grant') => request(app).post('/api/v1/subdelegate').set('Authorization', `Bearer ${TOKEN}`).send({
      parent_receipt: issued.body.receipt, actor_token: actorTokenFor(root, '/api/v1/subdelegate', BASE),
      agent_did: child.did, service: 'google', user_id: 'alice', scopes: ['openid'], ...(exchange ? { exchange } : {}),
    });
    const childIssued = await hop();
    expect(childIssued.status).toBe(200);
    expect(claimsOf(childIssued.body.access_token)).toMatchObject({ consent_id: 'consent_unbounded', exp: claimsOf(issued.body.receipt).exp });
    // A redeemed child under it is not held to its grant's window.
    const grant = await hop('grant');
    expect(grant.body.expires_in).toBe(60);
    const staged = await request(app).post('/api/v1/token').set('Authorization', `Bearer ${TOKEN}`)
      .set('DPoP', createDpopProof(child, 'POST', `${BASE}/api/v1/token`))
      .type('form').send({
        grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
        subject_token_type: 'urn:credninja:params:oauth:token-type:delegation-grant',
        subject_token: grant.body.delegation_grant,
        actor_token_type: 'urn:ietf:params:oauth:token-type:jwt',
        actor_token: actorTokenFor(child, '/api/v1/token', BASE),
      });
    expect(staged.status).toBe(200);
    expect(claimsOf(staged.body.access_token)).toMatchObject({ consent_id: 'consent_unbounded', exp: claimsOf(issued.body.receipt).exp });
    expect(staged.body.expires_in).toBe(780);

    // A Permission consent records the Permission's expiry at issuance; the
    // Permission as it stands now governs exercise, so extending it holds.
    const permission = await vault.createPermission!({
      agentId: plain.did, connectionId: 'google', allowedScopes: ['openid'], delegatable: false,
      maxDelegationDepth: 0, requiresApproval: false, createdBy: 'admin', expiresAt: new Date(Date.now() + 60_000),
    });
    const plainIssued = await delegate(app, plain);
    expect(plainIssued.status).toBe(200);
    const plainConsent = await vault.getConsent(claimsOf(plainIssued.body.access_token).consent_id);
    expect(plainConsent).toMatchObject({ source: 'permission', expiresAt: new Date(Date.now() + 60_000).toISOString() });
    await vault.updatePermission!(permission.id, { expiresAt: new Date(Date.now() + 3_600_000) });
    vi.setSystemTime(Date.now() + 120_000);
    expect((await exerciseAs(app, plain, plainIssued.body.access_token, { url: USERINFO, method: 'GET' }, { base: BASE })).status).toBe(200);
  });
});
