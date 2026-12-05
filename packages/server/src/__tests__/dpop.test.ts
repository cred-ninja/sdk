/**
 * DPoP-bound handles (RFC 9449). A brokered handle is issued only to a did:key
 * agent, bound to that key, and usable only with a fresh DPoP proof by it:
 * the handle id and the deployment Bearer credential together are no longer
 * enough. Proofs come from the TypeScript client's createDpopProof(), so the
 * suite also checks that client and server agree on the wire format.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import request from 'supertest';
import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';
import Database from 'better-sqlite3';
import { createActorToken, createDpopProof, generateAgentIdentity, type AgentIdentity } from '@credninja/sdk';
import { canonicalJson, didKeyConfirmation } from '@credninja/attenuation';
import { createServer } from '../server.js';
import { loadConfig } from '../config.js';
import { dpopAth, normalizeHtu, verifyDpopProof } from '../dpop.js';
import type { ServerConfig } from '../config.js';
import { newP256DpopAgent } from './token-helpers.js';

const TEST_TOKEN = `cred_at_${crypto.randomBytes(32).toString('hex')}`;
const TEST_ADMIN_TOKEN = `cred_admin_${crypto.randomBytes(32).toString('hex')}`;
const BASE = 'http://localhost:3456';
const USERINFO = 'https://www.googleapis.com/oauth2/v3/userinfo';

const tmpDirs: string[] = [];

function makeConfig(overrides?: Partial<ServerConfig>): ServerConfig {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-dpop-'));
  tmpDirs.push(dir);
  return {
    port: 0,
    host: '127.0.0.1',
    vaultPassphrase: 'test-passphrase-not-for-production',
    vaultStorage: 'sqlite',
    vaultPath: path.join(dir, 'vault.sqlite'),
    tofuStorage: 'file',
    tofuPath: path.join(dir, 'tofu.json'),
    adminToken: TEST_ADMIN_TOKEN,
    agentToken: TEST_TOKEN,
    allowAgentsWithoutPermission: true,
    providers: [{
      slug: 'google',
      clientId: 'test-google-client-id',
      clientSecret: 'test-google-client-secret',
      defaultScopes: ['openid', 'email', 'profile'],
    }],
    redirectBaseUri: BASE,
    ...overrides,
  };
}

async function setup(overrides?: Partial<ServerConfig>, agents: AgentIdentity[] = []) {
  const { app, vault } = createServer(makeConfig(overrides));
  await vault.init();
  await vault.store({
    provider: 'google',
    userId: 'alice',
    accessToken: 'ya29.dpop',
    expiresAt: new Date(Date.now() + 3600 * 1000),
    scopes: ['openid', 'email', 'profile'],
  });
  for (const agent of agents) {
    await vault.createPermission!({
      agentId: agent.did,
      connectionId: 'google',
      allowedScopes: ['openid', 'email', 'profile'],
      delegatable: true,
      maxDelegationDepth: 3,
      requiresApproval: false,
      createdBy: 'admin',
    });
  }
  return { app };
}

type App = Parameters<typeof request>[0];

async function setupWithVault(overrides?: Partial<ServerConfig>) {
  const { app, vault } = createServer(makeConfig(overrides));
  await vault.init();
  return { app, vault };
}

function makeServer(overrides?: Partial<ServerConfig>) {
  return createServer(makeConfig(overrides));
}

function delegate(app: App, agentDid: string | undefined, proof?: string, body: Record<string, unknown> = {}) {
  const req = request(app).post('/api/v1/delegate').set('Authorization', `Bearer ${TEST_TOKEN}`);
  if (proof !== undefined) req.set('DPoP', proof);
  return req.send({
    service: 'google',
    user_id: 'alice',
    scopes: ['openid', 'email'],
    token_format: 'handle',
    ...(agentDid ? { agent_did: agentDid } : {}),
    ...body,
  });
}

function delegateAs(app: App, agent: AgentIdentity, body: Record<string, unknown> = {}) {
  return delegate(app, agent.did, createDpopProof(agent, 'POST', `${BASE}/api/v1/delegate`), body);
}

function useBody(_token?: string, extra: Record<string, unknown> = {}) {
  return { url: USERINFO, method: 'GET', ...extra };
}

/** Exercise with a Delegation Token (RFC 9449: Authorization: DPoP <token>). */
function use(app: App, token: string, proof?: string, body: Record<string, unknown> = useBody(token)) {
  const req = request(app).post('/api/v1/use').set('Authorization', `DPoP ${token}`);
  if (proof !== undefined) req.set('DPoP', proof);
  return req.send(body);
}

/** A proof for exactly this request body, as the SDK's use() makes it. */
function proofFor(agent: AgentIdentity, delegationId: string, body: Record<string, unknown> = useBody(delegationId), nonce?: string) {
  return createDpopProof(agent, 'POST', `${BASE}/api/v1/use`, delegationId, body, nonce);
}

function useAs(app: App, agent: AgentIdentity, delegationId: string) {
  return use(app, delegationId, proofFor(agent, delegationId));
}

function reqHash(body: unknown): string {
  return crypto.createHash('sha256').update(canonicalJson(body), 'utf8').digest('base64url');
}

/** A proof with chosen header and claims, signed by `agent`'s key (for malformed cases). */
function craftProof(agent: AgentIdentity, claims: Record<string, unknown>, header: Record<string, unknown> = {}): string {
  const key = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(agent.privateKey)]),
    format: 'der',
    type: 'pkcs8',
  });
  const jwk = crypto.createPublicKey(key).export({ format: 'jwk' }) as Record<string, string>;
  const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
  const input = `${encode({ alg: 'EdDSA', typ: 'dpop+jwt', jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x }, ...header })}.${encode(claims)}`;
  return `${input}.${crypto.sign(null, Buffer.from(input), key).toString('base64url')}`;
}

function useClaims(delegationId: string, overrides: Record<string, unknown> = {}) {
  return {
    htm: 'POST',
    htu: `${BASE}/api/v1/use`,
    iat: Math.floor(Date.now() / 1000),
    jti: crypto.randomUUID(),
    ath: crypto.createHash('sha256').update(delegationId, 'ascii').digest('base64url'),
    cred_req: reqHash(useBody(delegationId)),
    ...overrides,
  };
}

function mockUpstream() {
  return vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify({ sub: 'alice' }), {
    status: 200,
    headers: { 'content-type': 'application/json' },
  }));
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  for (const dir of tmpDirs.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

describe('DPoP algorithm policy', () => {
  it('validates the hosted setting and keeps absent configuration optional', () => {
    vi.stubEnv('VAULT_PASSPHRASE', 'test-passphrase-not-for-production');
    vi.stubEnv('AGENT_TOKEN', TEST_TOKEN);
    vi.stubEnv('ADMIN_TOKEN', TEST_ADMIN_TOKEN);
    vi.stubEnv('CRED_DPOP_ACCEPTED_ALGS', undefined);
    expect(loadConfig().dpopAcceptedAlgs).toBeUndefined();
    vi.stubEnv('CRED_DPOP_ACCEPTED_ALGS', 'ES256');
    expect(loadConfig().dpopAcceptedAlgs).toEqual(['ES256']);
    vi.stubEnv('CRED_DPOP_ACCEPTED_ALGS', ' ES256, EdDSA ');
    expect(loadConfig().dpopAcceptedAlgs).toEqual(['EdDSA', 'ES256']);
    for (const invalid of ['', ' ', 'EdDSA,', ',ES256', 'EdDSA,,ES256', 'eddsa', 'EdDSA,EdDSA', 'EdDSA,RS256']) {
      vi.stubEnv('CRED_DPOP_ACCEPTED_ALGS', invalid);
      expect(() => loadConfig()).toThrow('CRED_DPOP_ACCEPTED_ALGS');
    }
  });

  it('rejects invalid programmatic settings at construction', () => {
    for (const invalid of [[], ['EdDSA', 'EdDSA'], ['RS256'], ['EdDSA', 'RS256'], 'EdDSA', null, [undefined]]) {
      const config = makeConfig();
      Object.assign(config, { dpopAcceptedAlgs: invalid });
      expect(() => createServer(config)).toThrow('dpopAcceptedAlgs');
    }
  });

  it('uses a startup snapshot for each instance and preserves the default challenge order', async () => {
    const ed = await generateAgentIdentity();
    const ec = newP256DpopAgent();
    const url = `${BASE}/api/v1/delegate`;
    const requestEd = (app: App) => delegate(app, ed.did, createDpopProof(ed, 'POST', url));
    const requestEc = (app: App) => delegate(app, ec.did, ec.proof('POST', url));
    const configured: NonNullable<ServerConfig['dpopAcceptedAlgs']>[number][] = ['ES256'];
    const edOnly = await setup({ dpopAcceptedAlgs: ['EdDSA'] });
    const ecOnly = await setup({ dpopAcceptedAlgs: configured });
    const defaults = await setup();
    const both = await setup({ dpopAcceptedAlgs: ['ES256', 'EdDSA'] });
    configured.splice(0, 1, 'EdDSA');

    expect((await requestEd(edOnly.app)).status).toBe(200);
    expect((await requestEc(ecOnly.app)).status).toBe(200);
    expect((await requestEd(defaults.app)).status).toBe(200);
    expect((await requestEc(defaults.app)).status).toBe(200);
    for (const [res, algs] of [
      [await requestEc(edOnly.app), 'EdDSA'],
      [await requestEd(ecOnly.app), 'ES256'],
      [await delegate(defaults.app, ed.did), 'EdDSA ES256'],
      [await delegate(both.app, ed.did), 'EdDSA ES256'],
    ] as const) {
      expect(res.status).toBe(401);
      expect(res.body.error).toBe('invalid_dpop_proof');
      expect(res.headers['www-authenticate']).toBe(`DPoP error="invalid_dpop_proof", algs="${algs}"`);
    }
  });
});

describe('DPoP at handle issuance (/api/v1/delegate)', () => {
  it('binds the handle to the key the agent proves', async () => {
    const agent = await generateAgentIdentity();
    const { app } = await setup();
    const res = await delegateAs(app, agent);
    expect(res.status).toBe(200);
    expect(res.body.cnf).toEqual({ jkt: didKeyConfirmation(agent.did)!.jkt });
    const receiptClaims = JSON.parse(Buffer.from(res.body.receipt.split('.')[1], 'base64url').toString('utf8'));
    expect(receiptClaims.cnf).toEqual(res.body.cnf);
  });

  it('refuses a handle request without a proof', async () => {
    const agent = await generateAgentIdentity();
    const { app } = await setup();
    const res = await delegate(app, agent.did);
    expect(res.status).toBe(401);
    expect(res.body.error).toBe('invalid_dpop_proof');
    expect(res.headers['www-authenticate']).toMatch(/^DPoP error="invalid_dpop_proof"/);
  });

  it('refuses a handle request that names no did:key agent', async () => {
    const { app } = await setup();
    expect((await delegate(app, undefined)).body.error).toBe('agent_key_required');
    expect((await delegate(app, 'did:web:agent.example')).body.error).toBe('agent_key_required');
  });

  it('refuses a proof by a key other than the agent named', async () => {
    const [agent, other] = [await generateAgentIdentity(), await generateAgentIdentity()];
    const { app } = await setup();
    const res = await delegate(app, agent.did, createDpopProof(other, 'POST', `${BASE}/api/v1/delegate`));
    expect(res.status).toBe(401);
    expect(res.body.message).toMatch(/not the key of/);
  });

  it('hands out no provider token by default', async () => {
    const { app } = await setup();
    const raw = await delegate(app, undefined, undefined, { token_format: 'raw' });
    expect(raw.status).toBe(403);
    expect(raw.body.error).toBe('raw_token_disabled');
    expect(JSON.stringify(raw.body)).not.toContain('ya29.dpop');
    const legacy = await request(app).get('/api/token/google').query({ user_id: 'alice' }).set('Authorization', `Bearer ${TEST_TOKEN}`);
    expect(legacy.status).toBe(403);
    expect(legacy.body.error).toBe('raw_token_disabled');
    expect(JSON.stringify(legacy.body)).not.toContain('ya29.dpop');
  });

  it('hands out the provider token only when CRED_ALLOW_RAW_TOKENS=true, and warns', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { app } = await setup({ allowRawTokens: true });
    expect(warn.mock.calls.some(([m]) => String(m).includes('CRED_ALLOW_RAW_TOKENS=true'))).toBe(true);
    const res = await delegate(app, undefined, undefined, { token_format: 'raw' });
    expect(res.status).toBe(200);
    expect(res.body.access_token).toBe('ya29.dpop');
  });
});

describe('DPoP at exercise (/api/v1/use)', () => {
  async function handleFor(agent: AgentIdentity) {
    const { app } = await setup();
    const res = await delegateAs(app, agent);
    expect(res.status).toBe(200);
    return { app, id: res.body.access_token as string };
  }

  it('brokers the call with a proof by the bound key', async () => {
    const agent = await generateAgentIdentity();
    const { app, id } = await handleFor(agent);
    const upstream = mockUpstream();
    const res = await useAs(app, agent, id);
    expect(res.status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('refuses the handle id and Bearer credential without a proof, before any upstream call', async () => {
    const agent = await generateAgentIdentity();
    const { app, id } = await handleFor(agent);
    const upstream = mockUpstream();
    const res = await use(app, id);
    expect(res.status).toBe(401);
    expect(res.body.error).toBe('invalid_dpop_proof');
    expect(upstream).not.toHaveBeenCalled();
  });

  it('does not reveal the bound agent to a caller without its key', async () => {
    const [agent, thief] = [await generateAgentIdentity(), await generateAgentIdentity()];
    const { app, id } = await handleFor(agent);
    const res = await useAs(app, thief, id);
    expect(res.status).toBe(401);
    expect(JSON.stringify(res.body)).not.toContain(agent.did);
  });

  it('keeps the bound agent out of the audit entry a Bearer caller can read', async () => {
    const [agent, thief] = [await generateAgentIdentity(), await generateAgentIdentity()];
    const { app, id } = await handleFor(agent);
    expect((await useAs(app, thief, id)).status).toBe(401);
    const audit = await request(app).get('/api/v1/audit').query({ user_id: 'alice' }).set('Authorization', `Bearer ${TEST_TOKEN}`);
    expect(audit.status).toBe(200);
    const text = JSON.stringify(audit.body);
    expect(text).toContain('invalid_dpop_proof');
    expect(text).not.toContain(agent.did);
  });

  it('refuses a valid proof by another agent', async () => {
    const [agent, thief] = [await generateAgentIdentity(), await generateAgentIdentity()];
    const { app, id } = await handleFor(agent);
    const upstream = mockUpstream();
    expect((await useAs(app, thief, id)).status).toBe(401);
    expect(upstream).not.toHaveBeenCalled();
  });

  it('refuses a proof made for another handle (ath)', async () => {
    const agent = await generateAgentIdentity();
    const { app } = await setup();
    const first = (await delegateAs(app, agent)).body.access_token;
    const second = (await delegateAs(app, agent)).body.access_token;
    const res = await use(app, first, createDpopProof(agent, 'POST', `${BASE}/api/v1/use`, second, useBody(first)));
    expect(res.status).toBe(401);
    expect(res.body.error).toBe('invalid_dpop_proof');
  });

  it('refuses a replayed proof', async () => {
    const agent = await generateAgentIdentity();
    const { app, id } = await handleFor(agent);
    mockUpstream();
    const proof = proofFor(agent, id);
    expect((await use(app, id, proof)).status).toBe(200);
    const replay = await use(app, id, proof);
    expect(replay.status).toBe(401);
    expect(replay.body.error).toBe('invalid_dpop_proof');
  });

  it('refuses a proof for another method or URL', async () => {
    const agent = await generateAgentIdentity();
    const { app, id } = await handleFor(agent);
    expect((await use(app, id, createDpopProof(agent, 'GET', `${BASE}/api/v1/use`, id, useBody(id)))).status).toBe(401);
    expect((await use(app, id, createDpopProof(agent, 'POST', `${BASE}/api/v1/delegate`, id, useBody(id)))).status).toBe(401);
    expect((await use(app, id, createDpopProof(agent, 'POST', 'https://attacker.example/api/v1/use', id, useBody(id)))).status).toBe(401);
  });

  it('authorizes exactly the request the proof names (cred_req)', async () => {
    const agent = await generateAgentIdentity();
    const { app, id } = await handleFor(agent);
    const upstream = mockUpstream();
    const proof = proofFor(agent, id);
    expect((await use(app, id, proof, useBody(id, { url: 'https://www.googleapis.com/oauth2/v3/tokeninfo' }))).status).toBe(401);
    expect((await use(app, id, proofFor(agent, id), useBody(id, { method: 'DELETE' }))).status).toBe(401);
    expect((await use(app, id, proofFor(agent, id), useBody(id, { extra_headers: { 'X-HTTP-Method-Override': 'DELETE' } }))).status).toBe(401);
    expect((await use(app, id, proofFor(agent, id), useBody(id, { quantities: { max_calls: 0 } }))).status).toBe(401);
    expect(upstream).not.toHaveBeenCalled();
    const { cred_req: _omit, ...unbound } = useClaims(id);
    expect((await use(app, id, craftProof(agent, unbound))).status).toBe(401);
    expect(upstream).not.toHaveBeenCalled();
    expect((await use(app, id, proofFor(agent, id))).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('accepts a query or fragment on htu, which RFC 9449 excludes from the comparison', async () => {
    const agent = await generateAgentIdentity();
    const { app, id } = await handleFor(agent);
    mockUpstream();
    const res = await use(app, id, craftProof(agent, useClaims(id, { htu: `${BASE}/api/v1/use?x=1#y` })));
    expect(res.status).toBe(200);
  });

  it('refuses stale, future, and incomplete proofs', async () => {
    const agent = await generateAgentIdentity();
    const { app, id } = await handleFor(agent);
    const now = Math.floor(Date.now() / 1000);
    for (const claims of [{ iat: now - 600 }, { iat: now + 600 }, { jti: undefined }, { ath: undefined }]) {
      expect((await use(app, id, craftProof(agent, useClaims(id, claims)))).status).toBe(401);
    }
  });

  it('refuses malformed proof headers', async () => {
    const agent = await generateAgentIdentity();
    const { app, id } = await handleFor(agent);
    const claims = useClaims(id);
    const withPrivate = craftProof(agent, claims, {
      jwk: { ...(JSON.parse(Buffer.from(craftProof(agent, claims).split('.')[0]!, 'base64url').toString()).jwk), d: 'AAAA' },
    });
    const tampered = proofFor(agent, id).replace(/\.[^.]+$/, '.AAAA');
    for (const proof of [
      craftProof(agent, claims, { typ: 'JWT' }),
      craftProof(agent, claims, { alg: 'none' }),
      craftProof(agent, claims, { jwk: undefined }),
      withPrivate,
      tampered,
    ]) {
      expect((await use(app, id, proof)).status).toBe(401);
    }
  });

  it('refuses more than one DPoP header', async () => {
    const agent = await generateAgentIdentity();
    const { app, id } = await handleFor(agent);
    const proof = proofFor(agent, id);
    const res = await use(app, id, `${proof}, ${proof}`);
    expect(res.status).toBe(401);
    expect(res.body.error).toBe('invalid_dpop_proof');
  });
});

describe('opt-in resource-server DPoP nonce', () => {
  it('defaults to off and accepts the explicit single-process profile', () => {
    vi.stubEnv('VAULT_PASSPHRASE', 'test-passphrase-not-for-production');
    vi.stubEnv('AGENT_TOKEN', TEST_TOKEN);
    vi.stubEnv('ADMIN_TOKEN', TEST_ADMIN_TOKEN);
    vi.stubEnv('CRED_USE_DPOP_NONCE_MODE', undefined);
    expect(loadConfig().useDpopNonceMode).toBeUndefined();
    vi.stubEnv('CRED_USE_DPOP_NONCE_MODE', 'single-process');
    expect(loadConfig().useDpopNonceMode).toBe('single-process');
    vi.stubEnv('CRED_USE_DPOP_NONCE_MODE', 'multi-process');
    expect(() => loadConfig()).toThrow('CRED_USE_DPOP_NONCE_MODE');
  });

  it('checks the proof before issuing a nonce and preserves both replay checks', async () => {
    const agent = await generateAgentIdentity();
    const publicBase = 'https://broker.example.test';
    const { app } = await setup({ useDpopNonceMode: 'single-process', dpopAcceptedAlgs: ['EdDSA'], redirectBaseUri: publicBase }, [agent]);
    const upstream = mockUpstream();
    const issued = await delegate(app, agent.did, createDpopProof(agent, 'POST', `${publicBase}/api/v1/delegate`));
    expect(issued.status).toBe(200);
    expect(issued.headers).not.toHaveProperty('dpop-nonce');
    const token: string = issued.body.access_token;
    const proof = (body = useBody(token), nonce?: string) => createDpopProof(agent, 'POST', `${publicBase}/api/v1/use`, token, body, nonce);

    const invalid = await use(app, token, proof(useBody(token, { extra_headers: { Accept: 'text/plain' } })));
    expect(invalid.status).toBe(401);
    expect(invalid.body.error).toBe('invalid_dpop_proof');
    expect(invalid.headers).not.toHaveProperty('dpop-nonce');

    const initialProof = proof();
    const challenge = await use(app, token, initialProof);
    expect(challenge.status).toBe(401);
    expect(challenge.body.error).toBe('use_dpop_nonce');
    expect(challenge.headers['www-authenticate']).toBe('DPoP error="use_dpop_nonce", algs="EdDSA"');
    expect(challenge.headers['cache-control']).toBe('no-store');
    const nonce: string = challenge.headers['dpop-nonce'];
    expect(nonce).toBeTruthy();
    const repeatedInitial = await use(app, token, initialProof);
    expect(repeatedInitial.body.error).toBe('invalid_dpop_proof');
    expect(upstream).not.toHaveBeenCalled();

    const retry = proof(undefined, nonce);
    const duplicates = await Promise.all([
      use(app, token, retry),
      use(app, token, retry),
      use(app, token, proof(undefined, nonce)),
    ]);
    expect(duplicates.map((response) => response.status).sort()).toEqual([200, 401, 401]);
    expect(duplicates.filter((response) => response.status === 401).map((response) => response.body.error))
      .toEqual(['invalid_dpop_proof', 'invalid_dpop_proof']);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('binds independently issued challenges to their token and body and expires them after 60 seconds', async () => {
    const agent = await generateAgentIdentity();
    const { app } = await setup({ useDpopNonceMode: 'single-process' }, [agent]);
    const upstream = mockUpstream();
    const first = await delegateAs(app, agent);
    const second = await delegateAs(app, agent);
    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    const token: string = first.body.access_token;
    const otherToken: string = second.body.access_token;
    const clock = vi.spyOn(Date, 'now');
    const start = Date.now();
    clock.mockReturnValue(start);
    const initial = await useAs(app, agent, token);
    const nonce: string = initial.headers['dpop-nonce'];
    const otherBody = useBody(token, { extra_headers: { Accept: 'application/json' } });
    const changedBody = await use(app, token, proofFor(agent, token, otherBody, nonce), otherBody);
    const changedToken = await use(app, otherToken, proofFor(agent, otherToken, useBody(otherToken), nonce));
    for (const response of [changedBody, changedToken]) {
      expect(response.status).toBe(401);
      expect(response.body.error).toBe('use_dpop_nonce');
      expect(response.headers['dpop-nonce']).not.toBe(nonce);
    }
    clock.mockReturnValue(start + 60_000);
    const expired = await use(app, token, proofFor(agent, token, useBody(token), nonce));
    expect(expired.status).toBe(401);
    expect(expired.body.error).toBe('use_dpop_nonce');
    expect(upstream).not.toHaveBeenCalled();
    clock.mockReturnValue(start + 61_000);
    const newer = await useAs(app, agent, token);
    expect(newer.headers['dpop-nonce']).not.toBe(expired.headers['dpop-nonce']);
    const results = await Promise.all(
      [expired, newer].map((response) => use(app, token, proofFor(agent, token, useBody(token), response.headers['dpop-nonce']))),
    );
    expect(results.map((response) => response.status)).toEqual([200, 200]);
    expect(upstream).toHaveBeenCalledTimes(2);
  });
});

describe('DPoP across sub-delegation', () => {
  function subdelegate(app: App, parentReceipt: string, delegator: AgentIdentity, childDid: string, body: Record<string, unknown> = {}) {
    return request(app).post('/api/v1/subdelegate').set('Authorization', `Bearer ${TEST_TOKEN}`).send({
      parent_receipt: parentReceipt,
      actor_token: createActorToken(delegator, `${BASE}/api/v1/subdelegate`),
      agent_did: childDid,
      service: 'google',
      user_id: 'alice',
      scopes: ['openid'],
      ...body,
    });
  }

  it('binds a child handle to the receiving agent, not to the delegator who holds it', async () => {
    const [root, child] = [await generateAgentIdentity(), await generateAgentIdentity()];
    const { app } = await setup(undefined, [child]);
    const parent = await delegateAs(app, root);
    const sub = await subdelegate(app, parent.body.receipt, root, child.did);
    expect(sub.status).toBe(200);
    expect(sub.body.cnf).toEqual({ jkt: didKeyConfirmation(child.did)!.jkt });
    const upstream = mockUpstream();
    expect((await useAs(app, root, sub.body.access_token)).status).toBe(401);
    expect((await useAs(app, child, sub.body.access_token)).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it('requires the delegator\'s actor_token even when CRED_REQUIRE_AGENT_IDENTITY=false', async () => {
    const [root, thief] = [await generateAgentIdentity(), await generateAgentIdentity()];
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { app } = await setup({ requireAgentIdentity: false }, [thief]);
    const parent = await delegateAs(app, root);
    const res = await request(app).post('/api/v1/subdelegate').set('Authorization', `Bearer ${TEST_TOKEN}`).send({
      parent_receipt: parent.body.receipt,
      agent_did: thief.did,
      service: 'google',
      user_id: 'alice',
      scopes: ['openid'],
    });
    expect(res.status).toBe(401);
    expect(res.body.error).toBe('agent_identity_required');
  });

  it('refuses to sub-delegate to an agent with no key to bind', async () => {
    const root = await generateAgentIdentity();
    const { app } = await setup();
    const parent = await delegateAs(app, root);
    const res = await subdelegate(app, parent.body.receipt, root, 'did:web:agent.example');
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('agent_key_required');
  });

  it('binds the handle issued by token exchange to the agent that redeemed the grant', async () => {
    const [root, child] = [await generateAgentIdentity(), await generateAgentIdentity()];
    const { app } = await setup(undefined, [child]);
    const parent = await delegateAs(app, root);
    const grant = await subdelegate(app, parent.body.receipt, root, child.did, { exchange: 'grant' });
    expect(grant.status).toBe(200);
    const issued = await request(app).post('/api/v1/token').set('Authorization', `Bearer ${TEST_TOKEN}`)
      .set('DPoP', createDpopProof(child, 'POST', `${BASE}/api/v1/token`)).type('form').send({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token: grant.body.delegation_grant,
      subject_token_type: 'urn:credninja:params:oauth:token-type:delegation-grant',
      actor_token: createActorToken(child, `${BASE}/api/v1/token`),
      actor_token_type: 'urn:ietf:params:oauth:token-type:jwt',
    });
    expect(issued.status).toBe(200);
    const handle = issued.body.access_token as string;
    const upstream = mockUpstream();
    expect((await use(app, handle)).status).toBe(401);
    expect((await useAs(app, root, handle)).status).toBe(401);
    expect((await useAs(app, child, handle)).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });
});

describe('CRED_REQUIRE_DPOP (removed)', () => {
  it('is ignored with a warning: every delegation is DPoP-bound', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    vi.stubEnv('VAULT_PASSPHRASE', 'test-passphrase-not-for-production');
    vi.stubEnv('AGENT_TOKEN', `cred_at_${'a'.repeat(64)}`);
    vi.stubEnv('ADMIN_TOKEN', `cred_admin_${'b'.repeat(64)}`);
    vi.stubEnv('CRED_REQUIRE_DPOP', 'false');
    try {
      const config = loadConfig();
      expect('requireDpop' in config).toBe(false);
      expect(warn.mock.calls.some(([m]) => String(m).includes('CRED_REQUIRE_DPOP is ignored'))).toBe(true);
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe('verifyDpopProof', () => {
  const htu = `${BASE}/api/v1/use`;
  const handle = 'del_example';
  function check(agentDid: string, proof: string, seen = new Set<string>()) {
    return verifyDpopProof(proof, {
      agentDid,
      htm: 'POST',
      htu,
      ath: dpopAth(handle),
      seenJti: (key) => (seen.has(key) ? true : (seen.add(key), false)),
    });
  }

  it('names the reason for each rejected proof', async () => {
    const agent = await generateAgentIdentity();
    const other = await generateAgentIdentity();
    const now = Math.floor(Date.now() / 1000);
    const claims = useClaims(handle);
    const cases: Array<[string, RegExp]> = [
      [craftProof(agent, { ...claims, htm: 'GET' }), /htm/],
      [craftProof(agent, { ...claims, htu: `${BASE}/api/v1/delegate` }), /htu/],
      [craftProof(agent, { ...claims, htu: 'ftp://localhost:3456/api/v1/use' }), /htu/],
      [craftProof(agent, { ...claims, iat: now - 600 }), /too old/],
      [craftProof(agent, { ...claims, iat: now + 600 }), /future/],
      [craftProof(agent, { ...claims, jti: undefined }), /jti/],
      [craftProof(agent, { ...claims, ath: undefined }), /ath/],
      [craftProof(agent, claims, { typ: 'JWT' }), /typ/],
      [craftProof(agent, claims, { alg: 'none' }), /signature/],
      [craftProof(agent, claims, { alg: 'ES256' }), /signature/],
      [craftProof(agent, claims, { jwk: undefined }), /jwk/],
      [createDpopProof(other, 'POST', htu, handle), /not the key of/],
      [createDpopProof(agent, 'POST', htu, handle).replace(/\.[^.]+$/, '.AAAA'), /signature/],
    ];
    for (const [proof, reason] of cases) {
      const result = check(agent.did, proof);
      expect(result.ok, String(reason)).toBe(false);
      if (!result.ok) expect(result.message).toMatch(reason);
    }
  });

  it('names a request mismatch (cred_req)', async () => {
    const agent = await generateAgentIdentity();
    const result = verifyDpopProof(craftProof(agent, useClaims(handle)), {
      agentDid: agent.did,
      htm: 'POST',
      htu,
      ath: dpopAth(handle),
      req: reqHash(useBody(handle, { method: 'DELETE' })),
      seenJti: () => false,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.message).toMatch(/cred_req/);
  });

  it('does not spend a jti on a proof that fails', async () => {
    const agent = await generateAgentIdentity();
    const seen = new Set<string>();
    const claims = useClaims(handle, { jti: 'fixed-jti' });
    expect(check(agent.did, craftProof(agent, claims).replace(/\.[^.]+$/, '.AAAA'), seen).ok).toBe(false);
    expect(check(agent.did, craftProof(agent, { ...claims, htm: 'GET' }), seen).ok).toBe(false);
    expect(check(agent.did, craftProof(agent, claims), seen).ok).toBe(true);
    expect(check(agent.did, craftProof(agent, claims), seen).ok).toBe(false);
  });

  it('compares htu by scheme, host, port and path, as RFC 9449 does', async () => {
    const agent = await generateAgentIdentity();
    expect(normalizeHtu('HTTP://LocalHost:3456/api/v1/use?x=1#y')).toBe(normalizeHtu(htu));
    expect(normalizeHtu('https://cred.example:443/api/v1/use')).toBe('https://cred.example/api/v1/use');
    expect(normalizeHtu('http://127.0.0.1:3456/api/v1/use')).not.toBe(normalizeHtu(htu));
    expect(check(agent.did, craftProof(agent, useClaims(handle, { htu: 'HTTP://LOCALHOST:3456/api/v1/use' }))).ok).toBe(true);
  });

  it('accepts an ES256 proof from a P-256 did:key agent', () => {
    const agent = newP256DpopAgent();
    const proof = agent.proof('POST', htu, handle, useBody(handle));
    expect(check(agent.did, proof).ok).toBe(true);
    const [header, claims, signature] = proof.split('.');
    const decoded = JSON.parse(Buffer.from(header!, 'base64url').toString('utf8'));
    const wrongAlg = Buffer.from(JSON.stringify({ ...decoded, alg: 'EdDSA' })).toString('base64url');
    expect(check(agent.did, `${wrongAlg}.${claims}.${signature}`).ok).toBe(false);
  });
});

describe('DPoP together with Web Bot Auth', () => {
  function signWebBotAuthRequest(url: string, keyId: string, privateKey: crypto.KeyObject): Record<string, string> {
    const created = Math.floor(Date.now() / 1000);
    const nonce = crypto.randomBytes(12).toString('base64url');
    const signatureAgent = `${BASE}/.well-known/http-message-signatures-directory`;
    const params = `("@authority" "signature-agent");created=${created};expires=${created + 60};nonce="${nonce}";alg="ed25519";keyid="${keyId}";tag="web-bot-auth"`;
    const base = [`"@authority": ${new URL(url).host}`, `"signature-agent": "${signatureAgent}"`, `"@signature-params": ${params}`].join('\n');
    const signature = crypto.sign(null, Buffer.from(base, 'utf8'), privateKey).toString('base64');
    return { 'Signature-Agent': `"${signatureAgent}"`, 'Signature-Input': `sig1=${params}`, Signature: `sig1=:${signature}:` };
  }

  it('hashes the /use body as the client sent it, before Web Bot Auth adds members', async () => {
    const agent = await generateAgentIdentity();
    const { app } = await setup({ webBotAuthMode: 'require' });
    const wba = crypto.generateKeyPairSync('ed25519');
    const spki = wba.publicKey.export({ type: 'spki', format: 'der' });
    const key = await request(app).post('/api/v1/web-bot-auth/keys').set('Authorization', `Bearer ${TEST_TOKEN}`)
      .send({ public_key: Buffer.from(spki.subarray(-32)).toString('base64') });
    expect(key.status).toBe(201);
    const minted = await request(app).post('/api/v1/delegate').set('Host', 'localhost:3456')
      .set('Authorization', `Bearer ${TEST_TOKEN}`)
      .set(signWebBotAuthRequest(`${BASE}/api/v1/delegate`, key.body.key_id, wba.privateKey))
      .set('DPoP', createDpopProof(agent, 'POST', `${BASE}/api/v1/delegate`))
      .send({ service: 'google', user_id: 'alice', scopes: ['openid', 'email'], token_format: 'handle', agent_did: agent.did });
    expect(minted.status).toBe(200);
    const token = minted.body.access_token as string;
    const upstream = mockUpstream();
    const res = await request(app).post('/api/v1/use').set('Host', 'localhost:3456')
      .set('Authorization', `DPoP ${token}`)
      .set(signWebBotAuthRequest(`${BASE}/api/v1/use`, key.body.key_id, wba.privateKey))
      .set('DPoP', proofFor(agent, token))
      .send(useBody(token));
    expect(res.status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });
});

describe('lifetimes (Section 10.6) and the revocation path (Section 7)', () => {
  function claimsOf(jws: string): Record<string, number> {
    return JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8'));
  }

  it('issues receipts for 15 minutes by default, and handles no longer', async () => {
    const agent = await generateAgentIdentity();
    const { app } = await setup();
    const res = await delegateAs(app, agent);
    expect(res.status).toBe(200);
    const receipt = claimsOf(res.body.receipt);
    expect(receipt.exp! - receipt.iat!).toBe(900);
    expect(res.body.expires_in).toBeLessThanOrEqual(900);
  });

  it('never lets a handle outlive the provider token it brokers', async () => {
    const agent = await generateAgentIdentity();
    const { app, vault } = await setupWithVault();
    await vault.store({
      provider: 'google',
      userId: 'alice',
      accessToken: 'ya29.short',
      expiresAt: new Date(Date.now() + 120 * 1000),
      scopes: ['openid', 'email', 'profile'],
    });
    const res = await delegateAs(app, agent);
    expect(res.status).toBe(200);
    expect(res.body.expires_in).toBeLessThanOrEqual(120);
  });

  it('refuses a configured lifetime over 1 hour', () => {
    expect(() => makeServer({ receiptTtlSeconds: 3601 })).toThrow(/at most 3600/);
    expect(() => makeServer({ receiptTtlSeconds: 3600 })).not.toThrow();
  });

  it('observes single-token revocation refusal within 1 second of DELETE /delegation/{jti}', async () => {
    const agent = await generateAgentIdentity();
    const { app } = await setup();
    const minted = await delegateAs(app, agent);
    expect(minted.status).toBe(200);
    const id = minted.body.delegation_id as string;
    expect(claimsOf(minted.body.receipt).jti).toBe(id as unknown as number);
    const upstream = mockUpstream();
    expect((await useAs(app, agent, minted.body.access_token)).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
    upstream.mockClear();

    const started = performance.now();
    const revoked = await request(app).delete(`/delegation/${id}`).query({ user_id: 'alice' }).set('Authorization', `Bearer ${TEST_TOKEN}`);
    const acknowledgementMs = performance.now() - started;
    const res = await useAs(app, agent, minted.body.access_token);
    const refusalMs = performance.now() - started;
    if (process.env.CRED_TEST_LOG_REVOCATION === '1') {
      console.log(JSON.stringify({
        fixture: 'single', acknowledgementMs, handlerMs: revoked.body.elapsed_ms, refusalMs,
        acknowledgementStatus: revoked.status, refusalStatus: res.status, upstreamCalls: upstream.mock.calls.length,
      }));
    }
    expect(revoked.status).toBe(200);
    expect(revoked.body.revoked_count).toBe(1);
    expect(res.status).toBe(401);
    expect(res.body.error).toBe('delegation_revoked');
    expect(refusalMs).toBeLessThan(1_000);
    expect(upstream).not.toHaveBeenCalled();
  });
});

describe('GET /admin/audit/verify', () => {
  it('verifies the audit chain for the admin and refuses the agent token', async () => {
    const agent = await generateAgentIdentity();
    const { app } = await setup();
    await delegateAs(app, agent);
    const admin = await request(app).get('/admin/audit/verify').set('Authorization', `Bearer ${TEST_ADMIN_TOKEN}`);
    expect(admin.status).toBe(200);
    expect(admin.body.ok).toBe(true);
    expect(admin.body.entries).toBeGreaterThan(0);
    expect(admin.body.head.seq).toBe(admin.body.entries);
    const agentCall = await request(app).get('/admin/audit/verify').set('Authorization', `Bearer ${TEST_TOKEN}`);
    expect(agentCall.status).toBe(401);
  });

  it('answers 409 naming the first broken entry once a row is edited', async () => {
    const agent = await generateAgentIdentity();
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-dpop-'));
    tmpDirs.push(dir);
    const vaultPath = path.join(dir, 'vault.sqlite');
    const { app } = await setup({ vaultPath });
    await delegateAs(app, agent);
    const db = new Database(vaultPath);
    db.prepare("UPDATE vault_audit_events SET outcome = 'denied' WHERE chain_seq = 1").run();
    db.close();
    const res = await request(app).get('/admin/audit/verify').set('Authorization', `Bearer ${TEST_ADMIN_TOKEN}`);
    expect(res.status).toBe(409);
    expect(res.body).toMatchObject({ error: 'audit_chain_broken', ok: false, brokenAt: 1 });
  });
});
