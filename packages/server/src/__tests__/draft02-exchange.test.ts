/**
 * draft-sweeney-wimse-credential-delegation-02 on the server: receipts
 * signed behind the signer interface (EdDSA default, ES256 by key), the
 * accepted-algorithm list, the cumulative ledger across hops, the
 * Sub-Delegation Exchange single-use grant, and Chain-Verifiable Profile
 * tokens in the draft-asor-wimse-agent-delegation-chain-02 format.
 */
import { afterAll, describe, expect, it, vi } from 'vitest';
import request from 'supertest';
import fs from 'fs';
import path from 'path';
import assert from 'node:assert/strict';
import crypto, { createPrivateKey, generateKeyPairSync, type KeyObject } from 'node:crypto';
import {
  createVerificationKey,
  signCompactJws,
  staticKeyResolver,
  verifyAgentDelegationChain,
  type KnownDelegationConstraint,
} from '@credninja/attenuation';
import { createDpopProof } from '@credninja/sdk';
import { createServer } from '../server.js';
import type { ServerConfig } from '../config.js';
import { newAgent, newP256DpopAgent, delegateAs, exerciseAs, type AgentIdentity } from './token-helpers.js';

const TEST_TOKEN = `cred_at_${crypto.randomBytes(32).toString('hex')}`;
const TEST_ADMIN_TOKEN = `cred_admin_${crypto.randomBytes(32).toString('hex')}`;
const DIR = import.meta.dirname ?? __dirname;
const TEST_VAULT_PATH = path.join(DIR, '../../.test-draft02-vault.sqlite');
const TEST_TOFU_PATH = path.join(DIR, '../../.test-draft02-tofu.sqlite');
const TEST_PASSPHRASE = 'test-passphrase-for-draft02';
const BASE = 'http://localhost:3456';

function makeTestConfig(overrides?: Partial<ServerConfig>): ServerConfig {
  return {
    port: 0,
    host: '127.0.0.1',
    vaultPassphrase: TEST_PASSPHRASE,
    vaultStorage: 'sqlite',
    vaultPath: TEST_VAULT_PATH,
    tofuStorage: 'sqlite',
    tofuPath: TEST_TOFU_PATH,
    adminToken: TEST_ADMIN_TOKEN,
    agentToken: TEST_TOKEN,
    allowAgentsWithoutPermission: true,
   
    providers: [{ slug: 'google', clientId: 'id', clientSecret: 'secret', defaultScopes: ['openid'] }],
    redirectBaseUri: BASE,
    ...overrides,
  };
}

function derivedReceiptKey(): KeyObject {
  const seed = crypto.scryptSync(TEST_PASSPHRASE, 'cred:local-receipt:v1', 32);
  return createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
    format: 'der',
    type: 'pkcs8',
  });
}

type Agent = AgentIdentity;

/** The agent's Ed25519 private key as a KeyObject, for signing custom actor tokens. */
function keyOf(agent: Agent): KeyObject {
  return createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(agent.privateKey)]),
    format: 'der',
    type: 'pkcs8',
  });
}

function actorToken(agent: Agent, overrides: Record<string, unknown> = {}, key: KeyObject = keyOf(agent)): string {
  const now = Math.floor(Date.now() / 1000);
  const claims = { iss: agent.did, sub: agent.did, aud: `${BASE}/api/v1/token`, iat: now, exp: now + 120, jti: crypto.randomUUID(), ...overrides };
  return signCompactJws(claims, { alg: 'EdDSA', kid: agent.did, sign: (input) => crypto.sign(null, input, key) });
}

function decode(jws: string, part: 0 | 1): Record<string, any> {
  return JSON.parse(Buffer.from(jws.split('.')[part]!, 'base64url').toString('utf8'));
}

/**
 * A receipt carrying this server's own signature in the legacy claim layout
 * (the acting agent in `sub`, no `act`). Lets a test present a trusted but
 * ancient-shaped receipt the modern minting path would no longer produce.
 */
function legacyReceipt(payload: Record<string, unknown>): string {
  const now = Math.floor(Date.now() / 1000);
  return signCompactJws({ iss: BASE, iat: now, exp: now + 120, ...payload }, {
    alg: 'EdDSA',
    kid: createVerificationKey(derivedReceiptKey()).kid!,
    sign: (input) => crypto.sign(null, input, derivedReceiptKey()),
  });
}

const ROOT = await newAgent();
const CHILD = await newAgent();
const SIBLING = await newAgent();

async function setup(overrides?: Partial<ServerConfig>, recipients: Pick<Agent, 'did'>[] = [CHILD, SIBLING]) {
  const { app, vault } = createServer(makeTestConfig(overrides));
  await vault.init();
  await vault.store({
    provider: 'google',
    userId: 'alice',
    accessToken: 'ya29.draft02',
    expiresAt: new Date(Date.now() + 3600 * 1000),
    scopes: ['openid', 'email', 'profile'],
  });
  await vault.clearAgentRevocations([ROOT.did], 'google');
  for (const agent of recipients) {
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
  return { app, vault };
}

function delegateRoot(app: Parameters<typeof request>[0], body: Record<string, unknown> = {}) {
  return delegateAs(app, ROOT, { service: 'google', user_id: 'alice', scopes: ['openid', 'email'], ...body }, { bearer: TEST_TOKEN, base: BASE });
}

function subdelegate(app: Parameters<typeof request>[0], parentReceipt: string, agent: Pick<Agent, 'did'>, body: Record<string, unknown> = {}, delegator: Agent = ROOT) {
  return request(app).post('/api/v1/subdelegate').set('Authorization', `Bearer ${TEST_TOKEN}`).send({
    parent_receipt: parentReceipt,
    actor_token: actorToken(delegator, { aud: `${BASE}/api/v1/subdelegate` }),
    agent_did: agent.did,
    service: 'google',
    user_id: 'alice',
    scopes: ['openid'],
    ...body,
  });
}

/** Exercise a Delegation Token as the agent it is bound to. */
function use(app: Parameters<typeof request>[0], agent: Agent, token: string, quantities?: Record<string, number>) {
  return exerciseAs(app, agent, token, {
    url: 'https://www.googleapis.com/oauth2/v3/userinfo',
    method: 'GET',
    ...(quantities ? { quantities } : {}),
  }, { base: BASE });
}

function exchange(
  app: Parameters<typeof request>[0],
  grant: string,
  actor: string,
  proof: string | null = createDpopProof(CHILD, 'POST', `${BASE}/api/v1/token`),
) {
  const req = request(app).post('/api/v1/token').set('Authorization', `Bearer ${TEST_TOKEN}`).type('form');
  if (proof !== null) req.set('DPoP', proof);
  return req.send({
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    subject_token: grant,
    subject_token_type: 'urn:credninja:params:oauth:token-type:delegation-grant',
    actor_token: actor,
    actor_token_type: 'urn:ietf:params:oauth:token-type:jwt',
  });
}

afterAll(() => {
  for (const base of [TEST_VAULT_PATH, TEST_TOFU_PATH]) {
    for (const suffix of ['', '.salt', '.check', '-wal', '-shm']) {
      if (fs.existsSync(base + suffix)) fs.unlinkSync(base + suffix);
    }
  }
});

describe('receipt signing', () => {
  it('signs EdDSA by default with kid, and binds cnf to the did:key', async () => {
    const { app } = await setup();
    const res = await delegateRoot(app);
    expect(res.status).toBe(200);
    const header = decode(res.body.receipt, 0);
    expect(header.alg).toBe('EdDSA');
    expect(header.kid).toBe(createVerificationKey(derivedReceiptKey()).kid);
    const payload = decode(res.body.receipt, 1);
    expect(payload).toMatchObject({ sub: 'alice', client_id: ROOT.did, act: { sub: ROOT.did }, jti: payload.delegationId });
    expect(payload.cnf.jkt).toBeTypeOf('string');
  });

  it('signs ES256 when given a P-256 key, and the receipt anchors a sub-delegation', async () => {
    const pem = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
    const { app } = await setup({ receiptSigningKeyPem: pem });
    const root = await delegateRoot(app);
    expect(decode(root.body.receipt, 0).alg).toBe('ES256');
    const child = await subdelegate(app, root.body.receipt, CHILD);
    expect(child.status).toBe(200);
    expect(decode(child.body.receipt, 1).act).toEqual({ sub: CHILD.did, act: { sub: ROOT.did } });
  });

  it('rejects a receipt whose alg is not on the accepted list, even with a valid signature', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app);
    const pem = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey.export({ format: 'pem', type: 'pkcs8' }) as string;
    const strict = await setup({ receiptSigningKeyPem: pem, receiptAcceptedAlgs: ['ES256'] });
    const child = await subdelegate(strict.app, root.body.receipt, CHILD);
    expect(child.status).toBe(403);
    expect(child.body.error).toMatch(/signature/i);
  });

  it('needs a custom signer\'s verification key, and then verifies its own receipts', async () => {
    const { privateKey } = generateKeyPairSync('ed25519');
    const signer = { alg: 'EdDSA' as const, kid: 'hsm-1', sign: (input: Uint8Array) => crypto.sign(null, input, privateKey) };
    expect(() => createServer(makeTestConfig({ receiptSigner: signer }))).toThrow(/receiptVerificationKeys/);
    const { app } = await setup({ receiptSigner: signer, receiptVerificationKeys: [createVerificationKey(privateKey, 'hsm-1')] });
    const root = await delegateRoot(app);
    expect(decode(root.body.receipt, 0).kid).toBe('hsm-1');
    expect((await subdelegate(app, root.body.receipt, CHILD)).status).toBe(200);
  });

  it('keeps the legacy claim layout when configured', async () => {
    const { app } = await setup({ receiptClaimLayout: 'legacy' });
    const root = await delegateRoot(app);
    const payload = decode(root.body.receipt, 1);
    expect(payload.sub).toBe(ROOT.did);
    expect(payload.act).toBeUndefined();
    const child = await subdelegate(app, root.body.receipt, CHILD);
    expect(child.status).toBe(200);
  });
});

describe('caller identity on /api/v1/subdelegate', () => {
  it('rejects a valid receipt presented by a different agent', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app);
    const res = await subdelegate(app, root.body.receipt, CHILD, {}, SIBLING);
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('agent_identity_mismatch');
  });

  it('rejects a call without an actor token', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app);
    const res = await subdelegate(app, root.body.receipt, CHILD, { actor_token: undefined });
    expect(res.status).toBe(401);
    expect(res.body.error).toBe('agent_identity_required');
  });

  it('rejects an actor token addressed to another endpoint, and a replayed one', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app);
    const wrongAud = await subdelegate(app, root.body.receipt, CHILD, { actor_token: actorToken(ROOT) });
    expect(wrongAud.body.error).toBe('agent_identity_mismatch');
    const once = actorToken(ROOT, { aud: `${BASE}/api/v1/subdelegate`, jti: 'subdelegate-once' });
    expect((await subdelegate(app, root.body.receipt, CHILD, { actor_token: once })).status).toBe(200);
    expect((await subdelegate(app, root.body.receipt, SIBLING, { actor_token: once })).body.error).toBe('agent_identity_mismatch');
  });

  it('accepts the matching agent', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app);
    expect((await subdelegate(app, root.body.receipt, CHILD)).status).toBe(200);
  });

  it('refuses a trusted receipt naming a non-did:key agent, even with a fresh actor token', async () => {
    const { app } = await setup();
    const receipt = legacyReceipt({
      sub: 'agent:no-key',
      service: 'google',
      scopes: ['openid'],
      userId: 'alice',
      appClientId: 'local',
      delegationId: `del_legacy_${crypto.randomUUID()}`,
      chainDepth: 0,
    });
    const fetch = vi.spyOn(globalThis, 'fetch');
    try {
      const res = await subdelegate(app, receipt, CHILD);
      expect(res.status, JSON.stringify(res.body)).toBe(403);
      expect(res.body.error).toBe('agent_identity_unverifiable');
      expect(res.body.access_token).toBeUndefined();
      expect(res.body.receipt).toBeUndefined();
      expect(fetch).not.toHaveBeenCalled();
    } finally {
      fetch.mockRestore();
    }
  });

  it('ignores CRED_REQUIRE_AGENT_IDENTITY=false: a leaked receipt alone never mints a token, and warns', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { app } = await setup({ requireAgentIdentity: false });
    expect(warn.mock.calls.some((c) => String(c[0]).includes('CRED_REQUIRE_AGENT_IDENTITY=false is ignored'))).toBe(true);
    warn.mockRestore();
    const root = await delegateRoot(app);
    const res = await subdelegate(app, root.body.receipt, CHILD, { actor_token: undefined });
    expect(res.status).toBe(401);
    expect(res.body.access_token).toBeUndefined();
  });
});

describe('opaque constraints across delegation paths', () => {
  const opaque = [{ key: 'destination', future: { z: [1, 2], a: { nested: true } } }];

  it('inherits unknown constraints through native receipts and refuses exercise without upstream calls', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app, { constraints: opaque });
    expect(root.status).toBe(200);
    const child = await subdelegate(app, root.body.receipt, CHILD);
    expect(child.status).toBe(200);
    expect(decode(child.body.receipt, 1).constraints).toEqual(opaque);
    expect(child.body.token_type).toBe('DPoP');
    expect(decode(child.body.access_token, 1)).toMatchObject({ jti: child.body.delegation_id, client_id: CHILD.did });
    const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}'));
    try {
      expect((await use(app, CHILD, child.body.access_token)).body.error).toBe('unknown_constraint');
      expect(fetch).not.toHaveBeenCalled();
    } finally { fetch.mockRestore(); }
  });

  it('allows child-only unknown constraints and JCS-equivalent inheritance, but not changed or dropped ones', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app);
    const addition = await subdelegate(app, root.body.receipt, CHILD, { constraints: opaque });
    expect(addition.status).toBe(200);
    expect(decode(addition.body.receipt, 1).constraints).toEqual(opaque);
    const constrained = await delegateRoot(app, { constraints: opaque });
    const same = await subdelegate(app, constrained.body.receipt, CHILD, { constraints: [{ future: { a: { nested: true }, z: [1, 2] }, key: 'destination' }] });
    expect(same.status).toBe(200);
    for (const constraints of [[], [{ key: 'destination', future: { a: { nested: true }, z: [2, 1] } }]]) {
      const changed = await subdelegate(app, constrained.body.receipt, CHILD, { constraints });
      expect(changed.status).toBe(403);
      expect(changed.body.code).toBe('constraint_escalation_denied');
    }
  });

  it('retains unknown constraints through the Asor profile and single-use grant exchange', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app, { token_profile: 'agent_delegation', constraints: opaque });
    expect(root.status).toBe(200);
    const grant = await subdelegate(app, root.body.receipt, CHILD, { token_profile: 'agent_delegation', agent_delegation_chain: [root.body.agent_delegation_token], exchange: 'grant' });
    expect(grant.status).toBe(200);
    const issued = await exchange(app, grant.body.delegation_grant, actorToken(CHILD));
    expect(issued.status).toBe(200);
    expect(issued.body.issued_token_type).toBe('urn:ietf:params:oauth:token-type:access_token');
    expect(issued.body.token_type).toBe('DPoP');
    expect(decode(issued.body.receipt, 1).constraints).toEqual(opaque);
    const verified = verifyAgentDelegationChain([root.body.agent_delegation_token, issued.body.agent_delegation_token], { acceptedAlgs: ['EdDSA'], resolveKey: staticKeyResolver([createVerificationKey(derivedReceiptKey())]) });
    expect(verified.ok).toBe(true);
    if (!verified.ok) throw new Error(verified.message);
    expect(verified.leaf.constraints).toEqual(opaque);
    const fetch = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{}'));
    try {
      expect((await use(app, CHILD, issued.body.access_token)).body.error).toBe('unknown_constraint');
      expect(fetch).not.toHaveBeenCalled();
    } finally { fetch.mockRestore(); }
  });
});

describe('cumulative ledger across hops', () => {
  it('debits every ancestor max_subtree, so siblings share the root budget', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app, { constraints: [{ key: 'max_calls', max_subtree: 3 }] });
    expect(root.status).toBe(200);
    const a = await subdelegate(app, root.body.receipt, CHILD, { constraints: [{ key: 'max_calls', max_subtree: 2 }] });
    const b = await subdelegate(app, root.body.receipt, SIBLING, { constraints: [{ key: 'max_calls', max_subtree: 2 }] });
    expect(a.status).toBe(200);
    expect(b.status).toBe(200);
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }));
    expect((await use(app, CHILD, a.body.access_token)).status).toBe(200);
    expect((await use(app, CHILD, a.body.access_token)).status).toBe(200);
    expect((await use(app, SIBLING, b.body.access_token)).status).toBe(200);
    const over = await use(app, SIBLING, b.body.access_token);
    expect(over.status).toBe(403);
    expect(over.body).toMatchObject({ error: 'cumulative_constraint_exceeded', type: 'max_subtree' });
    expect(over.body.message).toContain(root.body.delegation_id);
    expect(fetchSpy).toHaveBeenCalledTimes(3);
    fetchSpy.mockRestore();
  });
});

describe('child exercise ceilings', () => {
  type ChildIssuance = 'direct issuance' | 'grant exchange';
  const issuancePaths: ChildIssuance[] = ['direct issuance', 'grant exchange'];
  const destination = 'https://www.googleapis.com/oauth2/v3/userinfo';
  const otherDestination = 'https://www.googleapis.com/oauth2/v2/userinfo';

  async function issueChild(app: Parameters<typeof request>[0], constraints: KnownDelegationConstraint[], issuance: ChildIssuance) {
    const root = await delegateRoot(app, { constraints });
    expect(root.status).toBe(200);
    const child = await subdelegate(app, root.body.receipt, CHILD, issuance === 'grant exchange' ? { exchange: 'grant' } : {});
    expect(child.status).toBe(200);
    const issued = issuance === 'grant exchange'
      ? await exchange(app, child.body.delegation_grant, actorToken(CHILD))
      : child;
    expect(issued.status).toBe(200);
    const token: unknown = issued.body.access_token;
    assert(typeof token === 'string', 'Expected a child Delegation Token');
    return token;
  }

  it.each(issuancePaths)('enforces inherited request and response ceilings after %s', async (issuance) => {
    const { app } = await setup();
    const token = await issueChild(app, [
      { key: 'destination', prefix: destination },
      { key: 'response_bytes', max: 3 },
    ], issuance);

    const upstream = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(new Response('éa'))
      .mockResolvedValueOnce(new Response('éab'));
    try {
      const outside = await exerciseAs(app, CHILD, token, {
        url: otherDestination, method: 'GET',
      }, { base: BASE });
      expect(outside.status).toBe(403);
      expect(outside.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'destination' });
      expect(upstream).not.toHaveBeenCalled();

      const allowed = await use(app, CHILD, token);
      expect(allowed.status).toBe(200);
      expect(allowed.body.body).toBe('éa');
      expect(upstream).toHaveBeenCalledTimes(1);

      const withheld = await use(app, CHILD, token);
      expect(withheld.status).toBe(403);
      expect(withheld.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'response_bytes', withheld: true });
      expect(withheld.body).not.toHaveProperty('body');
      expect(upstream).toHaveBeenCalledTimes(2);
    } finally {
      upstream.mockRestore();
    }
  });

  describe.each(issuancePaths)('%s', (issuance) => {
    it.each([
      { name: 'one_of', constraint: { one_of: [destination] } },
      { name: 'not_one_of', constraint: { not_one_of: [otherDestination] } },
    ])('applies an inherited destination $name before dispatch', async ({ constraint }) => {
      const { app } = await setup();
      const token = await issueChild(app, [{ key: 'destination', ...constraint }], issuance);
      const upstream = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(new Response('accepted'));
      try {
        const accepted = await use(app, CHILD, token);
        expect(accepted.status).toBe(200);
        expect(accepted.body.body).toBe('accepted');
        expect(upstream).toHaveBeenCalledTimes(1);

        const denied = await exerciseAs(app, CHILD, token, { url: otherDestination, method: 'GET' }, { base: BASE });
        expect(denied.status).toBe(403);
        expect(denied.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'destination' });
        expect(upstream).toHaveBeenCalledTimes(1);
      } finally {
        upstream.mockRestore();
      }
    });

    it.each([
      { name: 'min', constraint: { min: 3 }, refusedBody: 'é' },
      { name: 'rank', constraint: { rank: 3 }, refusedBody: 'éab' },
    ])('applies an inherited response byte $name after dispatch', async ({ constraint, refusedBody }) => {
      const { app } = await setup();
      const token = await issueChild(app, [{ key: 'response_bytes', ...constraint }], issuance);
      const upstream = vi.spyOn(globalThis, 'fetch')
        .mockResolvedValueOnce(new Response('éa'))
        .mockResolvedValueOnce(new Response(refusedBody));
      try {
        const accepted = await use(app, CHILD, token);
        expect(accepted.status).toBe(200);
        expect(accepted.body.body).toBe('éa');
        expect(upstream).toHaveBeenCalledTimes(1);

        const denied = await use(app, CHILD, token);
        expect(denied.status).toBe(403);
        expect(denied.body).toMatchObject({ error: 'ceiling_exceeded', constraint: 'response_bytes', withheld: true });
        expect(denied.body).not.toHaveProperty('body');
        expect(upstream).toHaveBeenCalledTimes(2);
      } finally {
        upstream.mockRestore();
      }
    });
  });
});

describe('Sub-Delegation Exchange', () => {
  async function grantFor(agent: Pick<Agent, 'did'>, overrides?: Partial<ServerConfig>) {
    const { app, vault } = await setup(overrides, [agent, SIBLING]);
    const root = await delegateRoot(app);
    expect(root.status).toBe(200);
    const res = await subdelegate(app, root.body.receipt, agent, { exchange: 'grant' });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    return { app, vault, res };
  }

  it('authorizes with a single-use grant and issues the child to the agent it names', async () => {
    const { app, vault, res } = await grantFor(CHILD);
    expect(res.body.delegation_grant).toBeTypeOf('string');
    expect(res.body.agent_did).toBe(CHILD.did);
    expect(res.body.receipt).toBeUndefined();
    expect(res.body.access_token).toBeUndefined();
    expect(res.body.token_type).toBeUndefined();
    const recorded = await vault.getDelegation(res.body.delegation_id);
    expect(recorded?.grant?.credentialHandle).toMatch(/^ch_/);
    expect(JSON.stringify(res.body)).not.toContain(recorded!.grant!.credentialHandle);

    const issued = await exchange(app, res.body.delegation_grant, actorToken(CHILD));
    expect(issued.status).toBe(200);
    expect(issued.body).toMatchObject({
      delegation_id: res.body.delegation_id,
      token_type: 'DPoP',
      issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      chain_depth: 1,
    });
    expect(decode(issued.body.access_token, 0).typ).toBe('dt+jwt');
    expect(decode(issued.body.access_token, 1)).toMatchObject({ jti: res.body.delegation_id, client_id: CHILD.did, act: { sub: CHILD.did, act: { sub: ROOT.did } } });
    expect(issued.body.access_token).not.toBe(res.body.delegation_id);
    expect(decode(issued.body.receipt, 1)).toMatchObject({ client_id: CHILD.did, delegationId: res.body.delegation_id });

    const again = await exchange(app, res.body.delegation_grant, actorToken(CHILD));
    expect(again.status).toBe(400);
    expect(again.body.error).toBe('invalid_grant');
  });

  it('rejects an exchange whose actor is not the agent the grant names, without consuming the grant', async () => {
    const { app, res } = await grantFor(CHILD);
    const wrongKey = await exchange(app, res.body.delegation_grant, actorToken(CHILD, {}, keyOf(SIBLING)));
    expect(wrongKey.status).toBe(401);
    const wrongDid = await exchange(app, res.body.delegation_grant, actorToken(SIBLING));
    expect(wrongDid.status).toBe(401);
    expect((await exchange(app, res.body.delegation_grant, actorToken(CHILD))).status).toBe(200);
  });

  it('refuses a supplied proof from the excluded algorithm before redeeming the grant and still accepts an actor assertion using it', async () => {
    const child = newP256DpopAgent();
    const { app, res } = await grantFor(child, { dpopAcceptedAlgs: ['EdDSA'] });
    const grant: string = res.body.delegation_grant;
    const endpoint = `${BASE}/api/v1/token`;
    const assertion = () => {
      const now = Math.floor(Date.now() / 1000);
      return signCompactJws({ iss: child.did, sub: child.did, aud: endpoint, iat: now, exp: now + 120, jti: crypto.randomUUID() }, {
        alg: 'ES256',
        kid: child.did,
        sign: (input) => crypto.sign('sha256', input, { key: child.privateKey, dsaEncoding: 'ieee-p1363' }),
      });
    };
    const refused = await exchange(app, grant, assertion(), child.proof('POST', endpoint));
    expect(refused.status).toBe(401);
    expect(refused.body.error).toBe('invalid_dpop_proof');
    expect(refused.headers['www-authenticate']).toBe('DPoP error="invalid_dpop_proof", algs="EdDSA"');
    expect((await exchange(app, grant, assertion(), null)).status).toBe(200);
  });

  it.each([
    { label: 'missing', proof: () => null },
    { label: 'signed by another key', proof: () => createDpopProof(SIBLING, 'POST', `${BASE}/api/v1/token`) },
    { label: 'for another endpoint', proof: () => createDpopProof(CHILD, 'POST', `${BASE}/api/v1/delegate`) },
    { label: 'for another method', proof: () => createDpopProof(CHILD, 'GET', `${BASE}/api/v1/token`) },
  ])('rejects a DPoP proof that is $label without consuming the grant', async ({ proof }) => {
    const { app, res } = await grantFor(CHILD, { requireExchangeDpop: true });
    const grant = res.body.delegation_grant;
    const denied = await exchange(app, grant, actorToken(CHILD), proof());
    expect(denied.status).toBe(401);
    expect(denied.body).toMatchObject({ error: 'invalid_dpop_proof' });
    expect(denied.body.access_token).toBeUndefined();
    expect(denied.headers['www-authenticate']).toMatch(/^DPoP error="invalid_dpop_proof"/);
    expect((await exchange(app, grant, actorToken(CHILD))).status).toBe(200);
  });

  it('honors legacy actor-only exchange by default and verifies proofs that clients send', async () => {
    const { app, res } = await grantFor(CHILD);
    const grant = res.body.delegation_grant;
    const unrelatedProof = createDpopProof(SIBLING, 'POST', `${BASE}/api/v1/token`);
    expect((await exchange(app, grant, actorToken(CHILD), unrelatedProof)).body.error).toBe('invalid_dpop_proof');
    expect((await exchange(app, grant, actorToken(CHILD), null)).status).toBe(200);
  });

  it('rejects a used DPoP proof with a fresh actor token and leaves the new grant redeemable', async () => {
    const { app, res } = await grantFor(CHILD);
    const proof = createDpopProof(CHILD, 'POST', `${BASE}/api/v1/token`);
    expect((await exchange(app, res.body.delegation_grant, actorToken(CHILD), proof)).status).toBe(200);

    const root = await delegateRoot(app);
    const second = await subdelegate(app, root.body.receipt, CHILD, { exchange: 'grant' });
    expect(second.status).toBe(200);
    const grant = second.body.delegation_grant;
    const denied = await exchange(app, grant, actorToken(CHILD), proof);
    expect(denied.status).toBe(401);
    expect(denied.body).toMatchObject({ error: 'invalid_dpop_proof', message: 'DPoP proof jti was already used' });
    expect(denied.body.access_token).toBeUndefined();
    expect((await exchange(app, grant, actorToken(CHILD))).status).toBe(200);
  });

  it('rejects a replayed, over-long, or wrongly addressed actor token', async () => {
    const { app, res } = await grantFor(CHILD);
    const now = Math.floor(Date.now() / 1000);
    expect((await exchange(app, res.body.delegation_grant, actorToken(CHILD, { exp: now + 600 }))).status).toBe(401);
    expect((await exchange(app, res.body.delegation_grant, actorToken(CHILD, { aud: 'https://other.example.com' }))).status).toBe(401);
    const replayed = actorToken(CHILD, { jti: 'once' });
    const second = await grantFor(CHILD);
    expect((await exchange(second.app, second.res.body.delegation_grant, replayed)).status).toBe(200);
    const third = await subdelegate(second.app, (await delegateRoot(second.app)).body.receipt, CHILD, { exchange: 'grant' });
    expect((await exchange(second.app, third.body.delegation_grant, replayed)).status).toBe(401);
  });

  it('refuses to redeem a grant whose parent was revoked after authorization', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app);
    const res = await subdelegate(app, root.body.receipt, CHILD, { exchange: 'grant' });
    expect(res.status).toBe(200);
    const revoke = await request(app)
      .delete(`/api/v1/delegations/${root.body.delegation_id}?user_id=alice`)
      .set('Authorization', `Bearer ${TEST_TOKEN}`);
    expect(revoke.status).toBe(200);
    const issued = await exchange(app, res.body.delegation_grant, actorToken(CHILD));
    expect(issued.status).toBe(401);
    expect(issued.body.error).toBe('delegation_revoked');
  });

  it('rejects an unknown grant and a wrong grant_type', async () => {
    const { app } = await setup();
    expect((await exchange(app, 'nope', actorToken(CHILD))).body.error).toBe('invalid_grant');
    const bad = await request(app).post('/api/v1/token').set('Authorization', `Bearer ${TEST_TOKEN}`).send({ grant_type: 'client_credentials' });
    expect(bad.body.error).toBe('unsupported_grant_type');
  });
});

describe('Chain-Verifiable Profile', () => {
  const resolveKey = staticKeyResolver([createVerificationKey(derivedReceiptKey())]);

  it('issues agent_delegation tokens that a chain-only verifier accepts', async () => {
    const { app } = await setup();
    const root = await delegateRoot(app, {
      token_profile: 'agent_delegation',
      audience: 'https://rs.example.com',
      max_depth: 2,
      constraints: [{ key: 'egress', rank: 'internal', order: ['none', 'internal', 'any'] }],
    });
    expect(root.status).toBe(200);
    const t0 = root.body.agent_delegation_token as string;
    const p0 = decode(t0, 1);
    expect(p0).toMatchObject({
      iss: BASE,
      sub: 'alice',
      client_id: ROOT.did,
      aud: 'https://rs.example.com',
      jti: root.body.delegation_id,
      del_depth: 0,
      del_max_depth: 3,
      authorization_details: [{ type: 'agent_delegation', scopes: ['openid', 'email'] }],
    });
    expect(decode(root.body.receipt, 1).chain_profile).toEqual({ format: 'agent_delegation', jti: root.body.delegation_id, scope_mapping: 'identity' });

    const child = await subdelegate(app, root.body.receipt, CHILD, {
      token_profile: 'agent_delegation',
      audience: 'https://rs.example.com',
      agent_delegation_chain: [t0],
    });
    expect(child.status).toBe(200);
    const t1 = child.body.agent_delegation_token as string;
    expect(decode(t1, 1)).toMatchObject({ sub: 'alice', client_id: CHILD.did, del_depth: 1 });

    const verified = verifyAgentDelegationChain([t0, t1], { acceptedAlgs: ['EdDSA'], resolveKey, audience: 'https://rs.example.com' });
    expect(verified).toMatchObject({ ok: true, principal: 'alice', actingAgent: CHILD.did });
  });

  it('refuses a child when the presented chain is not the parent receipt\'s', async () => {
    const { app } = await setup();
    const a = await delegateRoot(app, { token_profile: 'agent_delegation' });
    const b = await delegateRoot(app, { token_profile: 'agent_delegation' });
    const child = await subdelegate(app, a.body.receipt, CHILD, {
      token_profile: 'agent_delegation',
      agent_delegation_chain: [b.body.agent_delegation_token],
    });
    expect(child.status).toBe(400);
    expect(child.body.error).toBe('invalid_parent_chain');
  });

  it('needs a did:key agent, so the token can carry cnf', async () => {
    const { app } = await setup();
    const res = await delegateRoot(app, { token_profile: 'agent_delegation', agent_did: 'did:web:agent.example.com' });
    expect(res.status).toBe(400);
  });
});
