/**
 * A Cred Link delegation exercised inside a verified transaction. Link user
 * ids are reserved vault ids, never a Txn-Token's user, so such a call is
 * refused (txn_user_mismatch) and the provider is never called. Without the
 * Txn-Token the same workload-signed call succeeds, so the refusal is the
 * transaction's.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import request from 'supertest';
import crypto from 'node:crypto';
import { CredGuard } from '@credninja/guard';
import { isConnectionId } from '@credninja/protocol';
import { createReplayCache } from '../identity/types.js';
import { createWimseIdentitySource } from '../identity/wimse.js';
import type { ExternalIdentityMapping } from '../identity/types.js';
import type { TxnTokenTrust } from '../identity/txn-token.js';
import {
  ADMIN_TOKEN, AGENT_TOKEN, agentFor, BASE, CALENDAR_URL, LINK_AGENT_ID, connectAndActivate, delegate, makeHarness, registerClient, type Harness,
} from './link-harness.js';
import { linkVaultUserId } from '@credninja/vault';
import { delegateAs, newAgent } from './token-helpers.js';
import { delegateWithHttpSig, trustDomain, txnIssuer, useWithHttpSig } from './wimse-fixture.js';

let h: Harness | null = null;
afterEach(() => {
  vi.restoreAllMocks();
  h?.close();
  h = null;
});

describe('Cred Link delegation with a Txn-Token', () => {
  async function linkWithWorkload(trustOver: Partial<TxnTokenTrust> = { required: false }, opts: { agentRecordId?: string } = {}) {
    const b = trustDomain('domain-b.example');
    const w = b.workload();
    const tts = txnIssuer('domain-b.example');
    const mappings: ExternalIdentityMapping[] = [];
    const externalIdentity = {
      sources: [createWimseIdentitySource({ trustDomains: { [b.name]: b.anchors }, replay: createReplayCache(), replayMode: 'single-process' })],
      mappings,
      txnTokens: { [b.name]: tts.trust(trustOver) },
    };
    const harness = await makeHarness({ externalIdentity });
    h = harness;
    const { app, fake } = h;
    const agent = await agentFor(app);
    mappings.push({ kind: 'wimse', subject: w.subject, agentDid: agent.did });
    const now = new Date().toISOString();
    await h.server.vault.registerAgent({
      id: opts.agentRecordId ?? `agt_${crypto.randomBytes(6).toString('hex')}`, did: agent.did, fingerprint: crypto.randomBytes(16).toString('hex'),
      name: 'link-agent', scopeCeiling: [], status: 'active', createdBy: 'admin', createdAt: now, updatedAt: now,
    });
    const client = await registerClient(app);
    const connectionId = await connectAndActivate(app, client);
    return { app, fake, agent, w, tts, connectionId, client, externalIdentity, harness };
  }

  async function optIn(setup: Awaited<ReturnType<typeof linkWithWorkload>>, guard?: CredGuard) {
    const { harness, client, w, externalIdentity } = setup;
    const restarted = await harness.restart({
      allowUnclassifiedBrokerCalls: true,
      ...(guard ? { guard } : {}),
      externalIdentity: {
        ...externalIdentity,
        linkTxnTokens: [{
          clientId: client.client_id, agentId: LINK_AGENT_ID, workloadSubject: w.subject,
          subjects: { default: 'user-a' },
        }],
      },
    });
    return restarted.app;
  }

  it('is refused with txn_user_mismatch and never reaches the provider', async () => {
    const { app, fake, agent, w, tts, connectionId } = await linkWithWorkload();
    const minted = await delegate(app, { connection_id: connectionId });
    expect(minted.status).toBe(200);
    const token = minted.body.access_token as string;
    const call = { delegation_id: minted.body.delegation_id, url: CALENDAR_URL, method: 'GET' };

    const before = fake.upstream.length;
    const withTxn = await useWithHttpSig(app, agent, token, w, call, { extraHeaders: { 'txn-token': tts.mint() } });
    expect(withTxn.status).toBe(403);
    expect(withTxn.body.error).toBe('txn_user_mismatch');
    expect(fake.upstream.length).toBe(before);

    const control = await useWithHttpSig(app, agent, token, w, call);
    expect(control.status).toBe(200);
    expect(fake.upstream.length).toBe(before + 1);
  });

  it('is refused even when the Txn-Token names the Link connection\'s reserved vault id', async () => {
    const { app, fake, agent, w, tts, connectionId } = await linkWithWorkload({
      required: false, userSubject: { claim: 'sub', pattern: '^user:(.{1,200})$' },
    });
    const minted = await delegate(app, { connection_id: connectionId });
    const call = { delegation_id: minted.body.delegation_id, url: CALENDAR_URL, method: 'GET' };
    const before = fake.upstream.length;
    const res = await useWithHttpSig(app, agent, minted.body.access_token, w, call, {
      extraHeaders: { 'txn-token': tts.mint({ sub: `user:${linkVaultUserId(connectionId)}` }) },
    });
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('txn_user_mismatch');
    expect(fake.upstream.length).toBe(before);
  });

  it('is not issued inside a transaction, nor to an agent whose trust domain requires Txn-Tokens', async () => {
    const lax = await linkWithWorkload();
    const inTxn = await delegateWithHttpSig(lax.app, lax.agent, lax.w, { connection_id: lax.connectionId, service: undefined, user_id: undefined }, { 'txn-token': lax.tts.mint() });
    expect(inTxn.status).toBe(403);
    expect(inTxn.body.error).toBe('txn_user_mismatch');
    const audit = await request(lax.app).get('/admin/audit?limit=200').set('Authorization', `Bearer ${ADMIN_TOKEN}`);
    const denied = (audit.body.entries as Array<{ action: string; metadata?: { details?: Record<string, unknown> } }>)
      .filter((e) => e.action === 'deny' && e.metadata?.details?.reason === 'txn_user_mismatch');
    expect(denied).toHaveLength(1);
    expect(denied[0].metadata?.details).toMatchObject({ identitySource: 'wimse', proof: 'http-sig', route: '/api/v1/delegate' });
    h?.close();

    const strict = await linkWithWorkload({});
    const required = await delegate(strict.app, { connection_id: strict.connectionId });
    expect(required.status).toBe(403);
    expect(required.body.error).toBe('txn_required_link_unsupported');
  });

  it('refuses a Link agent whose own did:key is Txn-required, even when it binds the delegation to a fresh key', async () => {
    const { app, connectionId } = await linkWithWorkload({}, { agentRecordId: LINK_AGENT_ID });
    const fresh = await newAgent();
    const res = await delegateAs(app, fresh, { connection_id: connectionId }, { bearer: AGENT_TOKEN, base: BASE });
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('txn_required_link_unsupported');
    expect(res.body.access_token).toBeUndefined();
  });

  it('issues a scoped Link handle and uses it with the mapped transaction user and workload', async () => {
    const setup = await linkWithWorkload();
    const { agent, w, tts, connectionId, fake } = setup;
    const app = await optIn(setup);
    const headers = { 'txn-token': tts.mint({ txn: 'link-transaction' }) };
    const body = { connection_id: connectionId, user_id: undefined, scopes: undefined };
    const minted = await delegateWithHttpSig(app, agent, w, body, headers);
    expect(minted.status, JSON.stringify(minted.body)).toBe(200);
    expect(minted.body).toMatchObject({ token_type: 'DPoP', scopes: ['calendar.readonly'] });
    const call = { delegation_id: minted.body.delegation_id, url: CALENDAR_URL, method: 'GET' };
    const fetch = vi.spyOn(globalThis, 'fetch');
    const used = await useWithHttpSig(app, agent, minted.body.access_token, w, {
      ...call,
      extra_headers: { 'txn-token': headers['txn-token'], 'workload-identity-token': 'not-for-provider' },
    }, { extraHeaders: headers });
    expect(used.status, JSON.stringify(used.body)).toBe(200);
    expect(fake.upstream).toHaveLength(1);
    const dispatched = fetch.mock.calls.find(([url]) => url === CALENDAR_URL);
    expect(dispatched).toBeDefined();
    const sentHeaders = new Headers(dispatched?.[1]?.headers);
    expect(sentHeaders.has('txn-token')).toBe(false);
    expect(sentHeaders.has('workload-identity-token')).toBe(false);
    const audit = await request(app).get('/admin/audit?limit=200').set('Authorization', `Bearer ${ADMIN_TOKEN}`);
    expect(audit.body.entries).toEqual(expect.arrayContaining([
      expect.objectContaining({
        action: 'delegate', actor: expect.objectContaining({ id: LINK_AGENT_ID }),
        metadata: expect.objectContaining({ details: expect.objectContaining({
          txn: 'link-transaction', workload: expect.objectContaining({ subject: w.subject }),
        }) }),
      }),
      expect.objectContaining({
        action: 'access',
        metadata: expect.objectContaining({ details: expect.objectContaining({
          linkAgentId: LINK_AGENT_ID, txn: 'link-transaction', workload: expect.objectContaining({ subject: w.subject }),
        }) }),
      }),
    ]));
  });

  it('requires a transaction on warm and restored Link handles and keeps a different client outside the opt-in', async () => {
    const setup = await linkWithWorkload();
    const { agent, w, tts, connectionId, fake } = setup;
    const otherClient = await registerClient(setup.app);
    const otherConnection = await connectAndActivate(setup.app, otherClient);
    const old = await delegate(setup.app, { connection_id: connectionId });
    expect(old.status).toBe(200);
    const app = await optIn(setup);
    const useBody = { delegation_id: old.body.delegation_id, url: CALENDAR_URL, method: 'GET' };
    const cold = await useWithHttpSig(app, agent, old.body.access_token, null, useBody);
    expect(cold.status).toBe(403);
    expect(cold.body.error).toBe('txn_token_required');
    const valid = await useWithHttpSig(app, agent, old.body.access_token, w, useBody, { extraHeaders: { 'txn-token': tts.mint() } });
    expect(valid.status, JSON.stringify(valid.body)).toBe(200);
    const warm = await useWithHttpSig(app, agent, old.body.access_token, w, useBody);
    expect(warm.status).toBe(403);
    expect(warm.body.error).toBe('txn_token_required');
    const narrowed = await useWithHttpSig(app, agent, old.body.access_token, w, useBody, {
      extraHeaders: { 'txn-token': tts.mint({ scope: 'calendar.write' }) },
    });
    expect(narrowed.status).toBe(403);
    expect(narrowed.body.error).toBe('scope_insufficient');
    expect(fake.upstream).toHaveLength(1);
    expect((await delegate(app, { connection_id: otherConnection })).status).toBe(200);
    const revoked = await request(app).delete(`/link/v1/connections/${connectionId}/delegations/${old.body.delegation_id}`)
      .set('Authorization', setup.client.auth);
    expect(revoked.status).toBe(200);
    const afterRevocation = await useWithHttpSig(app, agent, old.body.access_token, w, useBody, { extraHeaders: { 'txn-token': tts.mint() } });
    expect(afterRevocation.status).toBe(401);
    expect(afterRevocation.body.error).toBe('delegation_revoked');
    expect(fake.upstream).toHaveLength(1);
  });

  it('rejects unscoped transactions, unmapped users and raw requests before provider access', async () => {
    const setup = await linkWithWorkload();
    const { agent, w, tts, connectionId, fake } = setup;
    const app = await optIn(setup);
    const requestBody = { connection_id: connectionId, user_id: undefined };
    const attempts = [
      { claims: { sub: 'user:another' }, body: {}, error: 'txn_user_mismatch' },
      { claims: { scope: 'calendar.write' }, body: {}, error: 'txn_scope_exceeded' },
      { claims: {}, body: { token_format: 'raw' }, error: 'txn_handle_required' },
    ];
    for (const attempt of attempts) {
      const response = await delegateWithHttpSig(app, agent, w, { ...requestBody, ...attempt.body }, { 'txn-token': tts.mint(attempt.claims) });
      expect(response.status, JSON.stringify(response.body)).toBe(403);
      expect(response.body.error).toBe(attempt.error);
    }
    const missing = await delegate(app, { connection_id: connectionId });
    expect(missing.status).toBe(403);
    expect(missing.body.error).toBe('txn_token_required');
    expect(fake.refreshCalls).toBe(0);
    expect(fake.upstream).toHaveLength(0);
  });

  it('checks transaction expiry after Guard and before a Link credential refresh', async () => {
    const start = Math.floor(Date.now() / 1000);
    let now = start;
    let advance = false;
    const setup = await linkWithWorkload({ required: false, now: () => now, clockSkewSec: 0 });
    const { agent, w, tts, connectionId, fake, harness } = setup;
    const guard = new CredGuard({
      policies: [{
        name: 'txn-clock',
        async evaluate() {
          if (advance) now = start + 60;
          return { decision: 'ALLOW', policy: 'txn-clock' };
        },
      }],
    });
    const app = await optIn(setup, guard);
    const body = { connection_id: connectionId, user_id: undefined };
    const headers = { 'txn-token': tts.mint({ iat: start - 1, exp: start + 60 }) };
    const minted = await delegateWithHttpSig(app, agent, w, body, headers);
    expect(minted.status, JSON.stringify(minted.body)).toBe(200);
    const secrets = harness.server.link?.context.secrets;
    if (!secrets || !isConnectionId(connectionId)) throw new Error('Expected a Link connection');
    const tokens = await secrets.get(connectionId);
    if (!tokens) throw new Error('Expected a provider credential');
    await secrets.put(connectionId, { ...tokens, expires_at: new Date(Date.now() - 1000).toISOString() });

    advance = true;
    const newHandle = await delegateWithHttpSig(app, agent, w, body, headers);
    expect(newHandle.status).toBe(403);
    expect(newHandle.body.error).toBe('txn_token_expired');
    now = start;
    const exercise = await useWithHttpSig(app, agent, minted.body.access_token, w, {
      delegation_id: minted.body.delegation_id, url: CALENDAR_URL, method: 'GET',
    }, { extraHeaders: headers });
    expect(exercise.status).toBe(403);
    expect(exercise.body.error).toBe('txn_token_expired');
    expect(fake.refreshCalls).toBe(0);
    expect(fake.upstream).toHaveLength(0);
  });
});
