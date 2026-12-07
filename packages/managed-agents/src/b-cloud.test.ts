import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { createServer as createHttpServer, type RequestListener } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CredGuard, maxTtlPolicy, rateLimitPolicy, urlAllowlistPolicy } from '@credninja/guard';
import { Cred, createDpopProof, generateAgentIdentity } from '@credninja/sdk';
import { createServer, MANAGED_AGENTS_CLOUD_PATH, MANAGED_AGENTS_SESSION_HEADER } from '@credninja/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  createAnthropicRevocationAdapter, createCloudSessionWithCred, createManagedAgentsCloudClient, reconcileAnthropicVaultRevocations,
  revokeFromAnthropicVault, syncToAnthropicVault, type BCloudAuthority, type BCloudTarget, type RevocationOptions, type SyncOptions,
} from './index.js';
import { bindings } from './__tests__/binding-store.js';
import { barrier, startHttpFixture, vaultId, workspaceId } from './__tests__/http-fixture.js';

const proxyOrigin = 'https://cred-proxy.fixture.test';
const botUrl = 'https://api.notion.com/v1/users/me';
const botId = '29e5939c-f60b-40a5-b8ca-e53f5a2c444f';
const secretName = 'CRED_PROXY_BEARER';
const expectedSessionId = 'sesn_Fixture';
const placeholder = 'opaque-anthropic-placeholder';
const provider = 'notion';
const subject = 'fixture-user';
const scopes = ['notion.read'];
const access = `fixture-upstream-access-${randomUUID()}`;
const refresh = `fixture-upstream-refresh-${randomUUID()}`;
const providerClientSecret = `fixture-provider-client-${randomUUID()}`;
const admin = `cred_admin_${randomBytes(32).toString('hex')}`;
const launcher = `cred_at_${randomBytes(32).toString('hex')}`;
const legacy = 'cred_mac_opaque_fixture_agent_token';
const capability = { type: 'cred_delegation' as const, provider, operations: ['notion.bot.get'] };
const authBody = () => ({ operation: 'notion.bot.get', admission_id: randomUUID() });
const stops: Array<() => void | Promise<void>> = [];

afterEach(async () => {
  for (const stop of stops.splice(0).reverse()) await stop();
  vi.restoreAllMocks();
});

async function listen(listener: RequestListener) {
  const server = createHttpServer(listener);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  stops.push(async () => {
    const closed = once(server, 'close');
    server.close();
    server.closeAllConnections();
    await closed;
  });
  const address = server.address();
  assert(address && typeof address === 'object');
  return `http://127.0.0.1:${address.port}`;
}

async function setup({ disabled = false, constraints, scopeOnly = false }: {
  disabled?: boolean; constraints?: unknown[]; scopeOnly?: boolean;
} = {}) {
  const dir = await mkdtemp(join(tmpdir(), 'cred-managed-cloud-'));
  stops.push(() => rm(dir, { recursive: true, force: true }));
  const storeDirectory = join(dir, 'bindings');
  await mkdir(storeDirectory);
  const store = bindings(storeDirectory);
  const http = await startHttpFixture();
  stops.push(http.close);
  const providerCalls: Record<string, unknown>[] = [];
  let providerBody: unknown = { object: 'user', type: 'bot', id: botId, private_name: 'hidden fixture name' };
  const providerOrigin = await listen((req, res) => {
    providerCalls.push({ method: req.method, path: req.url, authorized: req.headers.authorization === `Bearer ${access}`,
      version: req.headers['notion-version'], dpop: req.headers.dpop, session: req.headers[MANAGED_AGENTS_SESSION_HEADER] });
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Authorization', `Bearer ${refresh}`);
    res.end(JSON.stringify(providerBody));
  });
  const guard = new CredGuard({ policies: [
    maxTtlPolicy({ maxTtlSeconds: 60 }), urlAllowlistPolicy({ allowedUrls: { notion: [botUrl] } }),
  ] });
  let active: ReturnType<typeof createServer>;
  let target: BCloudTarget | undefined;
  const base = await listen((req, res) => active.app(req, res));
  const options = {
    anthropic: http.anthropic, workspaceId, store,
    resolvePolicy: () => target ?? null,
    onArchiveFailure: vi.fn<NonNullable<RevocationOptions['onArchiveFailure']>>(),
  };
  active = createServer({
    host: '127.0.0.1', port: 0, redirectBaseUri: base, vaultStorage: 'sqlite', vaultPath: join(dir, 'vault.sqlite'),
    vaultPassphrase: 'fixture-b-cloud-passphrase', tofuStorage: 'file', tofuPath: join(dir, 'tofu.json'), adminToken: admin,
    agentRequestVerifier(req) {
      const authorization = req.headers.authorization;
      return authorization === `Bearer ${launcher}` || authorization?.startsWith('Bearer cred_mac_')
        ? { ok: true, principal: { type: 'fixture', userId: subject } } : { ok: false };
    },
    requireSubjectScopedPermissions: true, requireBoundAgentUser: true, guard,
    providers: [{ slug: provider, clientId: 'fixture', clientSecret: providerClientSecret, defaultScopes: scopes }],
    notionBotGateway: { path: join(dir, 'admissions.sqlite'), mode: 'dispatch', initialize: 'new',
      deploymentEpoch: 'managed-cloud-fixture', maxCallsPerSubject: 1, providerOrigin },
    ...(disabled ? {} : { managedAgentsCloud: { proxyOrigin, signingKey: randomBytes(32) } }),
    onCommittedRevocation: createAnthropicRevocationAdapter(options),
  });
  stops.push(() => active.closeNotionBotGateway?.());
  const { vault, managedAgentsCloud } = active;
  if (managedAgentsCloud) target = { kind: 'b-cloud', provider, secretName, expectedSessionId, issuer: managedAgentsCloud };
  await vault.store({ provider, userId: subject, accessToken: access, refreshToken: refresh, scopes });
  const agent = await generateAgentIdentity();
  const permission = await vault.createPermission({
    agentId: agent.did, subject, connectionId: provider, allowedScopes: scopes, createdBy: 'fixture',
    requiresApproval: false, delegatable: false, maxDelegationDepth: 0, ttlOverride: 40,
  });
  const sdk = new Cred({ baseUrl: base, agentToken: launcher });
  const grant = await sdk.delegateHandle({
    service: provider, userId: subject, scopes, agentIdentity: agent, appClientId: 'fixture', constraints,
    ...(!scopeOnly ? { authorizationDetails: [capability] } : {}),
  });
  const authority = { permissionId: permission.id, delegationId: grant.delegationId, agentId: agent.did,
    subject, provider, scopes, expectedSessionId } satisfies BCloudAuthority;
  const input = target && ({ ...options, vault, vaultId, ...authority, target } satisfies SyncOptions);
  return {
    active, base, vault, http, guard, grant, agent, authority, permission, managedAgentsCloud, options, providerCalls,
    setResponse(body: unknown) { providerBody = body; },
    async sync() { assert(input); return syncToAnthropicVault(input); },
    async start() {
      assert(managedAgentsCloud);
      return createCloudSessionWithCred({
        ...options, vault, vaultId, ...authority,
        target: { kind: 'b-cloud', provider, secretName, issuer: managedAgentsCloud },
        session: { agent: 'agent_Fixture', environment_id: 'env_Fixture' },
      });
    },
    async binding() {
      for await (const binding of store.list(workspaceId)) return binding;
      throw new Error('Missing fixture binding');
    },
    reopenStore() { return bindings(storeDirectory); },
    async send(authorization: string, body = JSON.stringify(authBody()), path = MANAGED_AGENTS_CLOUD_PATH, headers?: HeadersInit) {
      const sent = new Headers(headers);
      sent.set('Authorization', authorization);
      sent.set('Content-Type', 'application/json');
      return fetch(`${base}${path}`, {
        method: 'POST', body, headers: sent,
      });
    },
  };
}

describe('Managed Agents B-cloud HTTP boundaries', () => {
  it('creates an inert credential, attaches the vault at idle creation, and rotates that credential before the first event', async () => {
    const f = await setup();
    let inert: string | undefined;
    const request = JSON.stringify(authBody());
    const exact = { [MANAGED_AGENTS_SESSION_HEADER]: expectedSessionId };
    f.http.settings.onSession = async (body) => {
      const [write] = f.http.writes;
      assert(write?.operation === 'create');
      inert = f.http.cloudSecret(write.id);
      assert(inert);
      const [, payload] = inert.split('.');
      const claims = JSON.parse(Buffer.from(payload, 'base64url').toString());
      expect(claims).toMatchObject({ purpose: 'managed-agents-cloud-pre-session',
        aud: `${proxyOrigin}${MANAGED_AGENTS_CLOUD_PATH}` });
      expect(claims.exp - claims.iat).toBe(1);
      expect(claims).not.toHaveProperty('expectedSessionId');
      expect(claims).not.toHaveProperty('operation');
      expect(body.initial_events).toBeUndefined();
      expect(body.vault_ids).toEqual([vaultId]);
      for (const [path, operationBody] of [[MANAGED_AGENTS_CLOUD_PATH, request], [MANAGED_AGENTS_CLOUD_PATH, '{'],
        ['/exercise', request], ['/api/v1/use', request]]) {
        const response = await f.send(`Bearer ${inert}`, operationBody, path, exact);
        expect(response.status).toBe(401);
        expect(await response.json()).toEqual({ error: 'invalid_token' });
      }
      expect(f.providerCalls).toHaveLength(0);
      expect(f.vault.queryAuditEvents({ actorId: 'managed-agents-cloud', action: 'deny' })).toEqual([
        expect.objectContaining({ outcome: 'denied', metadata: { authorization: 'managed-agents-cloud', reason: 'pre_session' } }),
      ]);
    };
    const out = await f.start();
    expect(out).toMatchObject({ id: expectedSessionId, key: secretName,
      rotation: { requestId: 'req_FixtureRotation', completedAt: expect.any(String) } });
    expect(Date.parse(out.rotation.completedAt)).toBeLessThanOrEqual(Date.parse(out.expiresAt));
    await f.http.anthropic.beta.sessions.events.send(out.id, {
      workspace_id: workspaceId, events: [{ type: 'user.message', content: [{ type: 'text', text: 'Look up the fixture bot.' }] }],
    });
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'session', 'update', 'event']);
    expect(f.http.writes[0]).toMatchObject({ id: out.credentialId, body: { auth: { secret_name: secretName, secret_value: inert } } });
    expect(f.http.writes[2]).toMatchObject({ id: out.credentialId, body: { auth: {
      networking: { type: 'limited', allowed_hosts: ['cred-proxy.fixture.test'] }, injection_location: { header: true, body: false },
    } } });
    expect(f.http.writes[2]?.body.auth).not.toHaveProperty('secret_name');
    expect(f.http.cloudCredentials.get(out.credentialId)?.auth.secret_name).toBe(secretName);
    expect(await f.binding()).toMatchObject({ state: 'active', cloud: { expectedSessionId, requireSessionCorrelation: true } });
    expect(JSON.stringify(out)).not.toContain(inert);

    for (const credentialId of [out.credentialId, undefined]) {
      const rotated = f.http.cloudSecret(credentialId ?? (await f.sync()).credentialId);
      assert(rotated && rotated !== inert);
      for (const headers of [undefined, { [MANAGED_AGENTS_SESSION_HEADER]: 'sesn_Different' },
        { [MANAGED_AGENTS_SESSION_HEADER]: 'bad-id' },
        [[MANAGED_AGENTS_SESSION_HEADER, expectedSessionId], [MANAGED_AGENTS_SESSION_HEADER, expectedSessionId]] satisfies HeadersInit]) {
        expect((await f.send(`Bearer ${rotated}`, request, MANAGED_AGENTS_CLOUD_PATH, headers)).status).toBe(401);
      }
      expect((await f.send(`Bearer ${rotated}`, request, MANAGED_AGENTS_CLOUD_PATH, exact)).status).toBe(200);
    }
    expect(f.providerCalls).toHaveLength(1);
  });

  it('archives an ambiguously rotated credential and retires the idle session without a task event', async () => {
    const f = await setup();
    f.http.settings.rejectCloudRotation = true;
    await expect(f.start()).rejects.toMatchObject({ code: 'anthropic_unavailable' });
    expect(f.http.writes.map(({ operation }) => operation)).toEqual([
      'create', 'session', 'update', 'archive', 'archive-session', 'delete-session',
    ]);
    const binding = await f.binding();
    assert(binding.credentialId);
    expect(binding.state).toBe('archived');
    expect(f.http.cloudSecret(binding.credentialId)).toBeUndefined();
    expect(f.providerCalls).toHaveLength(0);
  });

  it('deposits only the scoped bearer, renews header-only injection, and reuses a durable admission', async () => {
    const f = await setup();
    const output = await f.sync();
    const initial = f.http.cloudSecret(output.credentialId);
    assert(initial);
    const [, payload] = initial.split('.');
    assert(payload);
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString());
    const backing = await f.vault.getDelegation(f.grant.delegationId);
    assert(backing?.expiresAt);
    expect(claims).toMatchObject({
      aud: `${proxyOrigin}${MANAGED_AGENTS_CLOUD_PATH}`, purpose: 'managed-agents-cloud-exercise',
      operation: 'notion.bot.get', resource: botUrl, expectedSessionId, permissionId: f.permission.id,
      delegationId: f.grant.delegationId, subject, scopes,
    });
    expect(claims.exp * 1000).toBeLessThanOrEqual(Date.parse(backing.expiresAt));
    expect(claims.exp - claims.iat).toBeLessThanOrEqual(120);
    const policy = { type: 'environment_variable', networking: { type: 'limited', allowed_hosts: ['cred-proxy.fixture.test'] },
      injection_location: { header: true, body: false } };
    expect(f.http.writes[0]?.body.auth).toEqual({ ...policy, secret_name: secretName, secret_value: initial });
    expect(output.key).toBe(secretName);
    const credential = f.http.cloudCredentials.get(output.credentialId);
    assert(credential);
    credential.auth.injection_location = { header: true, body: true };
    credential.auth.networking = { type: 'unrestricted' };

    const outbound: Array<{ url: string; isPlaceholder: boolean; redirect?: RequestRedirect }> = [];
    const client = createManagedAgentsCloudClient({
      proxyUrl: `${proxyOrigin}${MANAGED_AGENTS_CLOUD_PATH}`, sessionId: expectedSessionId, placeholder,
      async fetch(url, init) {
        const headers = new Headers(init?.headers);
        const isPlaceholder = headers.get('authorization') === `Bearer ${placeholder}`;
        outbound.push({ url: String(url), isPlaceholder, redirect: init?.redirect });
        assert(isPlaceholder && typeof init?.body === 'string' && !init.body.includes(placeholder));
        assert(credential.auth.networking.type === 'limited'
          && credential.auth.networking.allowed_hosts.includes(new URL(String(url)).hostname)
          && credential.auth.injection_location.header && !credential.auth.injection_location.body);
        headers.set('Authorization', `Bearer ${f.http.cloudSecret(output.credentialId)}`);
        return fetch(`${f.base}${MANAGED_AGENTS_CLOUD_PATH}`, { ...init, headers });
      },
    });
    const renewal = await f.sync();
    const renewed = f.http.cloudSecret(output.credentialId);
    assert(renewed && renewed !== initial);
    expect(renewal.credentialId).toBe(output.credentialId);
    expect(credential.auth.injection_location).toEqual({ header: true, body: false });
    expect(f.http.writes[1]).toMatchObject({ id: output.credentialId, operation: 'update' });
    expect(f.http.writes[1]?.body.auth).toEqual({ ...policy, secret_value: renewed });
    const admissionId = randomUUID();
    const receipt = { admission_id: admissionId, state: 'finalized', provider_status: 200 };
    const reply = await client.getNotionBot({ admissionId });
    expect(reply).toEqual({ ...receipt, bot: { id: botId } });
    await f.sync();
    expect(await client.getNotionBot({ admissionId })).toEqual(receipt);
    expect(await client.getNotionBot({ admissionId, lookup: true })).toEqual(receipt);
    const exhausted = await f.send(`Bearer ${renewed}`);
    expect(exhausted.status).toBe(403);
    expect(await exhausted.json()).toEqual({ error: 'gateway_budget_exceeded' });
    expect(f.providerCalls).toEqual([{ method: 'GET', path: '/v1/users/me', authorized: true, version: '2026-03-11',
      dpop: undefined, session: undefined }]);
    expect(outbound).toEqual(Array.from({ length: 3 }, () => ({
      url: `${proxyOrigin}${MANAGED_AGENTS_CLOUD_PATH}`, isPlaceholder: true, redirect: 'error',
    })));
    const events = f.vault.queryAuditEvents({ limit: 100 });
    const stages = events.filter((event) => event.metadata?.authorization === 'managed-agents-cloud' && event.action === 'access');
    const providerResponse = stages.find((event) => event.metadata?.stage === 'provider_response');
    assert(providerResponse);
    const dispatchedStages = stages.filter((event) => event.correlationId === providerResponse.correlationId);
    const deniedStages = stages.filter((event) => event.correlationId !== providerResponse.correlationId);
    expect(dispatchedStages.map((event) => event.metadata?.stage).sort()).toEqual(['admission_ready', 'authority_checked', 'provider_response']);
    expect(deniedStages.map((event) => event.metadata?.stage)).toEqual(['authority_checked']);
    const chain = await fetch(`${f.base}/admin/audit/verify`, { headers: { Authorization: `Bearer ${admin}` } });
    expect(await chain.json()).toMatchObject({ ok: true, entries: events.length, unchained: 0 });
    const visible = JSON.stringify({ reply, output, renewal, events, logs: f.http.logs, credential, failure: f.options.onArchiveFailure.mock.calls });
    for (const secret of [initial, renewed, access, refresh, admin, launcher, providerClientSecret, placeholder, 'hidden fixture name']) {
      expect(visible.includes(secret)).toBe(false);
    }
  });

  it('separates auth schemes and routes, requires the exact operation, and checks supplied session correlation', async () => {
    const f = await setup();
    const out = await f.sync();
    const token = f.http.cloudSecret(out.credentialId);
    assert(token);
    const body = authBody();
    const request = JSON.stringify(body);
    const proof = createDpopProof(f.agent, 'POST', `${f.base}/exercise`, f.grant.token, body);
    const cloudProof = createDpopProof(f.agent, 'POST', `${f.base}/exercise`, token, body);
    for (const [path, authorization, dpop] of [
      [MANAGED_AGENTS_CLOUD_PATH, `DPoP ${f.grant.token}`, proof],
      [MANAGED_AGENTS_CLOUD_PATH, `Bearer ${f.grant.token}`, proof],
      [MANAGED_AGENTS_CLOUD_PATH, `Bearer ${launcher}`, ''],
      ['/exercise', `Bearer ${token}`, proof],
      ['/exercise', `DPoP ${token}`, cloudProof],
      ['/api/v1/use', `Bearer ${token}`, ''],
      ['/api/v1/delegate', `Bearer ${token}`, ''],
    ]) {
      expect((await f.send(authorization, request, path, { DPoP: dpop })).status).toBe(401);
    }
    expect((await f.send(`Bearer ${token}`, request, MANAGED_AGENTS_CLOUD_PATH, {
      [MANAGED_AGENTS_SESSION_HEADER]: 'sesn_Different',
    })).status).toBe(401);
    expect((await f.send(`Bearer ${token}`, JSON.stringify({ ...body, resource: 'other' }))).status).toBe(400);
    const duplicate = `{"operation":"notion.bot.get","admission_id":"${body.admission_id}","admission_id":"${randomUUID()}"}`;
    expect((await f.send(`Bearer ${token}`, duplicate)).status).toBe(400);
    const differentOperation = { operation: 'github.issues.get', resource: { owner: 'fixture', repo: 'fixture' }, parameters: { number: 1 } };
    expect((await f.send(`Bearer ${token}`, JSON.stringify(differentOperation))).status).toBe(403);
    const refusalEvents = f.vault.queryAuditEvents({ actorId: 'managed-agents-cloud', action: 'deny' });
    expect(refusalEvents.map((event) => event.metadata?.reason).sort()).toEqual([
      'invalid_bearer', 'operation_not_enrolled', 'session_mismatch', 'wrong_route',
    ]);
    for (const event of refusalEvents) {
      expect(event).toMatchObject({
        outcome: 'denied', resource: { type: 'token', id: 'managed-agents-cloud' },
        metadata: { authorization: 'managed-agents-cloud', reason: event.errorMessage },
      });
    }
    const refusalAudit = JSON.stringify(refusalEvents);
    for (const value of [token, access, refresh, launcher, 'sesn_Different', body.admission_id, 'github.issues.get']) {
      expect(refusalAudit).not.toContain(value);
    }
    expect(f.providerCalls).toHaveLength(0);
    expect((await f.send(`Bearer ${token}`, request)).status).toBe(200);
    expect(f.providerCalls).toHaveLength(1);
  });

  it('aggregates repeat cloud refusals independently per reason and window', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const f = await setup();
      const out = await f.sync();
      const token = f.http.cloudSecret(out.credentialId);
      assert(token);
      const refusalEvents = () => f.vault.queryAuditEvents({ actorId: 'managed-agents-cloud', action: 'deny' });
      const burst = 12;
      for (let attempt = 0; attempt < burst; attempt++) {
        expect((await f.send(`Bearer fixture-invalid-${attempt}`)).status).toBe(401);
        expect((await f.send(`Bearer ${token}`, JSON.stringify(authBody()), `/exercise?fixture=${attempt}`)).status).toBe(401);
      }
      expect(refusalEvents()).toHaveLength(2);
      vi.setSystemTime(Date.now() + 60_001);
      expect((await f.send('Bearer fixture-new-window')).status).toBe(401);
      expect((await f.send(`Bearer ${token}`, JSON.stringify(authBody()), '/exercise')).status).toBe(401);
      const events = refusalEvents();
      expect(events).toHaveLength(6);
      for (const reason of ['invalid_bearer', 'wrong_route']) {
        const matching = events.filter((event) => event.metadata?.reason === reason);
        expect(matching).toHaveLength(3);
        expect(matching.filter((event) => event.metadata?.aggregated)).toEqual([
          expect.objectContaining({ metadata: expect.objectContaining({ repeats: burst - 1 }) }),
        ]);
      }
      expect((await f.send('Bearer fixture-at-shutdown')).status).toBe(401);
      expect(refusalEvents()).toHaveLength(6);
      f.active.flushAuditAggregates();
      const flushed = refusalEvents();
      expect(flushed).toHaveLength(7);
      expect(flushed).toContainEqual(expect.objectContaining({
        metadata: expect.objectContaining({ reason: 'invalid_bearer', aggregated: true, repeats: 1 }),
      }));
      const audit = JSON.stringify(flushed);
      for (const raw of [token, 'fixture-invalid', 'fixture-new-window', 'fixture-at-shutdown', 'fixture=']) {
        expect(audit).not.toContain(raw);
      }
      expect(f.providerCalls).toHaveLength(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('fails closed on an audit write failure and records the first refusal after recovery', async () => {
    const f = await setup();
    const audit = vi.spyOn(f.vault, 'writeAuditEvent').mockImplementationOnce(() => {
      throw new Error('fixture audit storage unavailable');
    });
    const events = () => f.vault.queryAuditEvents({ actorId: 'managed-agents-cloud', action: 'deny' });
    try {
      const unavailable = await f.send('Bearer fixture-before-audit-recovery');
      expect(unavailable.status).toBe(503);
      expect(await unavailable.json()).toEqual({ error: 'gateway_unavailable' });
      expect(events()).toHaveLength(0);

      const denied = await f.send('Bearer fixture-after-audit-recovery');
      expect(denied.status).toBe(401);
      expect(await denied.json()).toEqual({ error: 'invalid_token' });
      expect(events()).toEqual([
        expect.objectContaining({ outcome: 'denied', metadata: expect.objectContaining({ reason: 'invalid_bearer' }) }),
      ]);
      expect(f.providerCalls).toHaveLength(0);
    } finally {
      audit.mockRestore();
    }
  });

  it('keeps the default ingress disabled and preserves opaque legacy agent auth', async () => {
    const f = await setup({ disabled: true });
    expect(f.managedAgentsCloud).toBeUndefined();
    expect((await f.send(`Bearer ${legacy}`)).status).toBe(404);
    const providers = await fetch(`${f.base}/api/v1/providers`, { headers: { Authorization: `Bearer ${legacy}` } });
    expect(providers.status).toBe(200);
    expect(f.providerCalls).toHaveLength(0);
  });

  it('denies a different Permission, Guard proof requirements, and scope-only grants before vault upload', async () => {
    const f = await setup();
    assert(f.managedAgentsCloud);
    const mint = { ...f.authority, expiresBy: Date.now() + 100_000 };
    await expect(f.managedAgentsCloud.mint({ ...mint, permissionId: randomUUID() })).rejects.toThrow('managed_agents_cloud_issuance_denied');
    await expect(f.managedAgentsCloud.mint({ ...mint, subject: 'another-subject' })).rejects.toThrow('managed_agents_cloud_issuance_denied');
    f.guard.addPolicy({ name: 'web-bot-auth', evaluate: () => ({ decision: 'ALLOW', policy: 'web-bot-auth' }) });
    await expect(f.sync()).rejects.toMatchObject({ code: 'authority_denied' });
    expect(f.http.writes).toHaveLength(0);
    const scopeOnly = await setup({ scopeOnly: true });
    await expect(scopeOnly.sync()).rejects.toMatchObject({ code: 'authority_denied' });
    expect(scopeOnly.http.writes).toHaveLength(0);
  });

  it('withholds results beyond the grant ceiling and rejects unsupported cumulative authority', async () => {
    const f = await setup({ constraints: [{ key: 'response_bytes', max: 60 }] });
    const out = await f.sync();
    const token = f.http.cloudSecret(out.credentialId);
    assert(token);
    const resp = await f.send(`Bearer ${token}`);
    expect(await resp.json()).toMatchObject({ state: 'finalized', provider_status: 200, withheld: true });
    expect(f.providerCalls).toHaveLength(1);
    expect(f.vault.queryAuditEvents({ limit: 100 }).some((event) => event.metadata?.stage === 'disclosure_withheld')).toBe(true);
    const cumulative = await setup({ constraints: [{ key: 'max_calls', max_lifetime: 1 }] });
    await expect(cumulative.sync()).rejects.toMatchObject({ code: 'authority_denied' });
    expect(cumulative.http.writes).toHaveLength(0);
  });

  it('withholds oversized provider results and reflected secrets', async () => {
    const f = await setup();
    const out = await f.sync();
    const token = f.http.cloudSecret(out.credentialId);
    assert(token);
    f.setResponse({ object: 'user', type: 'bot', id: botId, private_name: access, internal: token });
    const result = await f.send(`Bearer ${token}`);
    expect(await result.json()).toMatchObject({ state: 'unresolved' });
    expect(f.providerCalls).toHaveLength(1);
    const large = await setup();
    const second = await large.sync();
    const largeToken = large.http.cloudSecret(second.credentialId);
    assert(largeToken);
    large.setResponse({ object: 'user', type: 'bot', id: botId, private_name: 'x'.repeat(34_000) });
    expect(await (await large.send(`Bearer ${largeToken}`)).json()).toMatchObject({ state: 'unresolved' });
    expect(large.providerCalls).toHaveLength(1);
  });

  it('denies the bearer after live Consent revocation and retries a failed archive from durable state', async () => {
    const f = await setup();
    const out = await f.sync();
    const token = f.http.cloudSecret(out.credentialId);
    const record = await f.vault.getDelegation(f.grant.delegationId);
    assert(token && record?.grant?.consentId);
    f.http.settings.archiveFails = true;
    const revoked = await fetch(`${f.base}/admin/consents/revoke`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${admin}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ consent_ids: [record.grant.consentId], reason: 'fixture-private-revocation-reason' }),
    });
    expect(revoked.status).toBe(200);
    expect(await revoked.json()).toMatchObject({ revoked_count: 1, revoked_ids: [record.grant.consentId] });
    const denied = await f.send(`Bearer ${token}`);
    expect(denied.status).toBe(403);
    expect(await denied.json()).toEqual({ error: 'gateway_authority_unavailable' });
    await vi.waitFor(() => expect(f.options.onArchiveFailure).toHaveBeenCalledWith(expect.objectContaining({ code: 'archive_failed' })));
    expect((await f.binding()).state).toBe('archive_pending');
    expect(f.providerCalls).toHaveLength(0);
    f.http.settings.archiveFails = false;
    await reconcileAnthropicVaultRevocations({ ...f.options, vault: f.vault, store: f.reopenStore() });
    expect((await f.binding()).state).toBe('archived');
    expect(f.http.cloudSecret(out.credentialId)).toBeUndefined();
  });

  it('checks the live Guard, Permission and token expiry before any provider dispatch', async () => {
    const f = await setup();
    const out = await f.sync();
    const token = f.http.cloudSecret(out.credentialId);
    assert(token);
    f.guard.addPolicy(urlAllowlistPolicy({ allowedUrls: { notion: ['https://api.notion.com/v1/pages'] } }));
    const blocked = await f.send(`Bearer ${token}`);
    expect(blocked.status).toBe(403);
    expect(await blocked.json()).toEqual({ error: 'guard_denied' });
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.setSystemTime(new Date(out.expiresAt));
      expect((await f.send(`Bearer ${token}`)).status).toBe(401);
    } finally {
      vi.useRealTimers();
    }
    await f.vault.updatePermission(f.permission.id, { allowedScopes: ['update_content'] });
    const narrowed = await f.send(`Bearer ${token}`);
    expect(narrowed.status).toBe(403);
    expect(await narrowed.json()).toEqual({ error: 'gateway_authority_unavailable' });
    expect(f.providerCalls).toHaveLength(0);
  });

  it('preserves foreign same-key credentials and checks the returned policy of an owned update', async () => {
    const f = await setup();
    const auth = { type: 'environment_variable' as const, secret_name: secretName, networking: { type: 'unrestricted' as const },
      injection_location: { header: true, body: true } };
    const existing = f.http.addCloudCredential('vcrd_Foreign', auth);
    await expect(f.sync()).rejects.toMatchObject({ code: 'binding_conflict' });
    expect(f.http.writes).toHaveLength(0);
    existing.archived_at = new Date().toISOString();
    const out = await f.sync();
    const old = await f.binding();
    const owned = f.http.cloudCredentials.get(out.credentialId);
    assert(owned);
    owned.auth.injection_location.body = true;
    f.http.settings.ignoreCloudPolicy = true;
    await expect(f.sync()).rejects.toMatchObject({ code: 'anthropic_unavailable' });
    expect((await f.binding()).state).toBe('archived');
    f.http.settings.ignoreCloudPolicy = false;
    const replacement = await f.sync();
    expect(replacement.credentialId).not.toBe(out.credentialId);
    expect(await revokeFromAnthropicVault({ ...f.options, vault: f.vault, binding: old, resolvePolicy: () => null })).toBe('unchanged');
    expect(f.http.cloudCredentials.get(replacement.credentialId)?.archived_at).toBeNull();
  });

  it('denies renewal and exercise after the issuing agent scope ceiling narrows', async () => {
    const f = await setup();
    const now = new Date().toISOString();
    const agent = {
      id: `agt_${randomUUID()}`, did: f.agent.did, fingerprint: f.agent.did,
      name: 'Cloud fixture agent', scopeCeiling: scopes, status: 'active' as const,
      createdBy: 'fixture', createdAt: now, updatedAt: now,
    };
    await f.vault.registerAgent(agent);
    const out = await f.sync();
    const token = f.http.cloudSecret(out.credentialId);
    assert(token);

    await f.vault.registerAgent({ ...agent, scopeCeiling: ['update_content'] });

    await expect(f.sync()).rejects.toMatchObject({ code: 'authority_denied' });
    const denied = await f.send(`Bearer ${token}`);
    expect(denied.status).toBe(403);
    expect(await denied.json()).toEqual({ error: 'gateway_authority_unavailable' });
    const refusals = f.vault.queryAuditEvents({ actorId: 'managed-agents-cloud', action: 'deny' });
    expect(refusals).toHaveLength(1);
    expect(refusals[0]?.metadata).toMatchObject({ reason: 'backing_authority_unavailable' });
    expect(JSON.stringify(refusals)).not.toContain(token);
    expect(f.providerCalls).toHaveLength(0);
  });

  it('preserves request capacity during vault lifecycle checks and archives on a shorter live Guard TTL', async () => {
    const f = await setup();
    f.guard.addPolicy(rateLimitPolicy({ maxRequests: 1, windowMs: 60_000 }));
    const out = await f.sync();
    const token = f.http.cloudSecret(out.credentialId);
    assert(token);
    const reconcile = () => reconcileAnthropicVaultRevocations({ ...f.options, vault: f.vault, store: f.reopenStore() });

    await reconcile();
    expect((await f.binding()).state).toBe('active');
    expect((await f.send(`Bearer ${token}`)).status).toBe(200);
    const ruledOut = await f.send(`Bearer ${token}`);
    expect(ruledOut.status).toBe(403);
    expect(await ruledOut.json()).toEqual({ error: 'guard_denied' });
    expect(f.providerCalls).toHaveLength(1);

    await reconcile();
    expect((await f.binding()).state).toBe('active');
    f.guard.addPolicy(maxTtlPolicy({ maxTtlSeconds: 5 }));
    await reconcile();
    expect((await f.binding()).state).toBe('archived');
    expect(f.http.cloudSecret(out.credentialId)).toBeUndefined();
  });

  it('archives a cloud credential after the Guard denies its URL during upload', async () => {
    const f = await setup();
    const upload = barrier();
    f.http.settings.uploadBarrier = upload;
    const pending = expect(f.sync()).rejects.toMatchObject({ code: 'sync_revoked' });
    await Promise.race([upload.entered, pending]);
    f.guard.addPolicy(urlAllowlistPolicy({ allowedUrls: { notion: ['https://api.notion.com/v1/pages'] } }));
    upload.release();
    await pending;
    expect((await f.binding()).state).toBe('archived');
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'archive']);
  });

  it('refuses a custom policy that takes the built-in request limiter name', async () => {
    const f = await setup();
    const evaluate = vi.fn(() => ({ decision: 'ALLOW' as const, policy: 'rate-limit' }));
    f.guard.addPolicy({ name: 'rate-limit', evaluate });

    await expect(f.sync()).rejects.toMatchObject({ code: 'authority_denied' });
    expect(evaluate).not.toHaveBeenCalled();
    expect(f.http.writes).toHaveLength(0);
  });

  it('recovers a lost create reply while leaving a late same-key collision alone', async () => {
    const f = await setup();
    f.http.settings.create = 'lost-after-create';
    await expect(f.sync()).rejects.toMatchObject({ code: 'anthropic_unavailable' });
    expect((await f.binding()).state).toBe('syncing');
    expect((await f.binding()).credentialId).toBeUndefined();
    f.http.settings.create = 'normal';
    const recovered = await f.sync();
    expect(f.http.writes.map(({ operation, id }) => [operation, id])).toEqual([
      ['create', recovered.credentialId], ['update', recovered.credentialId],
    ]);

    const collision = await setup();
    collision.http.settings.cloudCollisionOnCreate = true;
    await expect(collision.sync()).rejects.toMatchObject({ code: 'binding_conflict' });
    expect(collision.http.writes.map(({ operation }) => operation)).toEqual(['create']);
    expect(collision.http.cloudCredentials.get('vcrd_RacingForeign')?.archived_at).toBeNull();
    expect(collision.http.cloudSecret('vcrd_RacingForeign')).toBeUndefined();
  });
});
