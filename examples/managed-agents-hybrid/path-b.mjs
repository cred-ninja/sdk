import { randomUUID } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CredGuard, maxTtlPolicy, urlAllowlistPolicy } from '@credninja/guard';
import { createCloudSessionWithCred, createManagedAgentsCloudClient } from '@credninja/managed-agents';
import { Cred, CredError, generateAgentIdentity } from '@credninja/sdk';
import { createServer, MANAGED_AGENTS_CLOUD_PATH, MANAGED_AGENTS_SESSION_HEADER } from '@credninja/server';
import {
  agent, anthropicKey, check, checkRedacted, environment, fixtureBindings, json, listen,
  requestBody, startAnthropic, vaultId, verifyAudit, withFixtures, workspaceId,
} from './fixtures.mjs';

const subject = 'fixture-user';
const provider = 'notion';
const scopes = ['notion.read'];
const operation = 'notion.bot.get';
const botId = '29e5939c-f60b-40a5-b8ca-e53f5a2c444f';
const providerUrl = 'https://api.notion.com/v1/users/me';
const proxyOrigin = 'https://cred-proxy.fixture.test';
const secretName = 'CRED_PROXY_BEARER';
const placeholder = 'fixture-opaque-sandbox-placeholder';
const access = 'fixture-b-provider-access';
const refresh = 'fixture-b-provider-refresh';
const privateName = 'fixture-private-provider-name';
const clientSecret = 'fixture-b-provider-client-secret';
const passphrase = 'fixture-b-vault-passphrase';
const launcher = `cred_at_${'13'.repeat(32)}`;
const admin = `cred_admin_${'24'.repeat(32)}`;
const signingKey = Buffer.alloc(32, 0x35);

function verifyReceipt(reply, admissionId) {
  check(reply.admission_id === admissionId && reply.state === 'finalized' && reply.provider_status === 200
    && Object.keys(reply).length === 4 && Object.keys(reply.bot ?? {}).length === 1 && reply.bot?.id === botId,
  'The Notion gateway did not return the projected result and finalized receipt');
}

function auditReceipt(events) {
  const stages = events.filter((event) => event.action === 'access' && event.metadata?.operation === operation);
  const response = stages.find((event) => event.metadata.stage === 'provider_response');
  const expected = ['admission_ready', 'authority_checked', 'provider_response'];
  check(stages.map((event) => event.metadata.stage).sort().join(',') === expected.join(',')
    && response?.metadata.status === 200 && stages.every((event) => event.correlationId === response.correlationId),
  'Gateway audit is missing admission or provider evidence');
  return expected;
}

export function runPathB() {
  return withFixtures(async (cleanup) => {
    const directory = await mkdtemp(join(tmpdir(), 'cred-managed-agents-'));
    cleanup(() => rm(directory, { recursive: true, force: true }));

    let providerCalls = 0;
    const providerOrigin = await listen(cleanup, (request, response) => {
      check(request.method === 'GET' && request.url === '/v1/users/me'
        && request.headers.authorization === `Bearer ${access}`
        && request.headers['notion-version'] === '2026-03-11'
        && !request.headers.dpop && !request.headers[MANAGED_AGENTS_SESSION_HEADER],
      'Notion fixture received unexpected headers or operation');
      checkRedacted(request.headers, [refresh, grant.token, launcher, admin, clientSecret, placeholder, ...proofs]);
      if (cloudBearer) checkRedacted(request.headers, [cloudBearer]);
      providerCalls++;
      response.setHeader('X-Private-Fixture-Header', refresh);
      json(response, 200, { object: 'user', type: 'bot', id: botId, name: privateName });
    });

    let server;
    let cloudBearer;
    let sessionId;
    let inert;
    const exchanges = [];
    const proofs = [];
    const gateway = await listen(cleanup, (request, response) => {
      // Capture the actual exercise response before either client can project it.
      if (request.url === '/exercise' || request.url === MANAGED_AGENTS_CLOUD_PATH) {
        const isCloud = request.url === MANAGED_AGENTS_CLOUD_PATH;
        if (isCloud && inert && request.headers.authorization === `Bearer ${inert}`) {
          check(!request.headers[MANAGED_AGENTS_SESSION_HEADER], 'The inert control runs before the session ID exists');
        } else if (isCloud) {
          check(cloudBearer && request.headers.authorization === `Bearer ${cloudBearer}`
            && request.headers[MANAGED_AGENTS_SESSION_HEADER] === sessionId && !request.headers.dpop,
          'Cloud gateway did not receive the substituted bearer and session correlation');
        } else {
          check(request.headers.authorization === `DPoP ${grant.token}` && typeof request.headers.dpop === 'string',
            'Self-hosted request lost its Delegation Token or DPoP proof');
          proofs.push(request.headers.dpop);
        }
        const end = response.end;
        response.end = function (body, ...args) {
          exchanges.push({ status: this.statusCode, headers: this.getHeaders(), body: body?.toString() });
          return end.call(this, body, ...args);
        };
      }
      server.app(request, response);
    });

    const guard = new CredGuard({ policies: [
      maxTtlPolicy({ maxTtlSeconds: 90 }), urlAllowlistPolicy({ allowedUrls: { [provider]: [providerUrl] } }),
    ] });
    server = createServer({
      host: '127.0.0.1', port: 0, redirectBaseUri: gateway, adminToken: admin,
      vaultStorage: 'sqlite', vaultPath: join(directory, 'vault.sqlite'), vaultPassphrase: passphrase,
      tofuStorage: 'file', tofuPath: join(directory, 'tofu.json'), guard,
      requireBoundAgentUser: true, requireSubjectScopedPermissions: true,
      agentRequestVerifier: (request) => request.headers.authorization === `Bearer ${launcher}`
        ? { ok: true, principal: { type: 'fixture', userId: subject } } : { ok: false },
      providers: [{ slug: provider, clientId: 'fixture', clientSecret, defaultScopes: scopes }],
      notionBotGateway: {
        mode: 'dispatch', path: join(directory, 'admissions.sqlite'), initialize: 'new',
        deploymentEpoch: 'fixture', maxCallsPerSubject: 2, providerOrigin,
      },
      managedAgentsCloud: { proxyOrigin, signingKey },
    });
    cleanup(() => server.closeNotionBotGateway());
    const { vault, managedAgentsCloud: issuer } = server;
    await vault.init();
    await vault.store({ provider, userId: subject, accessToken: access, refreshToken: refresh, scopes });
    const identity = await generateAgentIdentity();
    const permission = await vault.createPermission({
      agentId: identity.did, subject, connectionId: provider, allowedScopes: scopes, createdBy: 'fixture',
      requiresApproval: false, delegatable: false, maxDelegationDepth: 0, ttlOverride: 90,
    });
    const sdk = new Cred({ baseUrl: gateway, agentToken: launcher });
    const grant = await sdk.delegateHandle({
      service: provider, userId: subject, scopes, agentIdentity: identity, appClientId: 'fixture',
      authorizationDetails: [{ type: 'cred_delegation', provider, operations: [operation] }],
    });

    const sandbox = { baseUrl: gateway, token: grant.token, agentIdentity: identity };
    const selfAdmission = randomUUID();
    const selfHosted = await Cred.getNotionBot({ ...sandbox, admissionId: selfAdmission });
    verifyReceipt(selfHosted, selfAdmission);
    const wrongKey = await generateAgentIdentity();
    const denied = await Cred.getNotionBot({ ...sandbox, agentIdentity: wrongKey, admissionId: randomUUID() })
      .then(() => null, (error) => error);
    check(denied instanceof CredError && denied.statusCode === 401 && denied.code === 'invalid_dpop_proof'
      && providerCalls === 1, 'A different DPoP key must be denied before provider egress');
    const selfEvents = vault.queryAuditEvents({ limit: 100 });
    check(selfEvents.some((event) => event.outcome === 'denied' && event.errorMessage === denied.code),
      'The wrong-key denial did not leave audit evidence');
    const selfAudit = auditReceipt(selfEvents);
    const previousEventIds = new Set(selfEvents.map((event) => event.id));

    const order = [];
    let cloudResult;
    let injection;
    const egress = await listen(cleanup, async (request, response) => {
      // The sandbox's HTTP request reaches this simulated Anthropic egress boundary with only a placeholder.
      check(order.at(-1) === 'event accepted' && request.method === 'POST' && request.url === MANAGED_AGENTS_CLOUD_PATH
        && request.headers['x-fixture-egress-host'] === new URL(proxyOrigin).host
        && request.headers.authorization === `Bearer ${placeholder}`
        && injection.networking.allowed_hosts.includes(new URL(proxyOrigin).hostname) && injection.injection_location.header
        && !injection.injection_location.body && !request.headers.dpop, 'Unexpected sandbox HTTP request or egress policy');
      const body = await requestBody(request);
      checkRedacted({ body, headers: request.headers }, [cloudBearer, grant.token, access, refresh, launcher, admin]);
      checkRedacted(body, [placeholder]);
      order.push('placeholder substituted');
      const upstream = await fetch(`${gateway}${MANAGED_AGENTS_CLOUD_PATH}`, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000), body,
        headers: {
          'Content-Type': 'application/json', Authorization: `Bearer ${cloudBearer}`,
          [MANAGED_AGENTS_SESSION_HEADER]: request.headers[MANAGED_AGENTS_SESSION_HEADER],
        },
      });
      response.writeHead(upstream.status, { 'Content-Type': 'application/json' });
      response.end(await upstream.text());
    });

    const store = fixtureBindings();
    const anthropic = await startAnthropic(cleanup, {
      async onSession(body) {
        check(order.at(-1) === 'inert credential written' && !Object.hasOwn(body, 'initial_events'),
          'The vault credential must exist when B-cloud creates the idle session');
        const reply = await fetch(`${gateway}${MANAGED_AGENTS_CLOUD_PATH}`, {
          method: 'POST', headers: { Authorization: `Bearer ${inert}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({ operation, admission_id: randomUUID() }),
        });
        check(reply.status === 401 && (await reply.json()).error === 'invalid_token' && providerCalls === 1,
          'An inert bearer must be denied before provider egress');
        order.push('idle session created');
      },
      onCredential(body) {
        const auth = body.auth;
        const host = new URL(proxyOrigin).hostname;
        check(order.length === 0 && auth?.type === 'environment_variable'
          && auth.secret_name === secretName && /^cred_mac_pre_/.test(auth.secret_value)
          && auth.networking?.type === 'limited' && auth.networking.allowed_hosts?.length === 1
          && auth.networking.allowed_hosts[0] === host && auth.injection_location?.header === true
          && auth.injection_location.body === false, 'B-cloud credential must be host-limited and header-only');
        checkRedacted(body, [access, refresh, grant.token, placeholder, clientSecret, launcher, admin,
          passphrase, signingKey.toString('hex'), Buffer.from(identity.privateKey).toString('hex')]);
        const { secret_value, ...publicAuth } = auth;
        inert = secret_value;
        injection = publicAuth;
        order.push('inert credential written');
        return publicAuth;
      },
      onRotation({ auth }) {
        const { secret_value, ...publicAuth } = auth;
        check(order.at(-1) === 'idle session created' && /^cred_mac_(?!pre_)/.test(secret_value)
          && publicAuth.type === injection.type && JSON.stringify(publicAuth.networking) === JSON.stringify(injection.networking)
          && JSON.stringify(publicAuth.injection_location) === JSON.stringify(injection.injection_location),
        'Rotate the same credential value with its original egress policy');
        cloudBearer = secret_value;
        order.push('credential rotated');
        return publicAuth;
      },
      async onEvent(body) {
        check(order.at(-1) === 'sync verified' && body.events?.length === 1 && body.events[0].type === 'user.message',
          'Task events must wait for B-cloud sync to succeed');
        checkRedacted(body, [cloudBearer, grant.token, access, refresh, placeholder]);
        order.push('event accepted');
        const client = createManagedAgentsCloudClient({
          proxyUrl: issuer.proxyUrl, placeholder, sessionId,
          fetch(url, init) {
            check(url === issuer.proxyUrl && init.redirect === 'error', 'Cloud SDK request must target only the HTTPS Cred proxy');
            const headers = new Headers(init.headers);
            headers.set('X-Fixture-Egress-Host', new URL(url).host);
            return fetch(`${egress}${MANAGED_AGENTS_CLOUD_PATH}`, { ...init, headers });
          },
        });
        const admissionId = randomUUID();
        cloudResult = await client.getNotionBot({ admissionId });
        verifyReceipt(cloudResult, admissionId);
      },
    });

    const sync = await createCloudSessionWithCred({
      anthropic, workspaceId, vaultId, store, vault, permissionId: permission.id, delegationId: grant.delegationId,
      agentId: identity.did, subject, scopes,
      target: { kind: 'b-cloud', provider, secretName, issuer },
      session: { agent, environment_id: environment },
    });
    sessionId = sync.id;
    check(order.at(-1) === 'credential rotated' && sync.key === secretName && Date.parse(sync.expiresAt) > Date.now()
      && sync.rotation.requestId === 'req_FixtureRotation', 'B-cloud did not return a rotation receipt');
    order.push('sync verified');
    await anthropic.beta.sessions.events.send(sessionId, {
      workspace_id: workspaceId,
      events: [{ type: 'user.message', content: [{ type: 'text', text: 'Look up the authorized Notion bot.' }] }],
    });

    const { events, entries } = verifyAudit(vault);
    check(events.some((event) => event.id === sync.auditEventId && event.outcome === 'success'), 'Missing B-cloud sync audit receipt');
    check(events.some((event) => event.outcome === 'denied' && event.metadata?.reason === 'pre_session'), 'Missing inert refusal audit');
    check(providerCalls === 2 && exchanges.map(({ status }) => status).join(',') === '200,401,401,200'
      && order.join(',') === 'inert credential written,idle session created,credential rotated,sync verified,event accepted,placeholder substituted',
    'Unexpected provider dispatch count or B-cloud session order');
    verifyReceipt(JSON.parse(exchanges[0].body), selfHosted.admission_id);
    verifyReceipt(JSON.parse(exchanges[3].body), cloudResult.admission_id);
    const [selfWire, , , cloudWire] = exchanges;
    const output = [
      { flow: 'self-hosted B', auth: 'DPoP', denial: denied.code, upstreamCalls: 1,
        receipt: { state: selfHosted.state, providerStatus: selfHosted.provider_status, auditedStages: selfAudit } },
      { flow: 'B-cloud', boundary: 'Simulated Anthropic sandbox and egress over HTTP',
        order, hostLimited: true, headerOnly: true, upstreamCalls: 1,
        receipt: { state: cloudResult.state, providerStatus: cloudResult.provider_status,
          auditedStages: auditReceipt(events.filter((event) => !previousEventIds.has(event.id))), chainEntries: entries } },
    ];
    check(selfWire.headers['cache-control'] === 'no-store' && cloudWire.headers['cache-control'] === 'no-store',
      'Gateway exercise responses must be non-cacheable');
    checkRedacted({ output, events, sync, exchanges, selfHosted, cloudResult, binding: (await store.list(workspaceId).next()).value },
      [access, refresh, inert, cloudBearer, grant.token, placeholder, clientSecret, passphrase, launcher, admin, anthropicKey,
        signingKey.toString('hex'), privateName, Buffer.from(identity.privateKey).toString('hex'),
        Buffer.from(wrongKey.privateKey).toString('hex'), ...proofs]);
    return output;
  });
}
