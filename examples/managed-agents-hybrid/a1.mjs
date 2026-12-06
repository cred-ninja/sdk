import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CredGuard, maxTtlPolicy, urlAllowlistPolicy } from '@credninja/guard';
import { createSessionWithCred } from '@credninja/managed-agents';
import { CredVault } from '@credninja/vault';
import {
  agent, anthropicKey, check, checkRedacted, environment, fixtureBindings, json, listen,
  requestBody, startAnthropic, vaultId, verifyAudit, withFixtures, workspaceId,
} from './fixtures.mjs';

const subject = 'fixture-user';
const provider = 'google';
const scopes = ['calendar.read'];
const resource = 'https://calendar.fixture.test/mcp';
const access = 'fixture-a1-narrow-access';
const storedAccess = 'fixture-a1-original-access';
const refresh = 'fixture-a1-issuer-refresh';
const passphrase = 'fixture-a1-vault-passphrase';
const agentId = 'did:key:fixture-a1-agent';

export function runA1() {
  return withFixtures(async (cleanup) => {
    const directory = await mkdtemp(join(tmpdir(), 'cred-managed-agents-a1-'));
    cleanup(() => rm(directory, { recursive: true, force: true }));
    const vault = new CredVault({ storage: 'sqlite', path: join(directory, 'vault.sqlite'), passphrase });
    await vault.init();
    await vault.store({ provider, userId: subject, accessToken: storedAccess, refreshToken: refresh, scopes });
    const permission = await vault.createPermission({
      subject, agentId, connectionId: provider, allowedScopes: scopes, createdBy: 'fixture',
      requiresApproval: false, delegatable: false, maxDelegationDepth: 0,
    });
    const guard = new CredGuard({ policies: [
      maxTtlPolicy({ maxTtlSeconds: 60 }), urlAllowlistPolicy({ allowedUrls: { [provider]: [resource] } }),
    ] });

    let issued;
    let upstreamCalls = 0;
    const upstream = await listen(cleanup, async (request, response) => {
      const body = JSON.parse(await requestBody(request));
      if (request.method === 'POST' && request.url === '/mint') {
        check(!issued && request.headers.authorization === `Bearer ${refresh}`
          && body.subject === subject && body.provider === provider && body.agentId === agentId
          && body.permissionId === permission.id && body.resource === resource
          && body.scopes?.length === 1 && body.scopes[0] === scopes[0]
          && Number.isSafeInteger(body.expiresBy) && body.expiresBy > Date.now(), 'Issuer received unexpected authority');
        issued = { accessToken: access, subject, provider, scopes, resource, expiresAt: Math.min(Date.now() + 60_000, body.expiresBy) };
        return json(response, 200, issued);
      }
      check(request.method === 'POST' && request.url === '/mcp' && body.method === 'tools/call'
        && body.params?.name === 'list_events',
        'Unexpected MCP fixture request');
      checkRedacted({ headers: request.headers, body }, [refresh, storedAccess, passphrase, anthropicKey]);
      upstreamCalls++;
      const authorized = issued && request.headers.authorization === `Bearer ${issued.accessToken}`
        && issued.scopes.includes('calendar.read') && issued.resource === resource
        && request.headers['x-fixture-subject'] === issued.subject && Date.now() < issued.expiresAt;
      return authorized
        ? json(response, 200, { jsonrpc: '2.0', id: body.id, result: { content: [{ type: 'text', text: '0 events' }] } })
        : json(response, 403, { error: 'fixture_access_denied' });
    });

    // The fixture issuer stands in for a Cred-controlled provider adapter with upstream-enforced token bounds.
    const issuer = {
      async mint(authority) {
        const entry = await vault.getStored({ provider, userId: subject });
        const response = await fetch(`${upstream}/mint`, {
          method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000),
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${entry?.refreshToken}` },
          body: JSON.stringify(authority),
        });
        check(response.ok, 'Fixture issuer declined to mint');
        return response.json();
      },
    };

    let deposited;
    let attached = false;
    const anthropic = await startAnthropic(cleanup, {
      onCredential(body) {
        const auth = body.auth;
        check(auth?.type === 'mcp_oauth' && auth.mcp_server_url === resource && auth.access_token === access
          && Object.keys(auth).length === 4 && !Object.hasOwn(auth, 'refresh')
          && Date.parse(auth.expires_at) === issued?.expiresAt && issued.expiresAt > Date.now(),
        'A1 upload did not carry only the scoped access token and its enforced expiry');
        checkRedacted(body, [refresh, storedAccess, passphrase]);
        deposited = auth;
        return { type: auth.type, mcp_server_url: auth.mcp_server_url, expires_at: auth.expires_at };
      },
      onSession() {
        check(deposited, 'A1 session was created before the vault sync');
        attached = true;
      },
    });
    const store = fixtureBindings();
    await createSessionWithCred({
      anthropic, workspaceId, store, agent, environmentId: environment,
      sync: [{
        vault, vaultId, permissionId: permission.id, agentId, subject, scopes,
        target: { provider, mcpServerUrl: resource, approvedScopes: scopes, maxTtlSeconds: 60, guard, issuer },
      }],
    });

    // Simulate Anthropic's MCP connector. It selects the attached credential for the exact MCP URL.
    check(attached && deposited.mcp_server_url === resource && Date.parse(deposited.expires_at) > Date.now(),
      'MCP connector fixture could not resolve the attached credential');
    const response = await fetch(`${upstream}/mcp`, {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000),
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${deposited.access_token}`, 'X-Fixture-Subject': subject },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'list_events', arguments: {} } }),
    });
    const result = await response.json();
    check(response.ok && result.result?.content?.[0]?.text === '0 events' && upstreamCalls === 1,
      'A1 MCP fixture call failed');

    const { events, entries } = verifyAudit(vault);
    const receipt = events.find((event) => event.resource.id === permission.id && event.outcome === 'success');
    check(receipt?.metadata?.integration === 'managed-agents-a1', 'Missing A1 sync audit receipt');
    const output = {
      flow: 'A1',
      boundary: 'Simulated Anthropic MCP connector made a real HTTP call',
      mcpOAuth: { shortLived: true, refreshBlock: false, vaultAttached: attached },
      upstreamCalls,
      audit: { sync: receipt.outcome, chainEntries: entries },
    };
    checkRedacted({ output, events, result, responseHeaders: [...response.headers], binding: (await store.list(workspaceId).next()).value },
      [access, storedAccess, refresh, passphrase, anthropicKey]);
    return output;
  });
}
