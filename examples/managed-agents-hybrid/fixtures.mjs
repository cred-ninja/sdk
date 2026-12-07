import { once } from 'node:events';
import { createServer } from 'node:http';
import Anthropic from '@anthropic-ai/sdk';
import { credentialLocationKey } from '@credninja/managed-agents';

export const workspaceId = 'wrkspc_Fixture';
export const vaultId = 'vlt_Fixture';
export const agent = 'agent_Fixture';
export const environment = 'env_Fixture';
export const anthropicKey = 'fixture-anthropic-api-key';

export class FixtureFailure extends Error {}

export function check(condition, message) {
  if (!condition) throw new FixtureFailure(message);
}

export function checkRedacted(value, secrets) {
  const text = JSON.stringify(value);
  for (const secret of secrets) {
    check(typeof secret === 'string' && secret.length > 0, 'Missing secret for disclosure check');
    check(!text.includes(secret), 'Secret found in a result, response, binding or audit record');
  }
}

export function json(response, status, body) {
  response.writeHead(status, { 'Content-Type': 'application/json' });
  response.end(JSON.stringify(body));
}

export async function requestBody(request) {
  request.setEncoding('utf8');
  let body = '';
  for await (const chunk of request) body += chunk;
  return body;
}

export async function withFixtures(run) {
  const cleanups = [];
  let failed = false;
  try {
    return await run((cleanup) => cleanups.push(cleanup));
  } catch (error) {
    failed = true;
    throw error;
  } finally {
    let cleanupError;
    for (const cleanup of cleanups.reverse()) {
      try {
        await cleanup();
      } catch (error) {
        cleanupError ??= error;
      }
    }
    if (cleanupError instanceof FixtureFailure || (!failed && cleanupError)) throw cleanupError;
  }
}

export async function listen(cleanup, handle) {
  let failure;
  const server = createServer((request, response) => {
    Promise.resolve().then(() => handle(request, response)).catch((error) => {
      failure ??= error instanceof FixtureFailure ? error : new FixtureFailure('HTTP fixture handler failed');
      if (response.headersSent) response.destroy();
      else json(response, 500, { error: 'fixture_failure' });
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  cleanup(async () => {
    const closed = once(server, 'close');
    server.close();
    server.closeAllConnections();
    await closed;
    if (failure) throw failure;
  });
  return `http://127.0.0.1:${server.address().port}`;
}

// The fixture has one process and calls sync serially. Live deployments need durable bindings and cross-replica locks.
export function fixtureBindings() {
  const records = new Map();
  const locked = new Set();
  return {
    async withLock(location, run) {
      const key = JSON.stringify([location.workspaceId, location.vaultId, credentialLocationKey(location)]);
      check(!locked.has(key), 'Fixture binding already locked');
      locked.add(key);
      try {
        return await run(records.get(key), async (record) => { records.set(key, structuredClone(record)); });
      } finally {
        locked.delete(key);
      }
    },
    async *list(workspace) {
      for (const record of records.values()) {
        if (record.location.workspaceId === workspace) yield structuredClone(record);
      }
    },
  };
}

export async function startAnthropic(cleanup, { onCredential, onRotation, onSession, onEvent }) {
  const credentialPath = `/v1/vaults/${vaultId}/credentials`;
  const sessionId = 'sesn_FixtureAssigned';
  let credential;
  let sessionCreated = false;
  const baseURL = await listen(cleanup, async (request, response) => {
    check(request.headers.authorization === `Bearer ${anthropicKey}`, 'Anthropic fixture received unexpected API authentication');
    check(request.headers['anthropic-beta'] === 'managed-agents-2026-04-01', 'Missing Managed Agents beta header');
    const path = new URL(request.url, 'http://localhost').pathname;
    check(request.headers['anthropic-workspace-id'] === workspaceId, 'Unexpected Anthropic workspace');
    if (request.method === 'GET' && path === credentialPath) {
      return json(response, 200, { data: credential ? [credential] : [], next_page: null });
    }
    if (request.method === 'GET' && credential && path === `${credentialPath}/${credential.id}`) {
      return json(response, 200, credential);
    }
    check(request.method === 'POST', 'Unexpected Anthropic fixture method');
    const body = JSON.parse(await requestBody(request));
    if (credential && path === `${credentialPath}/${credential.id}` && onRotation) {
      check(sessionCreated && !Object.hasOwn(body.auth, 'secret_name'), 'Rotation must keep the create-time variable name');
      const auth = onRotation(body);
      credential.auth = { ...credential.auth, ...auth };
      response.setHeader('request-id', 'req_FixtureRotation');
      return json(response, 200, credential);
    }
    if (path === credentialPath) {
      check(!credential, 'Unexpected second credential write');
      const auth = onCredential(body);
      const time = new Date().toISOString();
      credential = {
        id: 'vcrd_Fixture', vault_id: vaultId, type: 'vault_credential',
        auth, metadata: body.metadata, created_at: time, updated_at: time, archived_at: null,
      };
      return json(response, 200, credential);
    }
    if (path === '/v1/sessions') {
      check(!sessionCreated && body.agent === agent && body.environment_id === environment
        && body.vault_ids?.length === 1 && body.vault_ids[0] === vaultId, 'Unexpected session or vault attachment');
      await onSession(body);
      sessionCreated = true;
      return json(response, 200, { id: sessionId });
    }
    check(path === `/v1/sessions/${sessionId}/events` && sessionCreated && onEvent, 'Unexpected session event request');
    await onEvent(body);
    return json(response, 200, {});
  });
  return new Anthropic({
    baseURL, apiKey: anthropicKey, authToken: null, logLevel: 'off', openTelemetry: false, maxRetries: 0, timeout: 10_000,
    fetch(url, init) {
      check(new URL(url).origin === baseURL, 'Anthropic SDK request left the local fixture');
      // Forward only the headers used by the fixture API, even if the SDK inherits custom headers.
      const outgoing = new Headers(init.headers);
      check(outgoing.get('authorization') === `Bearer ${anthropicKey}`, 'Unexpected SDK API authentication');
      const headers = new Headers();
      for (const name of ['authorization', 'anthropic-version', 'anthropic-beta', 'anthropic-workspace-id', 'content-type']) {
        const value = outgoing.get(name);
        if (value !== null) headers.set(name, value);
      }
      return fetch(url, { ...init, headers, redirect: 'error' });
    },
  });
}

export function verifyAudit(vault) {
  const events = vault.queryAuditEvents({ limit: 100 });
  const chain = vault.verifyAuditChain();
  check(chain.ok && chain.unchained === 0 && chain.entries > 0 && chain.entries === events.length
    && chain.head?.seq === events.length, 'Cred audit chain did not verify');
  return { events, entries: chain.entries };
}
