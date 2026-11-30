/**
 * No error the cloud client throws carries the agent token, or the Delegation
 * Token given to use(): not in the message, the string form, the stack, the
 * JSON form, an own property, or anything reachable from the error. That holds
 * for every way a call can fail: a refused or unparsable base URL, an error
 * status with any body, an unsupported protocol version, and a failed fetch.
 *
 * Fixed bugs this covers:
 * - 41e9243 the agent token must never appear in the message, JSON form or
 *   stack of the HTTPS-rejection, invalid-URL, API-error and network-failure
 *   errors (regression coverage for the security review claim, generalized
 *   here from four fixed cases to every method and failure shape).
 * - 80b0458 the Delegation Token stays out of what a caller of use() can
 *   observe when the call fails.
 */
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import fc from 'fast-check';
import { inspect } from 'node:util';
import { Cred, generateAgentIdentity, type AgentIdentity } from '../index';
import { assembleBaseUrl, baseUrlDecoration, jsonResponse, rejectionOf, remoteHost, thrownBy } from './sdk-property-helpers';

const mockFetch = vi.fn();
vi.stubGlobal('fetch', mockFetch);

const BASE_URL = 'https://cred.example.com';
const base64url = fc.stringMatching(/^[A-Za-z0-9_-]{24,64}$/);

/** Secrets in the shapes tokens take, each long and random enough that it cannot occur in fixed text by chance. */
const secret = fc.oneof(
  base64url.map((body) => `cred_at_${body}`),
  fc.stringMatching(/^[0-9a-f]{32,64}$/),
  fc.tuple(base64url, base64url, base64url).map((parts) => parts.join('.')),
  fc.stringMatching(/^[A-Za-z0-9+/]{24,48}={0,2}$/),
  fc.tuple(base64url, fc.constantFrom('"', '\\', ' ', '%', '&', '\n', '<', 'é'), base64url).map((parts) => parts.join('')),
);

/** Every textual form a leak could take for one secret. */
function needles(value: string): string[] {
  return [...new Set([value, value.slice(0, 16), JSON.stringify(value).slice(1, -1), encodeURIComponent(value)])];
}

/** Every serialization of a thrown value a caller, a logger or an error reporter would produce. */
function serializations(error: unknown): string[] {
  const forms: string[] = [String(error), inspect(error, { depth: 10, showHidden: true, getters: true, maxStringLength: null, maxArrayLength: null, breakLength: Infinity })];
  if (error instanceof Error) forms.push(error.message, error.stack ?? '');
  try {
    forms.push(JSON.stringify(error) ?? '');
  } catch {
    forms.push('');
  }
  if (typeof error === 'object' && error !== null) {
    for (const name of Object.getOwnPropertyNames(error)) {
      const value = (error as Record<string, unknown>)[name];
      forms.push(typeof value === 'string' ? value : inspect(value, { depth: 10, showHidden: true, maxStringLength: null }));
    }
  }
  return forms;
}

function expectNoSecret(error: unknown, secrets: string[], context: string): void {
  for (const form of serializations(error)) {
    for (const value of secrets) {
      for (const needle of needles(value)) {
        expect(form.includes(needle), `${context}: a thrown error contains ${JSON.stringify(needle)}`).toBe(false);
      }
    }
  }
}

let agent: AgentIdentity;

beforeAll(async () => {
  agent = await generateAgentIdentity();
});

beforeEach(() => {
  mockFetch.mockReset();
});

type Call = (client: Cred, delegationToken: string) => Promise<unknown>;

const target = { service: 'google', userId: 'user-1', appClientId: 'app-1' };

const calls: Record<string, Call> = {
  delegate: (client) => client.delegate(target),
  delegateHandle: (client) => client.delegateHandle({ ...target, agentIdentity: agent }),
  tofuDelegate: (client) => client.tofuDelegate({ ...target, fingerprint: 'fp', privateKeyBytes: new Uint8Array(32).fill(7) }),
  subDelegate: (client) => client.subDelegate({ ...target, parentReceipt: 'receipt', agentDid: agent.did, delegatorIdentity: agent }),
  subDelegateHandle: (client) => client.subDelegateHandle({ ...target, parentReceipt: 'receipt', agentDid: agent.did, delegatorIdentity: agent }),
  subDelegateGrant: (client) => client.subDelegateGrant({ ...target, parentReceipt: 'receipt', agentDid: agent.did, delegatorIdentity: agent }),
  redeemDelegationGrant: (client) => client.redeemDelegationGrant({ delegationGrant: 'grant', agentIdentity: agent }),
  use: (client, delegationToken) => client.use({
    token: delegationToken,
    agentIdentity: agent,
    url: 'https://api.github.com/user',
    method: 'POST',
    body: { title: 'x' },
    extraHeaders: { 'X-GitHub-Api-Version': '2022-11-28' },
  }),
  getUserConnections: (client) => client.getUserConnections('user-1', 'app-1'),
  listProviders: (client) => client.listProviders(),
  revoke: (client) => client.revoke({ service: 'google', userId: 'user-1' }),
  getAuditLog: (client) => client.getAuditLog({ userId: 'user-1', limit: 5 }),
  listWebBotAuthKeys: (client) => client.listWebBotAuthKeys(),
  getWebBotAuthDirectory: (client) => client.getWebBotAuthDirectory(),
  registerWebBotAuthKey: (client) => client.registerWebBotAuthKey({ publicKey: new Uint8Array(32) }),
  rotateWebBotAuthKey: (client) => client.rotateWebBotAuthKey({ agentId: 'agt_1', publicKey: new Uint8Array(32) }),
  revokeAgent: (client) => client.revokeAgent('agt_1'),
  createPermission: (client) => client.createPermission({ agentId: 'agt_1', connectionId: 'google', allowedScopes: ['x'] } as never),
  listPermissions: (client) => client.listPermissions('agt_1'),
  updatePermission: (client) => client.updatePermission('perm_1', { allowedScopes: ['x'] } as never),
  revokePermission: (client) => client.revokePermission('perm_1'),
};

const callName = fc.constantFrom(...Object.keys(calls));

const errorBody = fc.oneof(
  fc.record({ error: fc.string(), message: fc.string() }),
  fc.record({ error: fc.constantFrom('server_error', 'unauthorized', 'scope_escalation_denied', 'consent_required') }),
  fc.record({ error: fc.constant('consent_required'), consent_url: fc.webUrl(), message: fc.string() }),
  fc.record({ type: fc.constantFrom('https://cred.example/problems#wimse-signature-invalid', 'about:blank', 'x/'), title: fc.string(), detail: fc.option(fc.string(), { nil: undefined }) }),
  fc.record({ error: fc.anything(), message: fc.anything() }),
  fc.constantFrom<unknown>({}, null, [], 'plain text', 0),
  fc.constant<unknown>(new SyntaxError('Unexpected token < in JSON at position 0')),
);

const failedResponse = fc.oneof(
  fc.record({
    status: fc.oneof(fc.constantFrom(400, 401, 403, 404, 409, 429, 500, 502, 503), fc.integer({ min: 300, max: 599 })),
    body: errorBody,
    headers: fc.constant<Record<string, string>>({}),
  }),
  fc.record({
    status: fc.constantFrom(200, 201, 403, 500),
    body: errorBody,
    headers: fc.record({ 'Cred-Protocol-Version': fc.constantFrom('0.2.0', '9.9.9', 'not-a-version') }),
  }),
);

const fetchFailure = fc.oneof(
  fc.string().map((message) => new Error(message)),
  fc.constant(new TypeError('fetch failed', { cause: Object.assign(new Error('connect ECONNREFUSED 203.0.113.7:443'), { code: 'ECONNREFUSED' }) })),
  fc.constant(Object.assign(new Error('The operation was aborted'), { name: 'AbortError' })),
  fc.constantFrom<unknown>('socket hang up', undefined, null, { code: 'ETIMEDOUT' }),
);

const unparsableBaseUrl = fc.constantFrom('not a url', 'localhost:3456', '//cred.example.com', 'https://', 'http://[::1', 'https://exa mple.com', '/relative', 'cred.example.com');

describe('Cred keeps secrets out of every error it throws', () => {
  it('names no agent token when it refuses a base URL', () => {
    fc.assert(
      fc.property(
        secret,
        fc.oneof(
          fc.tuple(remoteHost, baseUrlDecoration).map(([host, decoration]) => assembleBaseUrl('http', host, decoration)),
          unparsableBaseUrl,
        ),
        (agentToken, baseUrl) => {
          const error = thrownBy(() => new Cred({ agentToken, baseUrl }));
          expect(error, baseUrl).toBeInstanceOf(Error);
          expectNoSecret(error, [agentToken], `new Cred({ baseUrl: ${JSON.stringify(baseUrl)} })`);
        },
      ),
      {
        examples: [
          ['cred_at_super_secret_value_do_not_leak_42', 'http://remote.example.com'],
          ['cred_at_super_secret_value_do_not_leak_42', 'not a url'],
        ],
      },
    );
  });

  it('names neither the agent token nor the Delegation Token when the server answers with an error', async () => {
    await fc.assert(
      fc.asyncProperty(secret, secret, callName, failedResponse, async (agentToken, delegationToken, name, response) => {
        mockFetch.mockReset();
        mockFetch.mockResolvedValue(jsonResponse(response.status, response.body, response.headers));
        const client = new Cred({ agentToken, baseUrl: BASE_URL });
        const error = await rejectionOf(() => calls[name]!(client, delegationToken));
        expect(error, `${name} with status ${response.status}`).toBeInstanceOf(Error);
        expect(mockFetch).toHaveBeenCalledTimes(1);
        const [, init] = mockFetch.mock.calls[0] as [string, { headers: Record<string, string> }];
        expect(init.headers.Authorization).toBe(name === 'use' ? `DPoP ${delegationToken}` : `Bearer ${agentToken}`);
        expectNoSecret(error, [agentToken, delegationToken], `${name} with status ${response.status}`);
      }),
      {
        examples: [
          ['cred_at_super_secret_value_do_not_leak_42', 'dt.secret.token-do-not-leak-0123456789', 'delegate', { status: 500, body: { error: 'server_error', message: 'something blew up' }, headers: {} }],
          ['cred_at_super_secret_value_do_not_leak_42', 'dt.secret.token-do-not-leak-0123456789', 'use', { status: 401, body: { error: 'invalid_dpop_proof' }, headers: {} }],
          ['cred_at_super_secret_value_do_not_leak_42', 'dt.secret.token-do-not-leak-0123456789', 'getAuditLog', { status: 400, body: { type: 'https://cred.example/problems#wimse-signature-invalid', title: 'Invalid signature' }, headers: {} }],
          ['cred_at_super_secret_value_do_not_leak_42', 'dt.secret.token-do-not-leak-0123456789', 'listProviders', { status: 200, body: {}, headers: { 'Cred-Protocol-Version': '0.2.0' } }],
          ['cred_at_super_secret_value_do_not_leak_42', 'dt.secret.token-do-not-leak-0123456789', 'revoke', { status: 404, body: new SyntaxError('Unexpected end of JSON input'), headers: {} }],
        ],
      },
    );
  });

  it('names neither the agent token nor the Delegation Token when the request cannot be sent', async () => {
    await fc.assert(
      fc.asyncProperty(secret, secret, callName, fetchFailure, async (agentToken, delegationToken, name, failure) => {
        mockFetch.mockReset();
        mockFetch.mockRejectedValue(failure);
        const client = new Cred({ agentToken, baseUrl: BASE_URL });
        let rejected = false;
        let error: unknown;
        try {
          await calls[name]!(client, delegationToken);
        } catch (caught) {
          rejected = true;
          error = caught;
        }
        expect(rejected, name).toBe(true);
        expect(mockFetch).toHaveBeenCalledTimes(1);
        expectNoSecret(error, [agentToken, delegationToken], `${name} with a failed fetch`);
      }),
      {
        examples: [
          ['cred_at_super_secret_value_do_not_leak_42', 'dt.secret.token-do-not-leak-0123456789', 'delegate', new Error('ECONNREFUSED upstream')],
          ['cred_at_super_secret_value_do_not_leak_42', 'dt.secret.token-do-not-leak-0123456789', 'use', new TypeError('fetch failed')],
          ['cred_at_super_secret_value_do_not_leak_42', 'dt.secret.token-do-not-leak-0123456789', 'getUserConnections', new TypeError('fetch failed')],
          ['cred_at_super_secret_value_do_not_leak_42', 'dt.secret.token-do-not-leak-0123456789', 'revokePermission', undefined],
          ['cred_at_super_secret_value_do_not_leak_42', 'dt.secret.token-do-not-leak-0123456789', 'updatePermission', 'socket hang up'],
        ],
      },
    );
  });
});
