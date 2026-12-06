import { createHash, randomUUID } from 'node:crypto';
import { request as httpRequest, type IncomingMessage } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { Readable } from 'node:stream';
import { exerciseConstraintViolation, type DelegationConstraint } from '@credninja/attenuation';
import {
  BudgetAdmissionError, DurableBudgetStore, prepareBudgetOperation,
  type BudgetAuthenticatedContext, type BudgetRequest, type CredVault, type DurableBudgetStoreOptions,
} from '@credninja/vault';
import { GITHUB_ORIGIN, NOTION_BOT_PATH, NOTION_ORIGIN, githubIssuePageUrl, type GatewayOperation } from './capabilities.js';
import { readBoundedBrokerResponse } from './broker-response.js';
import { RESPONSE_METERS, countItems, meterSide } from './metering.js';

const digest = (parts: readonly string[]) => createHash('sha256').update(JSON.stringify(parts)).digest('hex');

type GatewayConfig = Omit<DurableBudgetStoreOptions, 'issuer'> & {
  mode: 'dispatch' | 'observe';
  maxCallsPerSubject: number;
  /** Programmatic loopback HTTP fixture. Production dispatch uses the profile's fixed origin. */
  providerOrigin?: string;
};

export type GitHubIssueGatewayConfig = GatewayConfig;
export type NotionBotGatewayConfig = GatewayConfig;

interface ProviderProfile {
  name: string;
  policy: string;
  origin: string;
  /** Resolve only the profile's enrolled operation to a path and optional query. */
  path(operation: GatewayOperation, meteredUrl: string): string | null;
  headers(accessToken: string): Record<string, string>;
  project(body: unknown, target: URL): Record<string, unknown> | null;
}

type Stage = 'authority_checked' | 'admission_ready' | 'provider_response' | 'disclosure_withheld' | 'outcome_unknown';
type Issue = { number: number; state: 'open' | 'closed' };

function sendRead(target: URL, headers: Record<string, string>): Promise<IncomingMessage> {
  const request = target.protocol === 'https:' ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    // This claim permits one HTTP request. A dedicated connection avoids
    // redirect handling and retry/redispatch on a pooled connection.
    const outbound = request(target, { method: 'GET', headers, agent: false, signal: AbortSignal.timeout(15_000) }, resolve);
    outbound.once('error', reject);
    outbound.end();
  });
}

function issuePage(value: unknown, perPage: number): Issue[] | null {
  if (!Array.isArray(value) || value.length > perPage) return null;
  const issues: Issue[] = [];
  for (const issue of value) {
    if (!issue || typeof issue !== 'object') return null;
    const { number, state } = issue;
    if (typeof number !== 'number' || !Number.isSafeInteger(number) || number < 1 || (state !== 'open' && state !== 'closed')) return null;
    issues.push({ number, state });
  }
  return issues;
}

function bearerHeaders(accessToken: string) {
  return { Authorization: `Bearer ${accessToken}`, Accept: 'application/json', 'User-Agent': 'Cred-Server/1.0' };
}

const githubIssues: ProviderProfile = {
  name: 'GitHub issue',
  policy: 'github.issues.list/v1',
  origin: GITHUB_ORIGIN,
  path(operation, meteredUrl) {
    if (operation.kind !== 'github.issues.list') return null;
    const perPage = Number(new URL(meteredUrl).searchParams.get('per_page'));
    const { pathname, search } = new URL(githubIssuePageUrl({ ...operation, perPage }));
    return `${pathname}${search}`;
  },
  headers: bearerHeaders,
  project(body, target) {
    const issues = issuePage(body, Number(target.searchParams.get('per_page')));
    return issues ? { issues } : null;
  },
};

const notionBot: ProviderProfile = {
  name: 'Notion bot',
  policy: 'notion.bot.get/v1',
  origin: NOTION_ORIGIN,
  path: (operation, meteredUrl) => operation.kind === 'notion.bot.get' && meteredUrl === operation.url ? NOTION_BOT_PATH : null,
  headers: (accessToken) => ({ ...bearerHeaders(accessToken), 'Notion-Version': '2026-03-11' }),
  project(body) {
    if (!body || typeof body !== 'object' || !('object' in body) || body.object !== 'user'
      || !('type' in body) || body.type !== 'bot' || !('id' in body) || typeof body.id !== 'string'
      || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(body.id)) return null;
    return { bot: { id: body.id } };
  },
};

function outcome(admissionId: string, request: BudgetRequest) {
  return {
    admission_id: admissionId,
    state: request.state === 'dispatch_claimed' || request.state === 'indeterminate' ? 'unresolved' : request.state,
    ...(request.outcome?.status !== undefined ? { provider_status: request.outcome.status } : {}),
  };
}

/** The only credential-bearing execution path for an enrolled issue page. */
export function createGitHubIssueGateway(
  config: GitHubIssueGatewayConfig, issuer: string, vault: CredVault, maxResponseBytes: number,
) {
  return createProviderGateway(config, issuer, vault, maxResponseBytes, githubIssues);
}

/** Programmatic opt-in for the current Notion bot's identifier. */
export function createNotionBotGateway(
  config: NotionBotGatewayConfig, issuer: string, vault: CredVault, maxResponseBytes: number,
) {
  return createProviderGateway(config, issuer, vault, maxResponseBytes, notionBot);
}

function createProviderGateway(
  config: GatewayConfig, issuer: string, vault: CredVault, maxResponseBytes: number, profile: ProviderProfile,
) {
  const { mode, maxCallsPerSubject, providerOrigin = profile.origin, ...storage } = config;
  if (mode !== 'dispatch' && mode !== 'observe') throw new Error(`Invalid ${profile.name} gateway mode`);
  if (mode === 'observe' && storage.initialize) throw new Error('Observation requires an existing gateway store');
  if (!Number.isSafeInteger(maxCallsPerSubject) || maxCallsPerSubject < 1) throw new Error(`Invalid ${profile.name} gateway call limit`);
  const origin = new URL(providerOrigin);
  if (providerOrigin !== origin.origin || (providerOrigin !== profile.origin
    && !(origin.protocol === 'http:' && origin.hostname === '127.0.0.1' && origin.port))) {
    throw new Error(`Invalid ${profile.name} gateway provider origin`);
  }
  const store = new DurableBudgetStore({ ...storage, issuer });
  const executor = randomUUID();
  const policyVersion = `${profile.policy}:${digest([providerOrigin])}`;

  function providerDestination(canonicalUrl: string): string {
    const { pathname, search } = new URL(canonicalUrl);
    return `${providerOrigin}${pathname}${search}`;
  }

  async function execute(input: {
    operation: GatewayOperation;
    meteredUrl: string;
    subject: string;
    holder: string;
    delegationId: string;
    credentialHandle: string;
    consentId: string;
    tokenExpiresAt: number;
    /** Renewed cloud bearers share the admission identity and its backing deadline. */
    cloud?: { audience: string; backingExpiresAt: number; bearer: string };
    constraints: readonly DelegationConstraint[];
    // Supplied by the DS and re-run after credential resolution. A refusal has already answered the requester.
    authorize: () => Promise<{ version: string; expired: () => boolean } | null>;
    audit: (stage: Stage, policy: string, status?: number) => void;
  }) {
    const { operation, meteredUrl, subject, holder, authorize, audit } = input;
    const authority = await authorize();
    if (!authority) return null;

    const context: BudgetAuthenticatedContext = {
      issuer, tenant: subject, subject, provider: operation.provider, holder, policyVersion,
      tokenId: digest([input.delegationId, input.credentialHandle, input.consentId, ...(input.cloud ? [input.cloud.audience] : [])]),
      grantId: profile.policy, connectionId: operation.provider, grantEpoch: 0, connectionEpoch: 0,
    };
    const key = digest([subject, holder, operation.admissionId]);
    const prepared = prepareBudgetOperation({ method: operation.method, target: operation.url });
    const existing = store.lookup(context, key, prepared);
    if (operation.lookup || mode === 'observe' || (existing && existing.state !== 'reserved')) {
      if (!existing) throw new BudgetAdmissionError('unknown_request');
      return outcome(operation.admissionId, existing);
    }

    // The gateway owns decryption. A metadata version change between this read
    // and the final DS check means we cannot use the credential we just loaded.
    const credential = await vault.getStored({ provider: operation.provider, userId: subject });
    if (!credential || !/^[A-Za-z0-9._~+\/-]+=*$/.test(credential.accessToken)) throw new BudgetAdmissionError('credential_unavailable');
    const deadline = credential.expiresAt?.getTime() ?? Infinity;
    if (!(deadline > Date.now())) throw new BudgetAdmissionError('credential_unavailable');
    const path = profile.path(operation, meteredUrl);
    if (!path) throw new BudgetAdmissionError('authority_mismatch');
    const target = new URL(path, origin);
    if (target.origin !== providerOrigin || target.username || target.password || target.hash) throw new BudgetAdmissionError('authority_mismatch');
    const headers = profile.headers(credential.accessToken);
    const current = await authorize();
    if (!current) return null;
    if (current.version !== authority.version) throw new BudgetAdmissionError('credential_unavailable');

    audit('authority_checked', policyVersion);
    const connection = { issuer, tenant: subject, subject, provider: operation.provider, connectionId: operation.provider, epoch: 0 };
    store.registerConnection(connection);
    store.registerGrant({ ...connection, grantId: profile.policy, policyVersion, connectionEpoch: 0, maxCalls: maxCallsPerSubject });
    // The DS verifies delegation lineage and its live scopes. This account owns
    // the gateway subject's call allowance, including across token reissuance.
    store.registerToken({ ...context, parentId: null, expiresAt: input.cloud?.backingExpiresAt ?? input.tokenExpiresAt, constraints: [] });
    const reserved = store.reserve(context, key, prepared);
    if (reserved.state !== 'reserved') return outcome(operation.admissionId, reserved);
    audit('admission_ready', policyVersion);
    const authorityExpired = () => !(deadline > Date.now()) || current.expired();
    const claim = store.claim(context, key, prepared, executor, authorityExpired);
    if (!claim.dispatch) return outcome(operation.admissionId, claim.request);
    let upstream: IncomingMessage | undefined;
    try {
      if (authorityExpired()) throw new BudgetAdmissionError('authority_expired');
      upstream = await sendRead(target, headers);
      const status = upstream.statusCode;
      if (status === undefined) throw new Error('Missing provider status');
      audit('provider_response', policyVersion, status);
      if (status >= 500 || (status >= 200 && status < 300 && status !== 200)) throw new Error('Unresolved provider response');
      let disclosure: Record<string, unknown> | null = null;
      if (status === 200) {
        // The IncomingMessage has no text encoding set, so its chunks are bytes.
        const response = new Response(Readable.toWeb(upstream) as ReadableStream<Uint8Array>, {
          status, headers: { 'content-type': upstream.headers['content-type'] ?? '' },
        });
        const observed = await readBoundedBrokerResponse(response,
          [credential.accessToken, credential.refreshToken ?? '', input.cloud?.bearer ?? ''], maxResponseBytes);
        if (!observed) throw new Error('Unreadable provider result');
        const projected = profile.project(observed.payload.body, target);
        if (!projected) throw new Error('Invalid provider result');
        const measurements = { responseBytes: observed.responseBytes, items: countItems(observed.payload.body, true) };
        if (input.constraints.filter((constraint) => meterSide(constraint.key) === 'response')
          .every((constraint) => !exerciseConstraintViolation(constraint, RESPONSE_METERS[constraint.key]!(measurements) ?? undefined))) {
          disclosure = projected;
        }
      }
      if (status === 200 && !disclosure) audit('disclosure_withheld', policyVersion, status);
      const result = store.finalize(claim.dispatch, { reference: key, status });
      return { ...outcome(operation.admissionId, result), ...disclosure, ...(status === 200 && !disclosure ? { withheld: true } : {}) };
    } catch {
      // The irreversible claim already consumes capacity. Losing the socket,
      // audit, or storage after that point never permits another send.
      try { store.markIndeterminate(claim.dispatch); } catch { /* The claim is already durable. */ }
      try { audit('outcome_unknown', policyVersion); } catch { /* The claim remains the recovery evidence. */ }
      return { admission_id: operation.admissionId, state: 'unresolved' as const };
    } finally {
      upstream?.destroy();
    }
  }

  return { dispatchEnabled: mode === 'dispatch', execute, providerDestination, close: () => store.close() };
}
