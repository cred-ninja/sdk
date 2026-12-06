import { createHash, randomUUID } from 'node:crypto';
import { request as httpRequest, type IncomingMessage } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { Readable } from 'node:stream';
import { exerciseConstraintViolation, type DelegationConstraint } from '@credninja/attenuation';
import {
  BudgetAdmissionError, DurableBudgetStore, prepareBudgetOperation,
  type BudgetAuthenticatedContext, type BudgetRequest, type CredVault, type DurableBudgetStoreOptions,
} from '@credninja/vault';
import { GITHUB_ORIGIN, githubIssuePageUrl, type GitHubIssuePage } from './capabilities.js';
import { readBoundedBrokerResponse } from './broker-response.js';
import { RESPONSE_METERS, countItems, meterSide } from './metering.js';

const POLICY = 'github.issues.list/v1';
const digest = (parts: readonly string[]) => createHash('sha256').update(JSON.stringify(parts)).digest('hex');

export type GitHubIssueGatewayConfig = Omit<DurableBudgetStoreOptions, 'issuer'> & {
  mode: 'dispatch' | 'observe';
  maxCallsPerSubject: number;
  /** Programmatic local fixture endpoint. CLI deployments always use the GitHub origin. */
  providerOrigin?: string;
};

type Stage = 'authority_checked' | 'admission_ready' | 'provider_response' | 'disclosure_withheld' | 'outcome_unknown';
type Issue = { number: number; state: 'open' | 'closed' };

function sendIssuePage(target: URL, headers: Record<string, string>): Promise<IncomingMessage> {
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
  const { mode, maxCallsPerSubject, providerOrigin = GITHUB_ORIGIN, ...storage } = config;
  if (mode !== 'dispatch' && mode !== 'observe') throw new Error('Invalid GitHub issue gateway mode');
  if (mode === 'observe' && storage.initialize) throw new Error('Observation requires an existing gateway store');
  if (!Number.isSafeInteger(maxCallsPerSubject) || maxCallsPerSubject < 1) throw new Error('Invalid GitHub issue gateway call limit');
  const origin = new URL(providerOrigin);
  if (providerOrigin !== origin.origin || (providerOrigin !== GITHUB_ORIGIN
    && !(origin.protocol === 'http:' && origin.hostname === '127.0.0.1' && origin.port))) {
    throw new Error('Invalid GitHub issue gateway provider origin');
  }
  const store = new DurableBudgetStore({ ...storage, issuer });
  const executor = randomUUID();
  const policyVersion = `${POLICY}:${digest([providerOrigin])}`;

  function providerDestination(canonicalUrl: string): string {
    const { pathname, search } = new URL(canonicalUrl);
    return `${providerOrigin}${pathname}${search}`;
  }

  async function execute(input: {
    operation: GitHubIssuePage;
    perPage: number;
    subject: string;
    holder: string;
    delegationId: string;
    credentialHandle: string;
    consentId: string;
    tokenExpiresAt: number;
    constraints: readonly DelegationConstraint[];
    // Supplied by the DS and re-run after credential resolution. A refusal has already answered the requester.
    authorize: () => Promise<{ version: string; expired: () => boolean } | null>;
    audit: (stage: Stage, policy: string, status?: number) => void;
  }) {
    const { operation, perPage, subject, holder, authorize, audit } = input;
    const authority = await authorize();
    if (!authority) return null;

    const context: BudgetAuthenticatedContext = {
      issuer, tenant: subject, subject, provider: operation.provider, holder, policyVersion,
      tokenId: digest([input.delegationId, input.credentialHandle, input.consentId]),
      grantId: POLICY, connectionId: operation.provider, grantEpoch: 0, connectionEpoch: 0,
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
    const target = new URL(providerDestination(githubIssuePageUrl({ ...operation, perPage })));
    const headers = { Authorization: `Bearer ${credential.accessToken}`, Accept: 'application/json', 'User-Agent': 'Cred-Server/1.0' };
    const current = await authorize();
    if (!current) return null;
    if (current.version !== authority.version) throw new BudgetAdmissionError('credential_unavailable');

    audit('authority_checked', policyVersion);
    const connection = { issuer, tenant: subject, subject, provider: operation.provider, connectionId: operation.provider, epoch: 0 };
    store.registerConnection(connection);
    store.registerGrant({ ...connection, grantId: POLICY, policyVersion, connectionEpoch: 0, maxCalls: maxCallsPerSubject });
    // The DS verifies delegation lineage and its live scopes. This account owns
    // the gateway subject's call allowance, including across token reissuance.
    store.registerToken({ ...context, parentId: null, expiresAt: input.tokenExpiresAt, constraints: [] });
    const reserved = store.reserve(context, key, prepared);
    if (reserved.state !== 'reserved') return outcome(operation.admissionId, reserved);
    audit('admission_ready', policyVersion);
    const authorityExpired = () => !(deadline > Date.now()) || current.expired();
    if (authorityExpired()) {
      store.cancel(context, key, prepared);
      throw new BudgetAdmissionError('authority_expired');
    }

    const claim = store.claim(context, key, prepared, executor, authorityExpired);
    if (!claim.dispatch) return outcome(operation.admissionId, claim.request);
    let upstream: IncomingMessage | undefined;
    try {
      if (authorityExpired()) throw new BudgetAdmissionError('authority_expired');
      upstream = await sendIssuePage(target, headers);
      const status = upstream.statusCode;
      if (status === undefined) throw new Error('Missing provider status');
      audit('provider_response', policyVersion, status);
      if (status >= 500 || (status >= 200 && status < 300 && status !== 200)) throw new Error('Unresolved provider response');
      let issues: Issue[] | null = null;
      if (status === 200) {
        // The IncomingMessage has no text encoding set, so its chunks are bytes.
        const response = new Response(Readable.toWeb(upstream) as ReadableStream<Uint8Array>, {
          status, headers: { 'content-type': upstream.headers['content-type'] ?? '' },
        });
        const observed = await readBoundedBrokerResponse(response, [credential.accessToken, credential.refreshToken ?? ''], maxResponseBytes);
        if (!observed) throw new Error('Unreadable provider result');
        const page = issuePage(observed.payload.body, perPage);
        if (!page) throw new Error('Invalid provider result');
        const measurements = { responseBytes: observed.responseBytes, items: countItems(observed.payload.body, true) };
        if (input.constraints.filter((constraint) => meterSide(constraint.key) === 'response')
          .every((constraint) => !exerciseConstraintViolation(constraint, RESPONSE_METERS[constraint.key]!(measurements) ?? undefined))) {
          issues = page;
        }
      }
      if (status === 200 && !issues) audit('disclosure_withheld', policyVersion, status);
      const result = store.finalize(claim.dispatch, { reference: key, status });
      return { ...outcome(operation.admissionId, result), ...(issues ? { issues } : {}), ...(status === 200 && !issues ? { withheld: true } : {}) };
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
