/**
 * CIBA-derived agent consent (draft-sweeney-wimse-credential-delegation-02
 * Section 8.1; OpenID Connect CIBA Core 1.0, poll mode).
 *
 * The agent side is CIBA on every deployment: the agent asks at
 * `/bc-authorize`, receives an `auth_req_id`, and polls the token endpoint
 * with `grant_type=urn:openid:params:grant-type:ciba` until the request is
 * approved, denied or expires. Who approves comes from the Permission (the
 * subject, an admin, or both); how the subject is asked is pluggable: the
 * built-in signed-link page announced by webhook, or an external OpenID
 * Provider's own CIBA endpoint. Requests are held in this process.
 */
import crypto from 'crypto';
import { createRemoteJWKSet, customFetch, jwtVerify } from 'jose';
import type { DelegationGrant, PermissionApprover } from '@credninja/vault';

export const CIBA_GRANT_TYPE = 'urn:openid:params:grant-type:ciba';
/** How long an approval request waits for a decision. */
export const DEFAULT_CIBA_EXPIRES_SECONDS = 300;
/** The minimum seconds between token polls (CIBA Section 7.3 `interval`). */
export const DEFAULT_CIBA_INTERVAL_SECONDS = 5;
/** The most live requests held at once, so a flood of asks cannot grow memory without bound. */
export const DEFAULT_MAX_APPROVAL_REQUESTS = 10_000;
/** The most live requests one agent may hold, across subjects. */
export const DEFAULT_MAX_APPROVAL_REQUESTS_PER_AGENT = 20;
/** The most live requests waiting on one subject, across agents. */
export const DEFAULT_MAX_APPROVAL_REQUESTS_PER_SUBJECT = 50;
/** The most live requests one agent may hold for one subject: its share of that subject's quota. */
export const DEFAULT_MAX_APPROVAL_REQUESTS_PER_PAIR = 5;

/** Thrown by ApprovalStore.create when a cap is reached. */
export class ApprovalCapacityError extends Error {
  constructor() {
    super('Too many approval requests are pending');
    this.name = 'ApprovalCapacityError';
  }
}
/** How long a finished request is kept for the agent's last poll. */
const FINISHED_RETENTION_MS = 60_000;

export type ApprovalStatus = 'pending' | 'approved' | 'denied' | 'expired' | 'redeemed';

export interface ApprovalRequest {
  authReqId: string;
  subject: string;
  agentDid: string;
  /** RFC 7638 thumbprint of the agent key the request is bound to. */
  jkt: string;
  service: string;
  /** The subject Permission rows that authorized this request. */
  permissionIds?: string[];
  appClientId: string;
  scopes: string[];
  /** Validated `authorization_details`, when the agent asked for them. */
  capabilities?: unknown[];
  /** GitHub provider reach when the request was presented for approval. */
  githubIssueReach?: DelegationGrant['githubIssueReach'];
  constraints: unknown[];
  bindingMessage?: string;
  approver: PermissionApprover;
  createdAt: number;
  expiresAt: number;
  intervalSeconds: number;
  lastPolledAt: number | null;
  status: ApprovalStatus;
  /** Who has approved so far, by role. */
  approvals: { subject?: string; admin?: string };
  deniedBy?: string;
  /** When the request was denied or redeemed. */
  finishedAt?: number;
}

export type PollResult =
  | { ok: true; request: ApprovalRequest }
  | { ok: false; error: 'authorization_pending' | 'slow_down' | 'access_denied' | 'expired_token' | 'invalid_grant'; description: string };

/** Approvals held by this process, keyed by `auth_req_id`. */
export class ApprovalStore {
  private readonly requests = new Map<string, ApprovalRequest>();
  private readonly linkKey: Buffer;

  private readonly caps: { total: number; perAgent: number; perSubject: number; perPair: number };

  constructor(linkKey: Buffer = crypto.randomBytes(32), opts: {
    maxRequests?: number;
    maxPerAgent?: number;
    maxPerSubject?: number;
    maxPerPair?: number;
  } = {}) {
    this.linkKey = linkKey;
    this.caps = {
      total: opts.maxRequests ?? DEFAULT_MAX_APPROVAL_REQUESTS,
      perAgent: opts.maxPerAgent ?? DEFAULT_MAX_APPROVAL_REQUESTS_PER_AGENT,
      perSubject: opts.maxPerSubject ?? DEFAULT_MAX_APPROVAL_REQUESTS_PER_SUBJECT,
      perPair: opts.maxPerPair ?? DEFAULT_MAX_APPROVAL_REQUESTS_PER_PAIR,
    };
  }

  /**
   * Whether another request by this agent for this subject can be held
   * now. Only live requests (undecided, or approved and not yet redeemed)
   * count: overall, per agent, per subject, and per agent for one subject,
   * so no single agent can use up a subject's quota.
   */
  hasCapacity(party: { agentDid: string; subject: string }, now = Date.now()): boolean {
    this.sweep(now);
    let live = 0;
    let byAgent = 0;
    let bySubject = 0;
    let byPair = 0;
    for (const request of this.requests.values()) {
      const status = this.get(request.authReqId, now)?.status;
      if (status !== 'pending' && status !== 'approved') continue;
      live += 1;
      const sameAgent = request.agentDid === party.agentDid;
      const sameSubject = request.subject === party.subject;
      if (sameAgent) byAgent += 1;
      if (sameSubject) bySubject += 1;
      if (sameAgent && sameSubject) byPair += 1;
    }
    return live < this.caps.total && byAgent < this.caps.perAgent
      && bySubject < this.caps.perSubject && byPair < this.caps.perPair;
  }

  create(input: Omit<ApprovalRequest, 'authReqId' | 'createdAt' | 'expiresAt' | 'intervalSeconds' | 'lastPolledAt' | 'status' | 'approvals' | 'deniedBy' | 'finishedAt'>, opts: {
    expiresInSeconds?: number;
    intervalSeconds?: number;
    now?: number;
  } = {}): ApprovalRequest {
    const now = opts.now ?? Date.now();
    if (!this.hasCapacity({ agentDid: input.agentDid, subject: input.subject }, now)) throw new ApprovalCapacityError();
    const request: ApprovalRequest = {
      ...input,
      authReqId: `ar_${crypto.randomBytes(24).toString('base64url')}`,
      createdAt: now,
      expiresAt: now + (opts.expiresInSeconds ?? DEFAULT_CIBA_EXPIRES_SECONDS) * 1000,
      intervalSeconds: opts.intervalSeconds ?? DEFAULT_CIBA_INTERVAL_SECONDS,
      lastPolledAt: null,
      status: 'pending',
      approvals: {},
    };
    this.requests.set(request.authReqId, request);
    return request;
  }

  get(authReqId: string, now = Date.now()): ApprovalRequest | null {
    const request = this.requests.get(authReqId);
    if (!request) return null;
    if ((request.status === 'pending' || request.status === 'approved') && now >= request.expiresAt) request.status = 'expired';
    return request;
  }

  pending(now = Date.now()): ApprovalRequest[] {
    return [...this.requests.values()].filter((r) => this.get(r.authReqId, now)?.status === 'pending');
  }

  /**
   * Record one approver's decision. A denial by either role ends the
   * request; it is approved once every role its approver setting names
   * has approved. A required audit can throw from beforeDecision while
   * the request still holds its previous decisions.
   */
  decide(
    authReqId: string, role: 'subject' | 'admin', decision: 'approve' | 'deny', by: string,
    now = Date.now(), beforeDecision?: (request: ApprovalRequest) => void,
  ): ApprovalRequest | null {
    const request = this.get(authReqId, now);
    if (!request || request.status !== 'pending') return null;
    if (role === 'admin' && request.approver === 'subject') return null;
    if (role === 'subject' && request.approver === 'admin') return null;
    beforeDecision?.(request);
    if (decision === 'deny') {
      request.status = 'denied';
      request.deniedBy = by;
      request.finishedAt = now;
      return request;
    }
    request.approvals[role] = by;
    const needed: Array<'subject' | 'admin'> = request.approver === 'both' ? ['subject', 'admin'] : [request.approver];
    if (needed.every((r) => request.approvals[r] !== undefined)) request.status = 'approved';
    return request;
  }

  /**
   * End every undecided or unredeemed request matching the filter, as a
   * consent revocation does (Section 8.3): an approval given before the
   * security event is not redeemable after it. Returns the ids ended.
   */
  cancel(filter: { subject?: string; agentDid?: string; service?: string }, by: string, now = Date.now()): string[] {
    const ended: string[] = [];
    for (const request of this.requests.values()) {
      const status = this.get(request.authReqId, now)?.status;
      if (status !== 'pending' && status !== 'approved') continue;
      if (filter.subject !== undefined && request.subject !== filter.subject) continue;
      if (filter.agentDid !== undefined && request.agentDid !== filter.agentDid) continue;
      if (filter.service !== undefined && request.service !== filter.service) continue;
      request.status = 'denied';
      request.deniedBy = by;
      request.finishedAt = now;
      ended.push(request.authReqId);
    }
    return ended;
  }

  /**
   * One token poll by the agent holding `jkt`. Approved requests are
   * redeemed once; polling faster than the interval is slowed (CIBA
   * Section 11).
   */
  poll(authReqId: string, jkt: string, now = Date.now()): PollResult {
    const request = this.get(authReqId, now);
    if (!request || request.jkt !== jkt) return { ok: false, error: 'invalid_grant', description: 'Unknown auth_req_id, or not this agent\'s' };
    if (request.status === 'expired') return { ok: false, error: 'expired_token', description: 'The approval request expired' };
    if (request.status === 'denied') return { ok: false, error: 'access_denied', description: 'The approval request was denied' };
    if (request.status === 'redeemed') return { ok: false, error: 'invalid_grant', description: 'The approval was already redeemed' };
    if (request.status === 'pending') {
      const tooSoon = request.lastPolledAt !== null && now - request.lastPolledAt < request.intervalSeconds * 1000;
      request.lastPolledAt = now;
      if (tooSoon) {
        request.intervalSeconds += 5;
        return { ok: false, error: 'slow_down', description: `Poll at most every ${request.intervalSeconds} seconds` };
      }
      return { ok: false, error: 'authorization_pending', description: 'Waiting for approval' };
    }
    request.status = 'redeemed';
    request.finishedAt = now;
    return { ok: true, request };
  }

  /** The signature on a subject approval link for this request. */
  linkSignature(authReqId: string): string {
    return crypto.createHmac('sha256', this.linkKey).update(`cred:ciba-link:v1:${authReqId}`).digest('base64url');
  }

  verifyLink(authReqId: string, signature: unknown): boolean {
    if (typeof signature !== 'string') return false;
    const expected = Buffer.from(this.linkSignature(authReqId));
    const given = Buffer.from(signature);
    return given.length === expected.length && crypto.timingSafeEqual(given, expected);
  }

  private sweep(now: number): void {
    for (const [id, request] of this.requests) {
      const status = this.get(id, now)?.status;
      if (status === 'pending' || status === 'approved') continue;
      if (now - Math.min(request.expiresAt, request.finishedAt ?? request.expiresAt) > FINISHED_RETENTION_MS) this.requests.delete(id);
    }
  }
}

/** How long one call to an external provider may take. */
const PROVIDER_TIMEOUT_MS = 10_000;
const ID_TOKEN_IAT_SKEW_SECONDS = 30;

export type CibaSigningAlgorithm = 'RS256' | 'PS256' | 'ES256';

/** An external OpenID Provider's CIBA endpoints, used to ask the subject. */
export interface ExternalCibaProvider {
  backchannelAuthenticationEndpoint: string;
  tokenEndpoint: string;
  clientId: string;
  clientSecret: string;
  issuer: string;
  jwksUri: string;
  idTokenSigningAlg?: CibaSigningAlgorithm;
}

export function isCibaSigningAlgorithm(value: unknown): value is CibaSigningAlgorithm {
  return value === 'RS256' || value === 'PS256' || value === 'ES256';
}

function providerUrl(value: string, field: string): URL {
  const url = URL.parse(value);
  const loopback = url && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (!url || (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))
    || url.username || url.password || url.hash) {
    throw new Error(`External CIBA ${field} must be an HTTPS URL (HTTP is allowed on loopback)`);
  }
  return url;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Ask the subject through the configured OpenID Provider in CIBA poll mode.
 * Share the provider's JWKS cache across approvals.
 */
export function createExternalCibaClient(
  provider: ExternalCibaProvider,
  opts: { fetchImpl?: typeof fetch; sleep?: (ms: number) => Promise<void> } = {},
) {
  const backchannel = providerUrl(provider.backchannelAuthenticationEndpoint, 'backchannelAuthenticationEndpoint');
  const tokenEndpoint = providerUrl(provider.tokenEndpoint, 'tokenEndpoint');
  const issuer = provider.issuer;
  if (providerUrl(issuer, 'issuer').search) throw new Error('External CIBA issuer cannot contain a query');
  const audience = provider.clientId;
  if (!audience || !provider.clientSecret) throw new Error('External CIBA client credentials are required');
  const algorithm = provider.idTokenSigningAlg ?? 'RS256';
  if (!isCibaSigningAlgorithm(algorithm)) throw new Error('Invalid external CIBA ID token signing algorithm');
  const keys = createRemoteJWKSet(providerUrl(provider.jwksUri, 'jwksUri'), {
    timeoutDuration: PROVIDER_TIMEOUT_MS,
    ...(opts.fetchImpl ? { [customFetch]: opts.fetchImpl } : {}),
  });
  const doFetch = opts.fetchImpl ?? fetch;
  const sleep = opts.sleep ?? ((ms: number) => new Promise((resolve) => setTimeout(resolve, ms)));
  const auth = `Basic ${Buffer.from(`${encodeURIComponent(audience)}:${encodeURIComponent(provider.clientSecret)}`).toString('base64')}`;
  const post = (url: URL, fields: Record<string, string>) => doFetch(url, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(PROVIDER_TIMEOUT_MS),
    headers: { Authorization: auth, 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(fields),
  });

  return async function askExternalProvider(
    request: Pick<ApprovalRequest, 'subject' | 'bindingMessage' | 'createdAt' | 'expiresAt'>,
  ): Promise<'approve' | 'deny' | 'expired'> {
    const started = await post(backchannel, {
      scope: 'openid',
      login_hint: request.subject,
      ...(request.bindingMessage ? { binding_message: request.bindingMessage } : {}),
    });
    if (!started.ok) return 'deny';
    const acknowledgment: unknown = await started.json();
    if (!isRecord(acknowledgment) || typeof acknowledgment.auth_req_id !== 'string' || !acknowledgment.auth_req_id) return 'deny';
    const { auth_req_id: authReqId, interval } = acknowledgment;
    let wait = typeof interval === 'number' && Number.isSafeInteger(interval) && interval > 0
      ? interval : DEFAULT_CIBA_INTERVAL_SECONDS;
    while (Date.now() + wait * 1000 < request.expiresAt) {
      await sleep(wait * 1000);
      if (Date.now() >= request.expiresAt) return 'expired';
      const polled = await post(tokenEndpoint, { grant_type: CIBA_GRANT_TYPE, auth_req_id: authReqId });
      const reply: unknown = await polled.json().catch(() => null);
      if (polled.ok) {
        if (!isRecord(reply) || typeof reply.id_token !== 'string' || reply.id_token.length > 16_384) {
          throw new Error('External CIBA ID token is missing or invalid');
        }
        const { payload } = await jwtVerify(reply.id_token, keys, {
          algorithms: [algorithm],
          issuer,
          audience,
          subject: request.subject,
          requiredClaims: ['iat', 'exp'],
        });
        const aud = Array.isArray(payload.aud) && payload.aud.length === 1 ? payload.aud[0] : payload.aud;
        const now = Math.floor(Date.now() / 1000);
        const oldestIssuedAt = Math.floor(request.createdAt / 1000) - ID_TOKEN_IAT_SKEW_SECONDS;
        if (aud !== audience || (payload.azp !== undefined && payload.azp !== audience)
          || typeof payload.iat !== 'number' || !Number.isSafeInteger(payload.iat)
          || payload.iat < oldestIssuedAt || payload.iat > now + ID_TOKEN_IAT_SKEW_SECONDS
          || typeof payload.exp !== 'number' || !Number.isSafeInteger(payload.exp) || payload.exp <= payload.iat) {
          throw new Error('External CIBA ID token claims are invalid');
        }
        return Date.now() < request.expiresAt ? 'approve' : 'expired';
      }
      const error = isRecord(reply) ? reply.error : undefined;
      if (error === 'authorization_pending') continue;
      if (error === 'slow_down') { wait += 5; continue; }
      return error === 'expired_token' ? 'expired' : 'deny';
    }
    return 'expired';
  };
}
