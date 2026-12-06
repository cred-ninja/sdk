/**
 * Cred SDK — Type definitions
 */
import type { CredDelegationDetail } from '@credninja/attenuation';

export interface CredCloudConfig {
  /** Agent token issued by Cred (starts with cred_at_) */
  agentToken: string;
  /** Your Cred server URL (e.g. https://cred.example.com or http://localhost:3456) */
  baseUrl: string;
  /** Optional Web Bot Auth signing for requests sent to the Cred server. */
  webBotAuth?: {
    privateKeyHex: string;
    signatureAgent: string;
    ttlSeconds: number;
  };
  mode?: never;
}

/**
 * Cloud mode authenticated by an identity Cred verifies but does not issue
 * (a WIMSE workload's WIT and WPT, or a Tailscale node plus the agent's DPoP
 * proof), instead of an agent token. The server must map that identity to an
 * agent (`externalIdentity` in the server config).
 */
export interface CredExternalIdentityCloudConfig {
  /** Your Cred server URL. */
  baseUrl: string;
  /**
   * Headers that authenticate one request, e.g. `Workload-Identity-Token` and
   * `Authorization: WPT ...`. Called for every request with its method and
   * absolute URL without the query. Headers the SDK sets for a specific call
   * (such as a DPoP proof) take precedence.
   */
  authenticateRequest?: (request: { method: string; url: string }) => Record<string, string> | Promise<Record<string, string>>;
  /**
   * Called last, with the final headers and the exact body bytes the SDK is
   * about to send, so an HTTP message signature (draft-ietf-wimse-http-
   * signature-08) can cover them, including the SDK's own
   * `Authorization: DPoP <Delegation Token>` on brokered calls. Returns headers
   * to add. `createWimseHttpSigner` builds one. Set this, `authenticateRequest`,
   * or both; it cannot be combined with `webBotAuth`.
   */
  signRequest?: (request: { method: string; url: string; headers: Record<string, string>; body?: string }) => Record<string, string> | Promise<Record<string, string>>;
  webBotAuth?: CredCloudConfig['webBotAuth'];
  agentToken?: never;
  mode?: never;
}

export interface CredLocalVaultConfig {
  /** Passphrase for AES-256-GCM vault encryption */
  passphrase: string;
  /** Path to the vault file (e.g. './cred-vault.db') */
  path: string;
  /** Storage backend: 'sqlite' or 'file'. Defaults to 'file'. */
  storage?: 'sqlite' | 'file';
}

export interface CredProviderConfig {
  clientId: string;
  clientSecret: string;
}

export interface CredLocalConfig {
  mode: 'local';
  vault: CredLocalVaultConfig;
  providers: Record<string, CredProviderConfig>;
  /** Require the configured local vault backend to persist audit events. */
  requireAudit?: boolean;
  /** Require the grantor's exact subject Permission for sub-delegation in a SQLite vault. */
  requireSubjectScopedPermissions?: boolean;
  /**
   * Delegation receipt TTL, in seconds. Controls the `exp` claim minted onto
   * new local receipts, and the age at which legacy receipts (no `exp`
   * claim) are treated as expired. Defaults to 3600 (1 hour) when unset.
   */
  receiptTtlSeconds?: number;
  /** Delegation receipt audience (`aud` claim). Omitted when unset. */
  receiptAudience?: string;
}

/**
 * Backwards-compatible: existing `{ agentToken }` usage still works.
 * New local mode: `{ mode: 'local', vault: {...}, providers: {...} }`.
 */
export type CredConfig = CredCloudConfig | CredExternalIdentityCloudConfig | CredLocalConfig;

export interface DelegationResult {
  accessToken: string;
  tokenType: string;
  /** Seconds until token expires. Always set — defaults to 900 (15 min). */
  expiresIn: number;
  /** Absolute expiry timestamp. Always set. */
  expiresAt: Date;
  service: string;
  scopes: string[];
  /**
   * Local mode: no request, Permission or ceiling narrowed this delegation, so it
   * is everything the stored connection holds. An empty `scopes` means the whole
   * connection only when this is set.
   */
  unnarrowed?: boolean;
  delegationId: string;
  /** JWS-signed delegation receipt from Cred (if agent provided agentDid) */
  receipt?: string;
}

export interface DelegationHandleResult {
  tokenType: 'DPoP';
  /**
   * The Delegation Token: a JWT bound to the agent's key (RFC 9449). Pass
   * it to use() with the same agent identity; it is useless without the key.
   */
  token: string;
  /** RFC 7638 thumbprint of the key the token is bound to. */
  jkt: string;
  /** Seconds until the token expires. */
  expiresIn: number;
  /** Absolute expiry timestamp. Always set. */
  expiresAt: Date;
  service: string;
  userId: string;
  scopes: string[];
  delegationId: string;
  /** JWS-signed delegation receipt from Cred (if agent provided agentDid) */
  receipt?: string;
}

export interface BrokeredUseParams {
  /** The Delegation Token from delegateHandle(), subDelegateHandle() or redeemDelegationGrant(). */
  token: string;
  url: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: Record<string, unknown>;
  extraHeaders?: Record<string, string>;
  /**
   * The identity of the agent the token was issued to. The client signs a
   * DPoP proof (RFC 9449) with its key, naming the token and this exact
   * request; the server refuses the call without it.
   */
  agentIdentity: DpopSigningIdentity;
}

/** The part of an agent identity that signs DPoP proofs. */
export interface DpopSigningIdentity {
  did: string;
  privateKey: Uint8Array;
}

export interface BrokeredUseResult {
  status: number;
  ok: boolean;
  contentType: string;
  body: unknown;
  truncated?: boolean;
  truncatedAt?: number;
}

export interface GitHubIssuePageParams {
  token: string;
  agentIdentity: DpopSigningIdentity;
  owner: string;
  repo: string;
  page: number;
  perPage: number;
  admissionId: string;
  /** Query a previous admission without dispatching. */
  lookup?: boolean;
}

export type GitHubIssuePageResult = { admission_id: string } & (
  | { state: 'reserved' | 'unresolved' | 'cancelled' }
  | { state: 'finalized'; provider_status: number; issues?: { number: number; state: 'open' | 'closed' }[]; withheld?: true }
);

export interface NotionBotParams extends Pick<BrokeredUseParams, 'token' | 'agentIdentity'> {
  /** The trusted Cred server URL. */
  baseUrl: string;
  admissionId: string;
  /** Query a previous admission without dispatching. */
  lookup?: boolean;
}

export type NotionBotResult = { admission_id: string } & (
  | { state: 'reserved' | 'unresolved' | 'cancelled' }
  | { state: 'finalized'; provider_status: number; bot?: { id: string }; withheld?: true }
);

export interface Connection {
  slug: string;
  scopesGranted: string[];
  consentedAt: string | null;
  appClientId: string | null;
}

export interface ProviderInfo {
  slug: string;
  /** Default OAuth scopes configured for this provider, if any. */
  defaultScopes: string[];
}

export interface DelegateParams {
  service: string;
  userId: string;
  /**
   * Your Cred app's client ID. Required for cloud mode.
   * Ignored in local mode (provider credentials are set in the constructor).
   */
  appClientId?: string;
  scopes?: string[];
  /** Agent's DID (did:key:...). If provided, Cred returns a signed receipt. */
  agentDid?: string;
  /**
   * The agent's cloud signing identity. `delegateHandle()` requires it and
   * every `use()` of the resulting handle needs the same key. Cloud
   * `delegate()` also accepts it when requesting a raw token as a did:key.
   * Both send a DPoP proof and an endpoint-specific RFC 7523 assertion.
   */
  agentIdentity?: DpopSigningIdentity;
  /** Optional trusted claims embedded into a local delegation receipt. */
  receiptClaims?: string[];
  /** Wire constraint objects. Unknown types cannot authorize raw-token issuance. */
  constraints?: unknown[];
  /**
   * RFC 9396 capabilities for a Delegation Token, type `cred_delegation`:
   * operations are granted scopes or catalogue operations (such as
   * `github.issues.create`), and resources narrow them (such as
   * `repo:owner/name`). `expires` limits this capability to a UTC deadline.
   * Default: the granted scopes.
   */
  authorizationDetails?: CredDelegationDetail[];
}

export interface TofuDelegateParams {
  /** Ed25519 fingerprint (SHA-256 hex of public key) from registration */
  fingerprint: string;
  /** Raw 32-byte Ed25519 private key */
  privateKeyBytes: Uint8Array;
  /** Service slug (e.g. 'google', 'github') */
  service: string;
  /** User ID on whose behalf the agent is delegating */
  userId: string;
  /** App client ID. Defaults to 'local'. */
  appClientId?: string;
  /** Requested scopes. Empty = all consented scopes. */
  scopes?: string[];
  /** Constraint wire objects, forwarded to the issuing server unchanged. */
  constraints?: unknown[];
}

export interface GetConsentUrlParams {
  service: string;
  userId: string;
  appClientId: string;
  scopes: string[];
  redirectUri: string;
}

export interface RevokeParams {
  service: string;
  userId: string;
  appClientId?: string;
}

/** A local-mode exercise of a cached token, checked and audited before the call. */
/** A local-mode cred_use call refused before it left the process. */
export interface LocalRefusalParams {
  service: string;
  userId: string;
  agentId?: string;
  error: string;
  metadata?: Record<string, unknown>;
}

export interface LocalUseParams {
  service: string;
  userId: string;
  /**
   * The cached access token about to be used. When given, the current vault
   * entry must still hold this token, so a cached token from a connection
   * that was revoked and reconnected is refused.
   */
  accessToken?: string;
  /** Agent making the call, for the audit trail. */
  agentId?: string;
  /** The URL about to be called. Salesforce: it must be the connection's stored instance. */
  targetUrl?: string;
  /** Added to the audit event, such as a marker that a deprecated opt-out applied. */
  auditMetadata?: Record<string, unknown>;
  /** Constraints carried by the cached delegation being exercised. */
  constraints?: unknown[];
}

export interface AuditEntry {
  id: string;
  action: string;
  service: string;
  userId: string;
  /** Who acted: an agent's DID where one is known. */
  actor?: { type: string; id: string; fingerprint?: string };
  timestamp: string;
  /** `details` holds the event's own fields, such as `delegationId` and `route`. */
  metadata?: Record<string, unknown>;
}

export interface AuditParams {
  userId: string;
  appClientId?: string;
  service?: string;
  limit?: number;
}

/**
 * Structurally identical to @credninja/vault's own `PermissionRateLimit` —
 * intentionally duplicated, not imported, following this file's existing
 * pattern of never type-importing from @credninja/vault (see the local
 * structural interface `cred.ts` already uses in place of `CredVault` for
 * the same reason). `@credninja/vault` is an optional peer dependency of
 * this package; a real `import type` from it here would force every SDK
 * consumer's type-check to resolve vault even if they never install it. If
 * the vault-side shape changes, update this one to match by hand.
 */
export interface PermissionRateLimit {
  maxRequests: number;
  windowMs: number;
}

/**
 * A Permission record — the mechanism that enforces an agent's scope
 * ceiling, rate limit, TTL override, and delegation depth for a given
 * connection. Managed exclusively through the server's admin-authenticated
 * `/admin/permissions*` routes; not available in local mode.
 */
export interface PermissionRecord {
  id: string;
  agentId: string;
  connectionId: string;
  readonly subject?: string;
  allowedScopes: string[];
  rateLimit?: PermissionRateLimit;
  ttlOverride?: number;
  requiresApproval: boolean;
  delegatable: boolean;
  maxDelegationDepth: number;
  createdAt: string;
  updatedAt: string;
  expiresAt?: string | null;
  createdBy: string;
}

export interface CreatePermissionParams {
  agentId: string;
  connectionId: string;
  /** Exact subject for an ordinary server Permission. */
  subject?: string;
  allowedScopes: string[];
  rateLimit?: PermissionRateLimit;
  ttlOverride?: number;
  requiresApproval?: boolean;
  delegatable?: boolean;
  maxDelegationDepth?: number;
  expiresAt?: string;
  /** Defaults to 'admin' server-side when omitted. */
  createdBy?: string;
}

/**
 * Partial update to an existing Permission. Structurally cannot carry
 * `agentId`/`connectionId` — those are immutable once a permission is
 * created. Only fields actually present are applied.
 */
export interface UpdatePermissionParams {
  allowedScopes?: string[];
  rateLimit?: PermissionRateLimit | null;
  ttlOverride?: number | null;
  requiresApproval?: boolean;
  delegatable?: boolean;
  maxDelegationDepth?: number;
  expiresAt?: string | null;
}

export interface WebBotAuthIdentity {
  agentId: string;
  fingerprint: string;
  keyId: string;
  previousFingerprint?: string | null;
  previousKeyId?: string | null;
  rotationGraceExpiresAt?: string | null;
  status: 'active' | 'unclaimed' | 'revoked';
  initialScopes: string[];
  metadata: Record<string, unknown>;
  signatureAgent: string;
  createdAt: string;
  updatedAt: string;
  claimedAt: string | null;
  revokedAt: string | null;
}

export interface WebBotAuthDirectoryKey {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
  kid: string;
  alg: 'EdDSA';
  use: 'sig';
}

export interface WebBotAuthDirectory {
  keys: WebBotAuthDirectoryKey[];
}

export interface RegisterWebBotAuthKeyParams {
  /** Raw 32-byte Ed25519 public key or a base64-encoded public key string. */
  publicKey: Uint8Array | string;
  initialScopes?: string[];
  metadata?: Record<string, unknown>;
}

export interface RotateWebBotAuthKeyParams {
  agentId: string;
  /** Raw 32-byte Ed25519 public key or a base64-encoded public key string. */
  publicKey: Uint8Array | string;
  gracePeriodHours?: number;
}

export interface RotatedWebBotAuthIdentity extends WebBotAuthIdentity {
  previousFingerprint: string;
  previousKeyId?: string | null;
  graceExpiresAt: string;
}

export interface DelegationChainLink {
  delegatorDid: string;
  delegateeDid: string;
  service: string;
  scopesGranted: string[];
  delegationId: string;
  issuedAt: number;
}

export interface SubDelegateParams extends Omit<DelegateParams, 'agentDid'> {
  /** Signed parent receipt proving the delegator's granted authority. */
  parentReceipt: string;
  /** DID of the child agent receiving the attenuated delegation. */
  agentDid: string;
  /**
   * For cloud sub-delegation, supply the identity named by the parent
   * receipt. The SDK uses it to sign the `actor_token` the server requires.
   */
  delegatorIdentity?: Pick<import('./identity.js').AgentIdentity, 'did' | 'privateKey'>;
}

export interface SubDelegationResult extends DelegationResult {
  chainDepth: number;
  parentDelegationId: string;
}

export interface SubDelegationHandleResult extends DelegationHandleResult {
  chainDepth: number;
  parentDelegationId: string;
}

/**
 * Step 1 of the two-step Sub-Delegation Exchange: a single-use grant the
 * receiving agent redeems for its own token with redeemDelegationGrant().
 */
export interface DelegationGrantResult {
  delegationGrant: string;
  delegationId: string;
  agentDid: string;
  expiresIn: number;
  chainDepth: number;
  parentDelegationId: string;
  scopes: string[];
}

export interface RegisterAgentParams {
  name: string;
  fingerprint: string;
  scopeCeiling?: string[];
  createdBy: string;
}

export interface RevokeAgentParams {
  agentId: string;
}

export type RotationStrategy = 'dual_active' | 'single_swap' | 'ephemeral' | 'oauth_refresh';

export interface RotateParams {
  /** The connection to rotate (provider/userId format or logical connection ID) */
  connectionId: string;
  /** Rotation strategy. Defaults to 'dual_active'. */
  strategy?: RotationStrategy;
  /** How often to auto-rotate in seconds. Defaults to 86400 (24h). */
  intervalSeconds?: number;
}

export interface ScheduleRotationParams {
  connectionId: string;
  strategy?: RotationStrategy;
  intervalSeconds?: number;
}

export interface RotationStatus {
  id: string;
  connectionId: string;
  strategy: RotationStrategy;
  state: string;
  currentVersionId: string | null;
  pendingVersionId: string | null;
  previousVersionId: string | null;
  lastRotatedAt: Date | null;
  nextRotationAt: Date | null;
  failureCount: number;
  failureAction: string;
}
