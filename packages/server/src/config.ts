/**
 * @credninja/server — Configuration
 *
 * Loads server configuration from environment variables.
 * Call loadConfig() after dotenv (or process.env is populated).
 */

import path from 'path';
import type { BuiltinAdapterSlug } from '@credninja/oauth';
import type { CredGuard } from '@credninja/guard';
import type { RevocationObserver } from '@credninja/vault';
import type { Request } from 'express';
import type { KeyObject } from 'node:crypto';
import type { JwsSigner, JwsVerificationKey } from '@credninja/attenuation';
import type { ExternalIdentitySource, ExternalIdentityMapping } from './identity/types.js';
import type { TxnTokenTrust } from './identity/txn-token.js';
import { isCibaSigningAlgorithm, type ExternalCibaProvider } from './ciba.js';
import type { ApprovalBrowserOidcConfig } from './browser-approval.js';
import { parseDpopAcceptedAlgs, type DpopAlgorithm } from './dpop.js';
import type { XaaBrokerConfig } from './xaa.js';
import type { GitHubIssueGatewayConfig, NotionBotGatewayConfig } from './egress-gateway.js';
import type { ManagedAgentsCloudConfig } from './managed-agents-cloud.js';

export interface ProviderConfig {
  slug: BuiltinAdapterSlug;
  clientId: string;
  clientSecret: string;
  defaultScopes: string[];
}

export interface RequestAgentPrincipal {
  type: string;
  principalId?: string;
  /**
   * The user this principal acts for, when the verifier knows it. Only a
   * custom agentRequestVerifier can set it (the static bearer principal
   * never has one). On legacy routes a request without user_id then acts on
   * this user, and a request naming a different user_id is refused with
   * 403 user_id_mismatch.
   */
  userId?: string;
  metadata?: Record<string, unknown>;
}

export type AgentRequestAuthResult =
  | { ok: true; principal?: RequestAgentPrincipal }
  | { ok: false; status?: number; error?: string };

export type AgentRequestVerifier =
  (req: Request) => AgentRequestAuthResult | Promise<AgentRequestAuthResult>;

/** Require a Txn-Token for one agent's access to one Cred Link client. */
export interface LinkTxnTokenPolicy {
  clientId: string;
  agentId: string;
  /** WIMSE workload subject, also mapped by the external identity configuration. */
  workloadSubject: string;
  /** Verified transaction user IDs mapped to exact connection subjects for this client. */
  subjects: Readonly<Record<string, string>>;
}

export interface ExternalIdentityConfig {
  sources: readonly ExternalIdentitySource[];
  mappings: readonly ExternalIdentityMapping[];
  /**
   * Transaction Tokens (draft-ietf-oauth-transaction-tokens-11), keyed by the
   * WIMSE trust domain of the workload presenting them. Absent: a Txn-Token
   * header is ignored (and never forwarded). Present: a Txn-Token must be
   * bound to the request's WPT (`tth`) or HTTP signature (covered), verify
   * against that domain's configuration, and it narrows the authority of
   * brokered calls. A trust domain with `required` (the default) must send one.
   */
  txnTokens?: Readonly<Record<string, TxnTokenTrust>>;
  /** Programmatic opt-in for Link handle issuance and exercise, including existing handles. */
  linkTxnTokens?: readonly LinkTxnTokenPolicy[];
  /**
   * Cred's own workload identity, for signed responses
   * (draft-ietf-wimse-http-signature-08 §3.5). When set, a verified request
   * whose signature carries `wimse-sign-response` gets a response signed with
   * this WIT's key. When absent, such a request gets 501
   * `wimse-signed-response-unsupported`.
   */
  responseSigning?: {
    /** Cred's WIT, or a function returning the current one (rotation). */
    wit: string | (() => string);
    /** The private key the WIT's cnf.jwk names. */
    privateKey: KeyObject;
    alg: 'ES256' | 'EdDSA';
  };
}

export interface ServerConfig {
  port: number;
  host: string;

  vaultPassphrase: string;
  vaultStorage: 'sqlite' | 'file';
  vaultPath: string;

  tofuStorage: 'sqlite' | 'file';
  tofuPath: string;

  adminToken: string;
  agentToken?: string;
  agentRequestVerifier?: AgentRequestVerifier;
  /** Programmatic observer of committed and audited revocations. */
  onCommittedRevocation?: RevocationObserver;
  /** Programmatic opt-in for the loopback XAA requesting client. */
  xaa?: XaaBrokerConfig;
  /** Opt-in durable gateway for one typed GitHub issue page. */
  githubIssueGateway?: GitHubIssueGatewayConfig;
  /** Programmatic opt-in for POST /exercise with operation notion.bot.get and an admission_id. */
  notionBotGateway?: NotionBotGatewayConfig;
  /** Enable the dedicated bearer ingress for the enrolled Notion bot operation. */
  managedAgentsCloud?: ManagedAgentsCloudConfig;
  /**
   * Opt-in external identity (off when absent). Each source verifies a
   * credential Cred did not issue (a WIMSE WIT with its WPT, a Tailscale node
   * through WhoIs); `mappings` names, by exact subject, the existing agent
   * DID each verified identity acts as. A request carrying a source's
   * credential is authenticated by that source instead of the agent token;
   * one that fails, or maps to no agent, is refused and never falls back to
   * the agent token. Programmatic only: loadConfig() never sets it.
   */
  externalIdentity?: ExternalIdentityConfig;

  providers: ProviderConfig[];

  redirectBaseUri: string;

  singleUserMode?: boolean;
  /** Require a user-bound agent principal on subject-scoped non-Link routes. Defaults to false. */
  requireBoundAgentUser?: boolean;
  /** Require an exact subject Permission for ordinary credential issuance and exercise. */
  requireSubjectScopedPermissions?: boolean;

  receiptTtlSeconds?: number;

  receiptAudience?: string;

  receiptSigner?: JwsSigner;
  receiptSigningKeyPem?: string;
  receiptVerificationKeys?: JwsVerificationKey[];
  receiptAcceptedAlgs?: string[];
  receiptClaimLayout?: 'draft-02' | 'legacy';

  cumulativeLedgerPath?: string;

  requireAgentIdentity?: boolean;
  requireExchangeDpop?: boolean;
  /** Restrict DPoP proof verification to a nonempty subset of EdDSA and ES256. */
  dpopAcceptedAlgs?: readonly DpopAlgorithm[];
  /** Require a DID assertion in addition to the existing proofs on root requests. */
  requireRootAssertion?: boolean;

  consentRetentionDays?: number;

  approvalWebhookUrl?: string;
  /** Require OIDC and a verified local account for built-in browser approval. */
  approvalBrowserOidc?: ApprovalBrowserOidcConfig;
  cibaProvider?: ExternalCibaProvider;
  cibaConsentTtlSeconds?: number;

  allowRawTokens?: boolean;

  allowAgentsWithoutPermission?: boolean;

  allowRedelegationAfterRevocation?: boolean;

  allowUnclassifiedBrokerCalls?: boolean;

  /** Require a resource-server DPoP nonce on /api/v1/use in a single process. */
  useDpopNonceMode?: 'single-process';

  delegationGrantTtlSeconds?: number;

  guard?: CredGuard;

  webBotAuthMode?: 'off' | 'optional' | 'require';
  webBotAuthNonceStore?: 'memory' | 'sqlite';
  /**
   * Longest Web Bot Auth signature lifetime (expires - created) accepted, in
   * seconds. The nonce is held until `expires`. Default 300.
   */
  webBotAuthMaxSignatureLifetimeSeconds?: number;
  webBotAuthNoncePath?: string;
  webBotAuthAllowedOrigins?: string[];

  linkEnabled?: boolean;
  linkStorePath?: string;
  linkBaseUrl?: string;
  linkHandleTtlSeconds?: number;
}

/** The Link store path the server uses for a config (explicit, else next to the vault). */
export function resolveLinkStorePath(config: Pick<ServerConfig, 'linkStorePath' | 'vaultPath'>): string {
  if (config.linkStorePath) return config.linkStorePath;
  return path.join(path.dirname(config.vaultPath), 'link.sqlite');
}

/** Fail fast on a Link configuration the server cannot run (decision 1). */
export function assertLinkConfig(config: ServerConfig): void {
  if (!config.linkEnabled) return;
  if (config.vaultStorage !== 'sqlite') {
    throw new Error('LINK_ENABLED requires VAULT_STORAGE=sqlite: Link stores agent permissions in the vault, and the file backend has no permission storage.');
  }
  const base = config.linkBaseUrl ?? config.redirectBaseUri;
  let url: URL;
  try {
    url = new URL(base);
  } catch {
    throw new Error('LINK_BASE_URL must be an absolute http(s) URL');
  }
  if ((url.protocol !== 'https:' && url.protocol !== 'http:') || url.search || url.hash || url.username || url.password
    || (url.pathname !== '/' && url.pathname !== '') || /[?#]/.test(base)) {
    throw new Error('LINK_BASE_URL (or REDIRECT_BASE_URI when Link uses it) must be an http(s) origin without path, query, fragment or credentials');
  }
  if (config.linkHandleTtlSeconds !== undefined
    && (!Number.isInteger(config.linkHandleTtlSeconds) || config.linkHandleTtlSeconds <= 0)) {
    throw new Error('LINK_HANDLE_TTL_SECONDS must be a positive integer');
  }
}

const KNOWN_PROVIDERS: { env: string; slug: BuiltinAdapterSlug }[] = [
  { env: 'GOOGLE', slug: 'google' },
  { env: 'GITHUB', slug: 'github' },
  { env: 'SLACK', slug: 'slack' },
  { env: 'NOTION', slug: 'notion' },
  { env: 'SALESFORCE', slug: 'salesforce' },
  { env: 'LINEAR', slug: 'linear' },
  { env: 'HUBSPOT', slug: 'hubspot' },
];

function booleanEnv(name: string): boolean | undefined {
  const raw = (process.env[name] ?? '').trim().toLowerCase();
  if (raw === 'true' || raw === '1') return true;
  if (raw === 'false' || raw === '0') return false;
  if (raw !== '') throw new Error(`${name} must be true or false`);
  return undefined;
}

export function loadConfig(): ServerConfig {
  const port = parseInt(process.env.PORT ?? '3456', 10);
  const host = process.env.HOST ?? '127.0.0.1';

  const vaultPassphrase = process.env.VAULT_PASSPHRASE;
  if (!vaultPassphrase) {
    throw new Error('VAULT_PASSPHRASE is required. Generate one: node -e "console.log(require(\'crypto\').randomBytes(32).toString(\'hex\'))"');
  }

  const vaultStorage = (process.env.VAULT_STORAGE ?? 'sqlite') as 'sqlite' | 'file';
  const vaultPath = process.env.VAULT_PATH ?? (vaultStorage === 'sqlite' ? './data/vault.sqlite' : './data/vault.json');
  const tofuStorage = (process.env.TOFU_STORAGE ?? vaultStorage) as 'sqlite' | 'file';
  const tofuPath = process.env.TOFU_PATH ?? (tofuStorage === 'sqlite' ? './data/tofu.sqlite' : './data/tofu.json');

  const agentToken = process.env.AGENT_TOKEN;
  if (!agentToken) {
    throw new Error(
      'AGENT_TOKEN is required. Generate one: node -e "console.log(\'cred_at_\' + require(\'crypto\').randomBytes(32).toString(\'hex\'))"'
    );
  }
  if (!agentToken.startsWith('cred_at_')) {
    throw new Error('AGENT_TOKEN must start with cred_at_');
  }

  const adminToken = process.env.ADMIN_TOKEN;
  if (!adminToken) {
    throw new Error(
      'ADMIN_TOKEN is required. Generate one: node -e "console.log(\'cred_admin_\' + require(\'crypto\').randomBytes(32).toString(\'hex\'))"'
    );
  }
  if (!adminToken.startsWith('cred_admin_')) {
    throw new Error('ADMIN_TOKEN must start with cred_admin_');
  }

  const redirectBaseUri = process.env.REDIRECT_BASE_URI ?? `http://localhost:${port}`;
  const webBotAuthMode = (process.env.WEB_BOT_AUTH_MODE ?? 'off') as 'off' | 'optional' | 'require';
  if (!['off', 'optional', 'require'].includes(webBotAuthMode)) {
    throw new Error('WEB_BOT_AUTH_MODE must be one of: off, optional, require');
  }
  const webBotAuthNonceStore = (process.env.WEB_BOT_AUTH_NONCE_STORE ?? 'memory') as 'memory' | 'sqlite';
  if (!['memory', 'sqlite'].includes(webBotAuthNonceStore)) {
    throw new Error('WEB_BOT_AUTH_NONCE_STORE must be one of: memory, sqlite');
  }
  const webBotAuthNoncePath = process.env.WEB_BOT_AUTH_NONCE_PATH
    ?? (webBotAuthNonceStore === 'sqlite' ? './data/web-bot-auth-nonces.sqlite' : undefined);
  const webBotAuthAllowedOrigins = (process.env.WEB_BOT_AUTH_ALLOWED_ORIGINS ?? '')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);

  const receiptTtlSecondsRaw = process.env.RECEIPT_TTL_SECONDS;
  let receiptTtlSeconds: number | undefined;
  if (receiptTtlSecondsRaw !== undefined) {
    receiptTtlSeconds = parseInt(receiptTtlSecondsRaw, 10);
    if (!Number.isFinite(receiptTtlSeconds) || receiptTtlSeconds <= 0 || receiptTtlSeconds > 3600) {
      throw new Error('RECEIPT_TTL_SECONDS must be a positive integer of at most 3600 (1 hour)');
    }
  }
  const receiptAudience = process.env.RECEIPT_AUDIENCE || undefined;
  const receiptSigningKeyPem = process.env.RECEIPT_SIGNING_KEY_PEM || undefined;
  const receiptAcceptedAlgs = process.env.RECEIPT_ACCEPTED_ALGS
    ? process.env.RECEIPT_ACCEPTED_ALGS.split(',').map((a) => a.trim()).filter(Boolean)
    : undefined;
  const receiptClaimLayoutRaw = process.env.RECEIPT_CLAIM_LAYOUT || undefined;
  if (receiptClaimLayoutRaw !== undefined && receiptClaimLayoutRaw !== 'draft-02' && receiptClaimLayoutRaw !== 'legacy') {
    throw new Error('RECEIPT_CLAIM_LAYOUT must be one of: draft-02, legacy');
  }
  const cumulativeLedgerPath = process.env.CUMULATIVE_LEDGER_PATH || undefined;
  const requireAgentIdentityRaw = (process.env.CRED_REQUIRE_AGENT_IDENTITY ?? '').trim().toLowerCase();
  let requireAgentIdentity: boolean | undefined;
  if (requireAgentIdentityRaw === 'true' || requireAgentIdentityRaw === '1') requireAgentIdentity = true;
  else if (requireAgentIdentityRaw === 'false' || requireAgentIdentityRaw === '0') requireAgentIdentity = false;
  else if (requireAgentIdentityRaw !== '') throw new Error('CRED_REQUIRE_AGENT_IDENTITY must be true or false');
  const allowRawTokensRaw = (process.env.CRED_ALLOW_RAW_TOKENS ?? '').trim().toLowerCase();
  let allowRawTokens: boolean | undefined;
  if (allowRawTokensRaw === 'true' || allowRawTokensRaw === '1') allowRawTokens = true;
  else if (allowRawTokensRaw === 'false' || allowRawTokensRaw === '0') allowRawTokens = false;
  else if (allowRawTokensRaw !== '') throw new Error('CRED_ALLOW_RAW_TOKENS must be true or false');
  const allowAgentsWithoutPermission = booleanEnv('CRED_ALLOW_AGENTS_WITHOUT_PERMISSION');
  const requireExchangeDpop = booleanEnv('CRED_REQUIRE_EXCHANGE_DPOP');
  const dpopAlgsEnv = process.env.CRED_DPOP_ACCEPTED_ALGS;
  const dpopAcceptedAlgs = dpopAlgsEnv === undefined
    ? undefined
    : parseDpopAcceptedAlgs(dpopAlgsEnv.split(',').map((alg) => alg.trim()), 'CRED_DPOP_ACCEPTED_ALGS');
  const requireRootAssertion = booleanEnv('CRED_REQUIRE_ROOT_ASSERTION');
  const allowRedelegationAfterRevocation = booleanEnv('CRED_ALLOW_REDELEGATION_AFTER_REVOCATION');
  const allowUnclassifiedBrokerCalls = booleanEnv('CRED_ALLOW_UNCLASSIFIED_BROKER_CALLS');
  const gatewayMode = process.env.CRED_GITHUB_ISSUE_GATEWAY_MODE ?? 'off';
  if (gatewayMode !== 'off' && gatewayMode !== 'dispatch' && gatewayMode !== 'observe') {
    throw new Error('CRED_GITHUB_ISSUE_GATEWAY_MODE must be off, dispatch, or observe');
  }
  let githubIssueGateway: GitHubIssueGatewayConfig | undefined;
  if (gatewayMode !== 'off') {
    const gatewayPath = process.env.CRED_GITHUB_ISSUE_GATEWAY_PATH;
    const deploymentEpoch = process.env.CRED_GITHUB_ISSUE_GATEWAY_EPOCH;
    const maxCallsPerSubject = Number(process.env.CRED_GITHUB_ISSUE_GATEWAY_MAX_CALLS);
    const initialize = booleanEnv('CRED_GITHUB_ISSUE_GATEWAY_INITIALIZE');
    if (!gatewayPath || !path.isAbsolute(gatewayPath) || !deploymentEpoch
      || !Number.isSafeInteger(maxCallsPerSubject) || maxCallsPerSubject < 1
      || (initialize && gatewayMode !== 'dispatch')) {
      throw new Error('The GitHub issue gateway requires an absolute path, epoch and positive call limit. Initialize only in dispatch mode.');
    }
    githubIssueGateway = { mode: gatewayMode, path: gatewayPath, deploymentEpoch, maxCallsPerSubject, ...(initialize ? { initialize: 'new' } : {}) };
  }
  const useDpopNonceMode = process.env.CRED_USE_DPOP_NONCE_MODE?.trim().toLowerCase() || 'off';
  if (useDpopNonceMode !== 'off' && useDpopNonceMode !== 'single-process') {
    throw new Error('CRED_USE_DPOP_NONCE_MODE must be off or single-process');
  }
  const retentionRaw = (process.env.CONSENT_RETENTION_DAYS ?? '').trim();
  const consentRetentionDays = retentionRaw === '' ? undefined : Number(retentionRaw);
  const cibaTtlRaw = (process.env.CRED_CIBA_CONSENT_TTL_SECONDS ?? '').trim();
  const cibaConsentTtlSeconds = cibaTtlRaw === '' ? undefined : Number(cibaTtlRaw);
  const cibaEnv = {
    backchannelAuthenticationEndpoint: process.env.CRED_CIBA_BACKCHANNEL_ENDPOINT?.trim() ?? '',
    tokenEndpoint: process.env.CRED_CIBA_TOKEN_ENDPOINT?.trim() ?? '',
    clientId: process.env.CRED_CIBA_CLIENT_ID?.trim() ?? '',
    clientSecret: process.env.CRED_CIBA_CLIENT_SECRET ?? '',
    issuer: process.env.CRED_CIBA_ISSUER?.trim() ?? '',
    jwksUri: process.env.CRED_CIBA_JWKS_URI?.trim() ?? '',
  };
  const cibaSigningAlgorithm = process.env.CRED_CIBA_ID_TOKEN_SIGNING_ALG?.trim() || undefined;
  const cibaSet = Object.values(cibaEnv).filter((v) => v !== '').length;
  if ((cibaSet > 0 || cibaSigningAlgorithm) && cibaSet !== 6) {
    throw new Error('CRED_CIBA_BACKCHANNEL_ENDPOINT, CRED_CIBA_TOKEN_ENDPOINT, CRED_CIBA_CLIENT_ID, CRED_CIBA_CLIENT_SECRET, CRED_CIBA_ISSUER and CRED_CIBA_JWKS_URI must be set together');
  }
  if (cibaSigningAlgorithm !== undefined && !isCibaSigningAlgorithm(cibaSigningAlgorithm)) {
    throw new Error('CRED_CIBA_ID_TOKEN_SIGNING_ALG must be RS256, PS256, or ES256');
  }
  if ((process.env.CRED_REQUIRE_DPOP ?? '').trim() !== '') {
    console.warn('[cred] CRED_REQUIRE_DPOP is ignored: every delegation, Cred Link\'s included, is a Delegation Token bound to the agent\'s key (DPoP). Remove the setting.');
  }

  const providers: ProviderConfig[] = [];
  for (const { env, slug } of KNOWN_PROVIDERS) {
    const clientId = process.env[`${env}_CLIENT_ID`];
    const clientSecret = process.env[`${env}_CLIENT_SECRET`];
    if (clientId && clientSecret) {
      const defaultScopesRaw = process.env[`${env}_DEFAULT_SCOPES`] ?? '';
      const defaultScopes = defaultScopesRaw
        ? defaultScopesRaw.split(',').map((s) => s.trim()).filter(Boolean)
        : [];
      providers.push({ slug, clientId, clientSecret, defaultScopes });
    }
  }

  const singleUserRaw = (process.env.SINGLE_USER_MODE ?? '').trim().toLowerCase();
  let singleUserMode: boolean;
  if (singleUserRaw === '' || singleUserRaw === 'false' || singleUserRaw === '0') {
    singleUserMode = false;
  } else if (singleUserRaw === 'true' || singleUserRaw === '1') {
    singleUserMode = true;
  } else {
    throw new Error('SINGLE_USER_MODE must be true or false');
  }

  const linkEnabledRaw = (process.env.LINK_ENABLED ?? '').trim().toLowerCase();
  const linkEnabled = linkEnabledRaw === 'true' || linkEnabledRaw === '1';
  const linkStorePath = process.env.LINK_STORE_PATH || undefined;
  const linkBaseUrl = process.env.LINK_BASE_URL || undefined;
  const linkHandleTtlRaw = process.env.LINK_HANDLE_TTL_SECONDS;
  const linkHandleTtlSeconds = linkHandleTtlRaw !== undefined ? parseInt(linkHandleTtlRaw, 10) : undefined;

  return {
    port,
    host,
    vaultPassphrase,
    vaultStorage,
    vaultPath,
    tofuStorage,
    tofuPath,
    adminToken,
    agentToken,
    providers,
    redirectBaseUri,
    singleUserMode,
    receiptTtlSeconds,
    receiptAudience,
    ...(receiptSigningKeyPem ? { receiptSigningKeyPem } : {}),
    ...(receiptAcceptedAlgs ? { receiptAcceptedAlgs } : {}),
    ...(receiptClaimLayoutRaw ? { receiptClaimLayout: receiptClaimLayoutRaw as 'draft-02' | 'legacy' } : {}),
    ...(cumulativeLedgerPath ? { cumulativeLedgerPath } : {}),
    ...(requireAgentIdentity !== undefined ? { requireAgentIdentity } : {}),
    ...(requireExchangeDpop !== undefined ? { requireExchangeDpop } : {}),
    ...(dpopAcceptedAlgs !== undefined ? { dpopAcceptedAlgs } : {}),
    ...(requireRootAssertion !== undefined ? { requireRootAssertion } : {}),
    ...(consentRetentionDays !== undefined ? { consentRetentionDays } : {}),
    ...(cibaConsentTtlSeconds !== undefined ? { cibaConsentTtlSeconds } : {}),
    ...(process.env.CRED_APPROVAL_WEBHOOK_URL?.trim() ? { approvalWebhookUrl: process.env.CRED_APPROVAL_WEBHOOK_URL.trim() } : {}),
    ...(cibaSet === 6 ? { cibaProvider: { ...cibaEnv, ...(cibaSigningAlgorithm ? { idTokenSigningAlg: cibaSigningAlgorithm } : {}) } } : {}),
    ...(allowRawTokens !== undefined ? { allowRawTokens } : {}),
    ...(allowAgentsWithoutPermission !== undefined ? { allowAgentsWithoutPermission } : {}),
    ...(allowRedelegationAfterRevocation !== undefined ? { allowRedelegationAfterRevocation } : {}),
    ...(allowUnclassifiedBrokerCalls !== undefined ? { allowUnclassifiedBrokerCalls } : {}),
    ...(githubIssueGateway ? { githubIssueGateway } : {}),
    ...(useDpopNonceMode === 'single-process' ? { useDpopNonceMode } : {}),
    webBotAuthMode,
    webBotAuthNonceStore,
    webBotAuthNoncePath,
    webBotAuthAllowedOrigins,
    linkEnabled,
    ...(linkStorePath ? { linkStorePath } : {}),
    ...(linkBaseUrl ? { linkBaseUrl } : {}),
    ...(linkHandleTtlSeconds !== undefined ? { linkHandleTtlSeconds } : {}),
  };
}
