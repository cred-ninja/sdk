/**
 * @credninja/server — programmatic API
 *
 * Use createServer() to embed the Cred server in your own application,
 * or run the CLI: npx @credninja/server
 */

export { createServer } from './server.js';
export { loadConfig, resolveLinkStorePath } from './config.js';
export type { LinkService } from './link/index.js';
export type { ApprovalBrowserIdentity, ApprovalBrowserOidcConfig } from './browser-approval.js';
export type { XaaBrokerConfig, XaaBrokerSession } from './xaa.js';
export { MANAGED_AGENTS_CLOUD_PATH, MANAGED_AGENTS_SESSION_HEADER } from './managed-agents-cloud.js';
export type { ManagedAgentsCloudConfig, ManagedAgentsCloudAuthority } from './managed-agents-cloud.js';
export { verifyReceiptChain, receiptHash, parseReceiptPayload } from './receipt-chain.js';
export type { ReceiptChainResult, ReceiptChainReason, ParsedReceipt, VerifyReceiptChainOptions, ReceiptVerificationKeys } from './receipt-chain.js';
export { createReceiptKeys, DEFAULT_RECEIPT_ACCEPTED_ALGS } from './receipt-signing.js';
export type { ReceiptKeys, ReceiptKeyOptions } from './receipt-signing.js';
export type {
  ServerConfig,
  ProviderConfig,
  RequestAgentPrincipal,
  AgentRequestAuthResult,
  AgentRequestVerifier,
  ExternalIdentityConfig,
  LinkTxnTokenPolicy,
} from './config.js';

export { createWimseIdentitySource, verifyWit, verifyWpt, validateWorkloadIdentifier } from './identity/wimse.js';
export type { WimseSourceConfig, WimseVerifyConfig, VerifiedWit, VerifiedWpt } from './identity/wimse.js';
export { loadTrustBundle, TrustBundleError } from './identity/trust-bundle.js';
export type { TrustAnchorKeys, TrustAnchorKey } from './identity/trust-bundle.js';
export { startTailscaleListener, checkListenerSocket, checkLocalApiSocket, DEFAULT_LOCALAPI_SOCKET } from './identity/tailscale.js';
export type { TailscaleSourceConfig, TailscaleListener, SocketCheck } from './identity/tailscale.js';
export { IdentityRefusal, createReplayCache, createInMemorySharedReplayStore, mappedAgentDid } from './identity/types.js';
export {
  verifyWimseRequestSignature,
  verifyWimseResponseSignature,
  signWimseRequest,
  signWimseResponse,
  selectWimseSignature,
  signatureBase,
  WIMSE_SIGNATURE_TAG,
  WIMSE_PROBLEM_TYPES,
} from './identity/http-signature.js';
export type { HttpSigMessage, HttpSigVerifyConfig, VerifiedHttpSignature, SignRequestInput, SignResponseInput } from './identity/http-signature.js';
export { parseDictionary, parseItem, StructuredFieldError } from './identity/structured-fields.js';
export { verifyTxnToken, checkTxnTokenTrust, mappedProviderScopes, TxnTokenRefusal } from './identity/txn-token.js';
export type { TxnTokenTrust, TxnUserSubjectRule, VerifiedTxnToken } from './identity/txn-token.js';
export type {
  ExternalIdentityKind,
  ExternalIdentitySource,
  ExternalIdentityMapping,
  IdentityRequest,
  VerifiedExternalIdentity,
  ReplayCache,
  SharedReplayStore,
} from './identity/types.js';
export type { AgentPrincipal, TofuProofInput, TofuDelegationPayload, ResolvedTofuIdentity } from './tofu-bridge.js';

export type { CredGuard, GuardConfig, CredPolicy } from '@credninja/guard';
