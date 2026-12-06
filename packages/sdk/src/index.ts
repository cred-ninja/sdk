export { Cred } from './cred.js';
export {
  CRED_PROTOCOL_SUPPORTED_VERSIONS,
  CRED_PROTOCOL_VERSION,
  CRED_PROTOCOL_VERSION_HEADER,
  CRED_PROTOCOL_VERSION_MINIMUM,
  CRED_PROTOCOL_VERSION_UNSUPPORTED_ERROR,
  isCredProtocolVersionSupported,
} from './protocol.js';
export { CredError, ConsentRequiredError } from './errors.js';
export { createWebBotAuthSigner, rawPrivateKeyToPublicKeyHex } from './web-bot-auth.js';
export {
  generateAgentIdentity,
  importAgentIdentity,
  createActorToken,
  createDpopProof,
  verifyDelegationReceipt,
  CRED_PUBLIC_KEY_HEX,
} from './identity.js';
export type {
  AgentIdentity,
  AgentStatus,
  GenerateIdentityOptions,
  ExportedIdentity,
  ImportParams,
  VerifyReceiptOptions,
  DelegationReceiptPayload,
} from './identity.js';
export type { WebBotAuthSigner, WebBotAuthSignerConfig } from './web-bot-auth.js';
export type {
  CredConfig,
  CredCloudConfig,
  CredExternalIdentityCloudConfig,
  CredLocalConfig,
  CredLocalVaultConfig,
  CredProviderConfig,
  DelegationResult,
  DelegationHandleResult,
  BrokeredUseParams,
  DpopSigningIdentity,
  BrokeredUseResult,
  GitHubIssuePageParams,
  GitHubIssuePageResult,
  NotionBotParams,
  NotionBotResult,
  DelegationChainLink,
  Connection,
  DelegateParams,
  TofuDelegateParams,
  SubDelegateParams,
  SubDelegationResult,
  SubDelegationHandleResult,  DelegationGrantResult,
  GetConsentUrlParams,
  RevokeParams,
  LocalUseParams,
  LocalRefusalParams,
  AuditEntry,
  AuditParams,
  RegisterAgentParams,
  RevokeAgentParams,
  WebBotAuthIdentity,
  WebBotAuthDirectory,
  WebBotAuthDirectoryKey,
  RegisterWebBotAuthKeyParams,
  RotateWebBotAuthKeyParams,
  RotatedWebBotAuthIdentity,
  RotateParams,
  ScheduleRotationParams,
  RotationStatus,
  PermissionRateLimit,
  PermissionRecord,
  CreatePermissionParams,
  UpdatePermissionParams,
} from './types.js';

export { createWimseHttpSigner } from './wimse-signer.js';
export type { WimseHttpSignerOptions, SdkSignableRequest } from './wimse-signer.js';
