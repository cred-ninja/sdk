/**
 * @credninja/guard — Policy engine for credential delegation guardrails
 *
 * Composable middleware for rate limiting, scope filtering, time windows,
 * URL allowlisting, and custom policies. Works with @credninja/server,
 * MCP tools, and any Express app.
 *
 * @example
 * ```ts
 * import { CredGuard, rateLimitPolicy, scopeFilterPolicy } from '@credninja/guard';
 *
 * const guard = new CredGuard({
 *   policies: [
 *     rateLimitPolicy({ maxRequests: 10, windowMs: 60_000 }),
 *     scopeFilterPolicy({
 *       allowedScopes: {
 *         google: ['gmail.readonly', 'calendar.readonly'],
 *         github: ['repo', 'read:user'],
 *       },
 *     }),
 *   ],
 * });
 *
 * // Express middleware
 * app.use('/api/token', guard.expressMiddleware());
 *
 * // MCP tool wrapper
 * const guardedHandler = guard.wrapMcpTool(handleUse);
 * ```
 */

export { CredGuard } from './guard.js';

export {
  evaluateOperation,
  canonicalBrokerUrl,
  methodOverrideChannel,
  contentTypeMismatch,
  narrowedScopeStaysExposed,
  hasOperationTable,
  SLACK_MAPPED_METHODS,
  listOperationRows,
} from './operations.js';
export type { OperationAccess, OperationRequest, OperationRow, OperationVerdict } from './operations.js';
export { withDerivedScopes, withDerivedScopesUnder, withStoredDerivedScopes, withoutRedundantDerivedScopes, isBrokerOnlyScope, providerScopesFor } from '@credninja/protocol';

export type {
  GuardContext,
  PolicyResult,
  CredPolicy,
  GuardConfig,
  GuardDecision,
  GuardAuditEvent,
  RateLimitPolicyConfig,
  ScopeFilterPolicyConfig,
  TimeWindowPolicyConfig,
  UrlAllowlistPolicyConfig,
  MaxTtlPolicyConfig,
  WebBotAuthPolicyConfig,
  ReceiptClaimsPolicyConfig,
  GuardLinkContext,
  GuardExternalIdentity,
} from './types.js';

export {
  RateLimitPolicy,
  rateLimitPolicy,
  ScopeFilterPolicy,
  scopeFilterPolicy,
  TimeWindowPolicy,
  timeWindowPolicy,
  UrlAllowlistPolicy,
  urlAllowlistPolicy,
  MaxTtlPolicy,
  maxTtlPolicy,
  webBotAuthPolicy,
  receiptClaimsPolicy,
} from './policies/index.js';
export type { MaxTtlPolicyResult, RateLimitPolicyResult } from './policies/index.js';

export { createLinkHooks, LINK_CHECK_ERROR_CODE, clientGrantPolicy, CLIENT_GRANT_POLICY_NAME } from './link/index.js';
export type {
  LinkHooksDeps,
  LinkHooksOptions,
  ClientGrantPolicyConfig,
  ClientGrantPolicyResult,
} from './link/index.js';

export { buildAuditEvent, formatAuditLog } from './audit.js';

import './middleware/express.js';
import './middleware/mcp.js';

export type { ExpressMiddlewareOptions, VerifiedGuardIdentity } from './middleware/express.js';
export { createExpressMiddleware } from './middleware/express.js';
export type { CallToolResult, McpToolContext, CredToolInput, McpWrapperOptions } from './middleware/mcp.js';
export { wrapMcpToolHandler } from './middleware/mcp.js';
