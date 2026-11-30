/**
 * cred_use Tool
 *
 * Makes an authenticated upstream API call using a cached delegation handle.
 * The raw OAuth token never leaves this process — it's used server-side and
 * only the API response is returned to the LLM.
 *
 * Security properties:
 *  - Token is looked up from in-process cache, not passed in by the LLM
 *  - Target URL is validated against a per-service allowlist (SSRF protection)
 *  - Response is truncated at 32KB to prevent context flooding
 *  - Authorization header is never echoed back in responses or errors
 */

import { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { Cred, CredError } from '@credninja/sdk';
import { canonicalBrokerUrl, contentTypeMismatch, evaluateOperation, methodOverrideChannel, withDerivedScopes, withStoredDerivedScopes } from '@credninja/guard';
import { TokenCache } from '../token-cache.js';
import type { WebBotAuthSigner } from '../web-bot-auth.js';
import { summarizeGuardDecision } from '../guard-wiring.js';
import { toolErrorResult } from '../tool-errors.js';

export const USE_TOOL_NAME = 'cred_use';

const MAX_RESPONSE_BYTES = 32_768;

const BLOCKED_EXTRA_HEADERS = new Set([
  'authorization',
  'connection',
  'content-length',
  'cookie',
  'forwarded',
  'host',
  'proxy-authenticate',
  'proxy-authorization',
  'set-cookie',
  'signature',
  'signature-agent',
  'signature-input',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-real-ip',
]);

function isForwardableExtraHeader(key: string, value: unknown): value is string {
  if (typeof value !== 'string') return false;
  return !BLOCKED_EXTRA_HEADERS.has(key.toLowerCase());
}

export const USE_TOOL_DEFINITION = {
  name: USE_TOOL_NAME,
  description:
    'Make an authenticated API call to a service using a delegation handle from cred_delegate. ' +
    'The token is used server-side; only the API response is returned. ' +
    'The url must be a valid API endpoint for the service (e.g. https://api.github.com/repos/org/repo/issues).',
  inputSchema: {
    type: 'object' as const,
    properties: {
      delegation_id: {
        type: 'string',
        description: 'The delegation handle returned by cred_delegate.',
      },
      url: {
        type: 'string',
        description: 'The full API URL to call (must be an HTTPS endpoint for the delegated service).',
      },
      method: {
        type: 'string',
        enum: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
        description: 'HTTP method.',
      },
      body: {
        type: 'object',
        description: 'Request body for POST, PUT, or PATCH calls. Optional.',
      },
      extra_headers: {
        type: 'object',
        description: 'Additional headers to include (e.g. GitHub-Version, Notion-Version). Optional.',
        additionalProperties: { type: 'string' },
      },
    },
    required: ['delegation_id', 'url', 'method'],
  },
};

export interface UseToolInput {
  delegation_id: string;
  url: string;
  method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: Record<string, unknown>;
  extra_headers?: Record<string, string>;
}

export interface UseToolContext {
  tokenCache: TokenCache;
  cred?: Cred;
  webBotAuthSigner?: WebBotAuthSigner;
  /** True in cloud mode, where every cached entry is a server handle. */
  useServerBroker?: boolean;
  agentDid?: string;
  /**
   * Local mode: forward calls without classifying them, and follow redirects
   * (CRED_ALLOW_UNCLASSIFIED_BROKER_CALLS). Deprecated: a read-only scope can
   * then reach a write endpoint. Each call's audit event says so.
   */
  allowUnclassifiedCalls?: boolean;
  /** This agent's own identity; signs the DPoP proof for each brokered call. */
  delegatorIdentity?: { did: string; privateKey: Uint8Array };
}

export async function handleUse(
  input: UseToolInput,
  context: UseToolContext,
): Promise<CallToolResult> {
  const entry = context.tokenCache.get(input.delegation_id);
  if (!entry) {
    return {
      content: [{ type: 'text', text: 'Error: delegation handle not found or expired. Call cred_delegate again.' }],
      isError: true,
    };
  }

  if (!entry.brokered && entry.constraints !== undefined) {
    try {
      const { parseConstraints, unknownConstraints } = await import('@credninja/vault');
      const parsed = parseConstraints(entry.constraints);
      if (!parsed.ok) throw new CredError(parsed.message, 'invalid_constraints', 400);
      if (unknownConstraints(parsed.constraints).length > 0) {
        throw new CredError('This delegation carries an unimplemented constraint type', 'unknown_constraint', 403);
      }
      if (parsed.constraints.length > 0) {
        throw new CredError('Local mode cannot enforce delegation constraints', 'unsupported_constraint', 403);
      }
    } catch (err) {
      return toolErrorResult(err, 'Constraint evaluation failed');
    }
  }

  if (entry.brokered) {
    if (!context.cred) {
      return {
        content: [{ type: 'text', text: 'Error: brokered delegation requires a Cred client.' }],
        isError: true,
      };
    }
    if (entry.tokenAgentDid && context.delegatorIdentity && entry.tokenAgentDid !== context.delegatorIdentity.did) {
      return {
        content: [{ type: 'text', text: `Error: this delegation is bound to ${entry.tokenAgentDid}; only that agent can use it.` }],
        isError: true,
      };
    }
    if (!entry.delegationToken || !context.delegatorIdentity) {
      return {
        content: [{ type: 'text', text: 'Error: a brokered call needs the Delegation Token and this agent\'s identity (CRED_AGENT_DID and CRED_AGENT_PRIVATE_KEY_HEX).' }],
        isError: true,
      };
    }
    try {
      const result = await context.cred.use({
        token: entry.delegationToken,
        agentIdentity: context.delegatorIdentity,
        url: input.url,
        method: input.method,
        body: input.body,
        extraHeaders: input.extra_headers,
      });
      return {
        content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        isError: !result.ok,
      };
    } catch (err) {
      return toolErrorResult(err, 'Brokered upstream request failed');
    }
  }

  if (!entry.accessToken) {
    return {
      content: [{ type: 'text', text: 'Error: delegation handle has no usable token.' }],
      isError: true,
    };
  }

  const classify = context.allowUnclassifiedCalls !== true;
  const refuse = async (error: string, text: string, metadata: Record<string, unknown>): Promise<CallToolResult> => {
    try {
      await context.cred?.recordLocalRefusal?.({
        service: entry.service,
        userId: entry.userId,
        error,
        metadata,
        ...(context.agentDid ? { agentId: context.agentDid } : {}),
      });
    } catch {
      // The call stays refused whether or not the refusal could be recorded.
    }
    return { content: [{ type: 'text', text }], isError: true };
  };

  const targetUrl = classify ? canonicalBrokerUrl(input.url) : input.url;
  if (targetUrl === null) {
    return refuse('url_refused', `Error: URL is not a valid ${entry.service} API endpoint.`, { method: input.method });
  }

  if (!context.tokenCache.isAllowedUrl(entry.service, targetUrl, entry.scopes)) {
    return {
      content: [{
        type: 'text',
        text: `Error: URL is not a valid ${entry.service} API endpoint. ` +
              `Only known ${entry.service} API base URLs allowed by the delegated scopes are allowed.`,
      }],
      isError: true,
    };
  }

  const hasBody = input.body !== undefined;
  if (hasBody && input.method === 'GET') {
    return {
      content: [{ type: 'text', text: 'Error: GET requests cannot have a body.' }],
      isError: true,
    };
  }

  if (classify) {
    if (methodOverrideChannel({ url: targetUrl, ...(input.extra_headers ? { headers: input.extra_headers } : {}), body: input.body })) {
      return refuse('method_override_refused', 'Error: invalid_request: a method override is not allowed. The call runs the method it names.', { method: input.method });
    }
    const verdict = contentTypeMismatch(input.extra_headers)
      ? { outcome: 'not_mapped' as const, reason: 'content_type' }
      : evaluateOperation(
          { service: entry.service, method: input.method, url: targetUrl, body: input.body },
          entry.unnarrowed ? withStoredDerivedScopes(entry.service, entry.scopes ?? []) : withDerivedScopes(entry.service, entry.scopes ?? []),
        );
    if (verdict.outcome === 'not_mapped') {
      return refuse('operation_not_mapped', `Error: operation_not_mapped: this ${entry.service} call is not mapped to a scope, so it is refused.`, { method: input.method, reason: verdict.reason });
    }
    if (verdict.outcome === 'insufficient') {
      return refuse('scope_insufficient', `Error: scope_insufficient: this delegation's scopes do not cover this ${verdict.access} call.`, { method: input.method, access: verdict.access });
    }
  }

  if (entry.service === 'salesforce' && !(context.cred && context.useServerBroker === false)) {
    return refuse('salesforce_instance_unknown', 'Error: salesforce_instance_unknown: this call cannot be checked against the connection\'s Salesforce instance.', { method: input.method });
  }

  if (context.cred && context.useServerBroker === false) {
    try {
      await context.cred.authorizeLocalUse({
        service: entry.service,
        userId: entry.userId,
        accessToken: entry.accessToken,
        ...(entry.constraints !== undefined ? { constraints: entry.constraints } : {}),
        ...(entry.service === 'salesforce' ? { targetUrl } : {}),
        ...(context.agentDid ? { agentId: context.agentDid } : {}),
        ...(classify ? {} : { auditMetadata: { enforcementOptOuts: ['unclassified_broker_calls'] } }),
      });
    } catch (err) {
      if (!(err instanceof CredError && err.code.startsWith('salesforce_instance_'))) context.tokenCache.delete(input.delegation_id);
      return toolErrorResult(err, 'Local use was refused');
    }
  }

  const headers: Record<string, string> = {
    'Authorization': `Bearer ${entry.accessToken}`,
    'Accept': 'application/json',
    'User-Agent': 'Cred-MCP/1.0',
    ...(hasBody ? { 'Content-Type': 'application/json' } : {}),
    ...(input.extra_headers
      ? Object.fromEntries(
          Object.entries(input.extra_headers).filter(
            ([key, value]) => isForwardableExtraHeader(key, value) && !(classify && key.trim().toLowerCase() === 'content-type'),
          ),
        )
      : {}),
  };

  const MAX_REDIRECTS = 5;
  let response: Response;
  let currentUrl = targetUrl;
  try {
    for (let hop = 0; ; hop++) {
      const hopHeaders = context.webBotAuthSigner
        ? context.webBotAuthSigner.signRequest({
            url: currentUrl,
            method: input.method,
            headers,
          })
        : headers;

      response = await fetch(currentUrl, {
        method: input.method,
        headers: hopHeaders,
        body: hasBody ? JSON.stringify(input.body) : undefined,
        redirect: 'manual',
      });

      const isRedirect =
        response.status >= 300 && response.status < 400 && response.headers.has('location');
      if (!isRedirect || classify) {
        break;
      }

      if (hop >= MAX_REDIRECTS) {
        return {
          content: [{ type: 'text', text: 'Error: too many redirects from upstream.' }],
          isError: true,
        };
      }

      const nextUrl = new URL(response.headers.get('location')!, currentUrl).toString();
      const leavesInstance = entry.service === 'salesforce' && new URL(nextUrl).origin !== new URL(targetUrl).origin;
      if (leavesInstance || !context.tokenCache.isAllowedUrl(entry.service, nextUrl, entry.scopes)) {
        return {
          content: [{
            type: 'text',
            text: 'Error: upstream redirect to a non-allowlisted URL was blocked.',
          }],
          isError: true,
        };
      }
      currentUrl = nextUrl;
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Network error';
    return {
      content: [{ type: 'text', text: `Error: upstream request failed — ${message}` }],
      isError: true,
    };
  }

  const contentType = response.headers.get('content-type') ?? '';
  const raw = await response.text();
  const truncated = raw.length > MAX_RESPONSE_BYTES;
  const body = truncated ? raw.slice(0, MAX_RESPONSE_BYTES) : raw;

  let parsedBody: unknown;
  try {
    parsedBody = JSON.parse(body);
  } catch {
    parsedBody = body;
  }

  const guard = summarizeGuardDecision(context);
  const result = {
    status: response.status,
    ok: response.ok,
    contentType: contentType.split(';')[0].trim(),
    body: parsedBody,
    ...(truncated ? { truncated: true, truncatedAt: MAX_RESPONSE_BYTES } : {}),
    ...(guard ? { guard } : {}),
  };

  return {
    content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
    isError: !response.ok,
  };
}
