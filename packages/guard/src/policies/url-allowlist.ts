/**
 * @credninja/guard — URL Allowlist Policy
 *
 * For cred_use: restrict which API endpoints the agent can call.
 * SKIP for delegation requests (no targetUrl).
 */

import type { CredPolicy, GuardContext, PolicyResult, UrlAllowlistPolicyConfig } from '../types.js';

export class UrlAllowlistPolicy implements CredPolicy {
  readonly name = 'url-allowlist';
  private readonly config: UrlAllowlistPolicyConfig;

  constructor(config: UrlAllowlistPolicyConfig) {
    this.config = config;
  }

  evaluate(ctx: GuardContext): PolicyResult {
    const { provider, targetUrl, requestedScopes } = ctx;

    if (!targetUrl) {
      return {
        decision: 'SKIP',
        policy: this.name,
        reason: 'No targetUrl — not a cred_use request',
      };
    }

    const allowedPatterns = this.config.allowedUrls[provider];
    const wildcardSuffixes = this.config.wildcardSubdomains?.[provider];
    const hasPatterns = Boolean(allowedPatterns && allowedPatterns.length > 0);
    const hasWildcards = Boolean(wildcardSuffixes && wildcardSuffixes.length > 0);

    if (!hasPatterns && !hasWildcards) {
      return {
        decision: 'SKIP',
        policy: this.name,
        reason: `No URL restrictions for provider: ${provider}`,
      };
    }

    let parsed: URL;
    try {
      parsed = new URL(targetUrl);
    } catch {
      return { decision: 'DENY', policy: this.name, reason: 'Target URL could not be parsed' };
    }
    if (parsed.protocol !== 'https:') {
      return { decision: 'DENY', policy: this.name, reason: 'Target URL must use HTTPS' };
    }
    if (parsed.username || parsed.password) {
      return { decision: 'DENY', policy: this.name, reason: 'Target URL must not contain userinfo' };
    }
    if (parsed.port !== '' && parsed.port !== '443') {
      return { decision: 'DENY', policy: this.name, reason: 'Target URL must use the default HTTPS port' };
    }

    if (hasWildcards) {
      const hostname = parsed.hostname.toLowerCase();
      const looksLikeNumericSubdomain = /^(\d{1,3}\.){3}\d{1,3}\./.test(hostname);
      if (!looksLikeNumericSubdomain) {
        for (const suffix of wildcardSuffixes!) {
          if (hostname.endsWith(suffix.toLowerCase())) {
            return {
              decision: 'ALLOW',
              policy: this.name,
              reason: `Hostname matches wildcard suffix: ${suffix}`,
            };
          }
        }
      }
    }

    if (hasPatterns) {
      for (const pattern of allowedPatterns!) {
        if (this.matchesPattern(targetUrl, pattern)) {
          const scopeGate = this.config.scopeGate?.[provider];
          if (scopeGate && !scopeGate(requestedScopes, targetUrl)) {
            return {
              decision: 'DENY',
              policy: this.name,
              reason: `Target URL does not match an allowed scope for provider: ${provider}`,
            };
          }
          return {
            decision: 'ALLOW',
            policy: this.name,
            reason: `URL matches allowed pattern: ${this.patternToString(pattern)}`,
          };
        }
      }
    }

    return {
      decision: 'DENY',
      policy: this.name,
      reason: `URL ${targetUrl} does not match any allowed pattern`,
    };
  }

  private matchesPattern(url: string, pattern: string | RegExp): boolean {
    if (pattern instanceof RegExp) {
      return pattern.test(url);
    }
    return this.matchesStringPrefix(url, pattern);
  }

  private matchesStringPrefix(url: string, pattern: string): boolean {
    let target: URL;
    let allowed: URL;
    try {
      target = new URL(url);
      allowed = new URL(pattern);
    } catch {
      return false;
    }

    if (target.username || target.password) {
      return false;
    }

    if (target.origin !== allowed.origin || target.protocol !== allowed.protocol) {
      return false;
    }

    const targetPathRef = target.pathname + target.search;
    const allowedPathRef = allowed.pathname + allowed.search;
    return targetPathRef.startsWith(allowedPathRef);
  }

  private patternToString(pattern: string | RegExp): string {
    if (pattern instanceof RegExp) {
      return pattern.toString();
    }
    return pattern;
  }
}

/**
 * Factory function to create a URL allowlist policy.
 */
export function urlAllowlistPolicy(config: UrlAllowlistPolicyConfig): UrlAllowlistPolicy {
  return new UrlAllowlistPolicy(config);
}
