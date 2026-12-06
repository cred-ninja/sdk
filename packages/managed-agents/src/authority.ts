import { createHash } from 'node:crypto';
import { CRED_DELEGATION_TYPE, isValidScope, scopeCoveredBy } from '@credninja/attenuation';
import { isReservedLinkVaultUserId, type CredVault, type Permission } from '@credninja/vault';
import { ManagedAgentsError, type A1Target, type CredentialAuthority, type NarrowAccessTokenRequest } from './types.js';

const supportedPolicies = new Set(['max-ttl', 'scope-filter', 'time-window', 'url-allowlist']);
const bearerToken = /^[A-Za-z0-9._~+\/-]+=*$/;

export function exactScopes(left: readonly string[], right: readonly string[]): boolean {
  return left.length === right.length && new Set(left).size === left.length && left.every((scope) => right.includes(scope));
}

function covers(granted: readonly string[], requested: readonly string[]): boolean {
  return requested.every((scope) => scopeCoveredBy(granted, scope));
}

function scopeCapabilities(value: readonly unknown[], provider: string, scopes: readonly string[]): boolean {
  const [detail] = value;
  return value.length === 1 && typeof detail === 'object' && detail !== null
    && Object.keys(detail).length === 3
    && 'type' in detail && detail.type === CRED_DELEGATION_TYPE
    && 'provider' in detail && detail.provider === provider
    && 'operations' in detail && Array.isArray(detail.operations)
    && detail.operations.every((scope: unknown) => typeof scope === 'string')
    && covers(detail.operations, scopes);
}

function time(value: string | null): number {
  return value === null ? Infinity : Date.parse(value);
}

function configuredIdentity(value: string): boolean {
  return typeof value === 'string' && value.length > 0 && value === value.trim();
}

export function validateTarget(target: A1Target, authority: CredentialAuthority): void {
  const url = URL.parse(target.mcpServerUrl);
  if (!url || url.href !== target.mcpServerUrl || url.protocol !== 'https:' || url.username || url.password
    || url.search || url.hash || !configuredIdentity(authority.subject) || authority.subject === '*'
    || isReservedLinkVaultUserId(authority.subject) || !configuredIdentity(authority.provider)
    || !configuredIdentity(authority.agentId) || !configuredIdentity(authority.permissionId)
    || (authority.delegationId !== undefined && !configuredIdentity(authority.delegationId))
    || !Number.isSafeInteger(target.maxTtlSeconds) || target.maxTtlSeconds < 1 || target.maxTtlSeconds > 300
    || typeof target.issuer?.mint !== 'function' || !target.guard
    || authority.scopes.length === 0 || new Set(authority.scopes).size !== authority.scopes.length
    || !authority.scopes.every((scope) => isValidScope(scope) && !scope.includes('*') && target.approvedScopes.includes(scope))) {
    throw new ManagedAgentsError('invalid_configuration');
  }
}

async function aliases(vault: CredVault, agentId: string, scopes: readonly string[]): Promise<string[]> {
  const record = agentId.startsWith('did:key:') ? await vault.getAgentByDid(agentId) : await vault.getAgent(agentId);
  if (!record) return agentId.startsWith('did:key:') ? [agentId] : [];
  if (record.status !== 'active' || (record.scopeCeiling.length && !covers(record.scopeCeiling, scopes))) return [];
  return [...new Set([agentId, record.id, ...(record.did ? [record.did] : [])])];
}

function permissionDeadline(
  permission: Permission,
  authority: CredentialAuthority,
  since: number,
  descendants: number,
): number {
  if (permission.subject !== authority.subject
    || permission.connectionId !== authority.provider || permission.requiresApproval || permission.rateLimit
    || (descendants > 0 && (!permission.delegatable || permission.maxDelegationDepth < descendants))
    || !covers(permission.allowedScopes, authority.scopes)) return NaN;
  const ttl = permission.ttlOverride ?? Infinity;
  if (!(ttl > 0)) return NaN;
  return Math.min(permission.expiresAt?.getTime() ?? Infinity, since + ttl * 1000);
}

async function aliasPermissionDeadline(
  vault: CredVault,
  ids: readonly string[],
  authority: CredentialAuthority,
  since: number,
  descendants: number,
): Promise<number> {
  const rows = await Promise.all(ids.map((id) => vault.getPermission(id, authority.provider, authority.subject)));
  return Math.min(...rows.flatMap((row) => row ? [permissionDeadline(row, authority, since, descendants)] : []));
}

/** Check live Cred authority only. A failed read propagates so reconciliation can retry. */
export async function authorityDeadline(
  vault: CredVault,
  authority: CredentialAuthority,
  since: number,
): Promise<number | null> {
  const { agentId, subject, provider, permissionId, delegationId, scopes } = authority;
  const connection = await vault.getStoredMetadata({ provider, userId: subject });
  if (!connection || !scopes.every((scope) => connection.scopes.includes(scope))) return null;
  const ids = await aliases(vault, agentId, scopes);
  if (!ids.length || await vault.getAgentRevocation(ids, provider, subject)) return null;
  const issuancePermission = await vault.getPermissionById(permissionId);
  if (!issuancePermission || issuancePermission.agentId !== agentId) return null;
  let deadline = Math.min(
    permissionDeadline(issuancePermission, authority, since, 0),
    await aliasPermissionDeadline(vault, ids, authority, since, 0),
  );
  if (!(deadline > Date.now())) return null;
  if (delegationId === undefined) return deadline;

  let hop = await vault.getDelegation(delegationId);
  if (!hop || !hop.agentDid || !ids.includes(hop.agentDid)
    || !hop.grant?.permissionIds?.includes(permissionId)) return null;
  const seen = new Set<string>();
  let depth = hop.chainDepth;
  const leafDepth = depth;
  while (hop) {
    const { grant, agentDid } = hop;
    const parentId: string | null = hop.parentId;
    if (hop.status !== 'active' || seen.has(hop.id) || hop.chainDepth !== depth
      || (parentId === null ? depth !== 0 : depth <= 0)
      || !agentDid || hop.userId !== subject || hop.service !== provider || !grant?.permissionId
      || !grant.permissionIds?.includes(grant.permissionId)
      || grant.link || grant.constraints?.length || grant.instanceOrigin || grant.githubIssueReach
      || !covers(grant.scopes, scopes) || !scopeCapabilities(grant.authorizationDetails ?? [], provider, scopes)) return null;
    seen.add(hop.id);
    const hopIds = await aliases(vault, agentDid, scopes);
    if (!hopIds.length || await vault.getAgentRevocation(hopIds, provider, subject)) return null;
    const consent = await vault.getConsent(grant.consentId);
    if (!consent || consent.subject !== subject || consent.service !== provider
      || !scopeCapabilities(consent.capabilities, provider, scopes) || await vault.getConsentRevocation(grant.consentId)) return null;
    const issuedAt = Date.parse(hop.createdAt);
    if (!Number.isFinite(issuedAt)) return null;
    const descendants = leafDepth - depth;
    deadline = Math.min(
      deadline, time(hop.expiresAt), time(consent.expiresAt),
      await aliasPermissionDeadline(vault, hopIds, authority, issuedAt, descendants),
    );
    for (const id of grant.permissionIds) {
      const permission = await vault.getPermissionById(id);
      if (!permission || !hopIds.includes(permission.agentId)) return null;
      deadline = Math.min(deadline, permissionDeadline(permission, authority, issuedAt, descendants));
    }
    if (!(deadline > Date.now())) return null;
    if (parentId === null) return deadline;
    depth--;
    hop = await vault.getDelegation(parentId);
  }
  return null;
}

export async function authorize(
  vault: CredVault,
  authority: CredentialAuthority,
  target: Pick<A1Target, 'guard' | 'maxTtlSeconds' | 'mcpServerUrl'>,
  since: number,
): Promise<number> {
  if (!Number.isSafeInteger(target.maxTtlSeconds) || target.maxTtlSeconds < 1 || target.maxTtlSeconds > 300) {
    throw new ManagedAgentsError('guard_denied');
  }
  let deadline = since + target.maxTtlSeconds * 1000;
  const first = await authorityDeadline(vault, authority, since);
  if (first === null) throw new ManagedAgentsError('authority_denied');
  const now = Date.now();
  try {
    if (!target.guard.supportsCredentialLifecycle()
      || target.guard.getPolicyNames().some((name) => !supportedPolicies.has(name))) {
      throw new ManagedAgentsError('guard_denied');
    }
    const verdict = await target.guard.evaluate({
      provider: authority.provider,
      agentTokenHash: createHash('sha256').update(authority.agentId).digest('hex'),
      requestedScopes: [...authority.scopes],
      consentedScopes: [...authority.scopes],
      targetUrl: target.mcpServerUrl,
      timestamp: new Date(now).toISOString(),
      delegationId: authority.delegationId,
    }, { credentialLifecycle: true });
    if (!verdict.allowed || !exactScopes(verdict.effectiveScopes, authority.scopes)) throw new ManagedAgentsError('guard_denied');
    for (const decision of verdict.results) {
      if (decision.reason?.startsWith('Policy error (allowed)')) throw new ManagedAgentsError('guard_denied');
      if (decision.policy === 'max-ttl') {
        if (!('maxTtlSeconds' in decision) || typeof decision.maxTtlSeconds !== 'number'
          || !('expiresAt' in decision) || typeof decision.expiresAt !== 'string') throw new ManagedAgentsError('guard_denied');
        deadline = Math.min(deadline, since + decision.maxTtlSeconds * 1000, Date.parse(decision.expiresAt));
      }
    }
  } catch {
    throw new ManagedAgentsError('guard_denied');
  }
  const live = await authorityDeadline(vault, authority, since);
  if (live === null) throw new ManagedAgentsError('authority_denied');
  deadline = Math.min(deadline, first, live);
  if (!(deadline > Date.now())) throw new ManagedAgentsError('authority_denied');
  return deadline;
}

export async function mintToken(target: A1Target, request: NarrowAccessTokenRequest) {
  let result: unknown;
  try {
    result = await target.issuer.mint({ ...request, scopes: [...request.scopes] });
  } catch {
    throw new ManagedAgentsError('issuer_denied');
  }
  if (!result || typeof result !== 'object' || !('accessToken' in result)
    || typeof result.accessToken !== 'string' || !bearerToken.test(result.accessToken)
    || !('expiresAt' in result) || typeof result.expiresAt !== 'number' || !Number.isSafeInteger(result.expiresAt)
    || result.expiresAt <= Date.now() || result.expiresAt > request.expiresBy
    || !('provider' in result) || result.provider !== request.provider
    || !('subject' in result) || result.subject !== request.subject
    || !('resource' in result) || result.resource !== request.resource
    || !('scopes' in result) || !Array.isArray(result.scopes) || !exactScopes(result.scopes, request.scopes)) {
    throw new ManagedAgentsError('issuer_authority_mismatch');
  }
  return { access_token: result.accessToken, expiresAt: result.expiresAt };
}
