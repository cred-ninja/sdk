import { randomUUID } from 'node:crypto';
import Anthropic from '@anthropic-ai/sdk';
import type { SessionCreateParams, BetaManagedAgentsSession } from '@anthropic-ai/sdk/resources/beta/sessions';
import type { BetaManagedAgentsCredential } from '@anthropic-ai/sdk/resources/beta/vaults/credentials';
import type { AuditEvent, CredVault, RevocationObserver } from '@credninja/vault';
import { authorityDeadline, authorize, exactScopes, mintToken, validateTarget } from './authority.js';
import { cloudContext, cloudCredentialAuth, mintCloudToken } from './cloud.js';
import { credentialLocationKey, ManagedAgentsError } from './types.js';
import type { A1Target, BCloudTarget, CredentialAuthority, CredentialBinding, CredentialLocation, RevocationOptions, SyncOptions, VaultOptions } from './types.js';

export * from './types.js';
export { createManagedAgentsCloudClient, type CloudExerciseResult } from './cloud.js';

const correlationKey = 'cred_a1_binding';
const cloudCorrelationKey = 'cred_b_cloud_binding';
type SaveBinding = (binding: CredentialBinding) => Promise<void>;
type UploadPolicy = Pick<A1Target, 'guard' | 'maxTtlSeconds' | 'mcpServerUrl' | 'kind'> | BCloudTarget;

function quietClient(client: Anthropic): Anthropic {
  return client.withOptions({
    logLevel: 'off',
    openTelemetry: false,
    middleware: [],
    maxRetries: 0,
    fetchOptions: { ...client.fetchOptions, redirect: 'error' },
  });
}

function hasKey(credential: BetaManagedAgentsCredential, location: CredentialLocation): boolean {
  if (location.kind === 'b-cloud') {
    return credential.auth.type === 'environment_variable' && credential.auth.secret_name === location.secretName;
  }
  return (credential.auth.type === 'mcp_oauth' || credential.auth.type === 'static_bearer')
    && credential.auth.mcp_server_url === location.mcpServerUrl;
}

function validCredentialId(id: string): boolean {
  return typeof id === 'string' && /^vcrd_[A-Za-z0-9]+$/.test(id);
}

function isOwned(credential: BetaManagedAgentsCredential, binding: CredentialBinding): boolean {
  if (binding.location.kind === 'b-cloud') {
    return validCredentialId(credential.id) && credential.vault_id === binding.location.vaultId
      && hasKey(credential, binding.location) && credential.metadata?.[cloudCorrelationKey] === binding.id
      && (binding.credentialId === undefined || credential.id === binding.credentialId);
  }
  return validCredentialId(credential.id) && credential.vault_id === binding.location.vaultId
    && credential.auth.type === 'mcp_oauth' && hasKey(credential, binding.location)
    && (binding.credentialId === undefined
      ? credential.metadata[correlationKey] === binding.id
      : credential.id === binding.credentialId);
}

async function activeCredential(client: Anthropic, loc: CredentialLocation): Promise<BetaManagedAgentsCredential | undefined> {
  let match: BetaManagedAgentsCredential | undefined;
  try {
    for await (const credential of client.beta.vaults.credentials.list(loc.vaultId, { workspace_id: loc.workspaceId })) {
      if (credential.archived_at === null && hasKey(credential, loc)) {
        if (match) throw new ManagedAgentsError('binding_conflict');
        match = credential;
      }
    }
  } catch (error) {
    if (error instanceof ManagedAgentsError && error.code === 'binding_conflict') throw error;
    throw new ManagedAgentsError('anthropic_unavailable');
  }
  return match;
}

async function retrieveBinding(client: Anthropic, binding: CredentialBinding, id: string) {
  const { vaultId, workspaceId } = binding.location;
  try {
    const credential = await client.beta.vaults.credentials.retrieve(id, { vault_id: vaultId, workspace_id: workspaceId });
    if (!isOwned(credential, binding)) throw new ManagedAgentsError('binding_conflict');
    return credential;
  } catch (error) {
    if (error instanceof Anthropic.NotFoundError) return undefined;
    if (error instanceof ManagedAgentsError) throw new ManagedAgentsError(error.code);
    throw new ManagedAgentsError('anthropic_unavailable');
  }
}

function recordAudit(
  vault: CredVault,
  binding: CredentialBinding,
  outcome: AuditEvent['outcome'],
  action: 'delegate' | 'revoke' = 'delegate',
): string {
  const id = `evt_${randomUUID().replaceAll('-', '')}`;
  try {
    vault.writeAuditEvent({
      id,
      timestamp: new Date(),
      actor: { type: 'system', id: 'managed-agents' },
      action,
      resource: { type: 'permission', id: binding.authority.permissionId },
      outcome,
      correlationId: binding.id,
      metadata: { integration: binding.location.kind === 'b-cloud' ? 'managed-agents-b-cloud' : 'managed-agents-a1',
        ...(binding.cloud ? { delegationId: binding.authority.delegationId } : {}),
        ...(action === 'revoke' ? { stage: 'archive' } : {}) },
    });
  } catch {
    throw new ManagedAgentsError('audit_unavailable');
  }
  return id;
}

function authorityOf(input: Omit<SyncOptions, keyof VaultOptions>): CredentialAuthority {
  return {
    permissionId: input.permissionId,
    delegationId: input.delegationId,
    agentId: input.agentId,
    subject: input.subject,
    provider: input.target.provider,
    scopes: [...input.scopes],
  };
}

function sameAuthority(first: CredentialAuthority, second: CredentialAuthority): boolean {
  return first.permissionId === second.permissionId && first.delegationId === second.delegationId
    && first.agentId === second.agentId && first.subject === second.subject && first.provider === second.provider
    && exactScopes(first.scopes, second.scopes);
}

/** Archive under the same deployment lock used for upload. */
async function archive(
  vault: CredVault,
  client: Anthropic,
  binding: CredentialBinding,
  save: SaveBinding,
): Promise<'archived' | 'archive_pending'> {
  const loc = binding.location;
  let pending: CredentialBinding = { ...binding, state: 'archive_pending' };
  await save(pending);
  let found: BetaManagedAgentsCredential | undefined;
  if (pending.credentialId) {
    found = await retrieveBinding(client, pending, pending.credentialId);
  } else {
    for await (const credential of client.beta.vaults.credentials.list(loc.vaultId, {
      workspace_id: loc.workspaceId, include_archived: true,
    })) {
      if (!isOwned(credential, pending)) continue;
      if (found && credential.id !== found.id) throw new ManagedAgentsError('binding_conflict');
      found = credential;
    }
  }
  if (found) {
    pending = { ...pending, credentialId: found.id };
    await save(pending);
    if (found.archived_at === null) {
      const result = await client.beta.vaults.credentials.archive(found.id, {
        vault_id: loc.vaultId, workspace_id: loc.workspaceId,
      });
      if (!isOwned(result, pending) || typeof result.archived_at !== 'string') {
        throw new ManagedAgentsError('anthropic_unavailable');
      }
    } else if (typeof found.archived_at !== 'string') {
      throw new ManagedAgentsError('anthropic_unavailable');
    }
  } else if (!pending.credentialId && pending.possibleUploads.some(({ expiresAt }) => expiresAt > Date.now())) {
    // A lost create response can precede visibility of the credential.
    recordAudit(vault, pending, 'pending', 'revoke');
    return 'archive_pending';
  }
  recordAudit(vault, pending, 'success', 'revoke');
  await save({ ...pending, state: 'archived' });
  return 'archived';
}

async function reportFailure(
  options: VaultOptions,
  failure: Parameters<NonNullable<VaultOptions['onArchiveFailure']>>[0],
): Promise<void> {
  try {
    if (options.onArchiveFailure) await options.onArchiveFailure(failure);
    else console.error('[managed-agents]', failure.code);
  } catch {
    console.error('[managed-agents] Downstream failure reporter failed');
  }
}

async function archiveSafely(
  options: VaultOptions & { vault: CredVault },
  client: Anthropic,
  binding: CredentialBinding,
  save: SaveBinding,
): Promise<'archived' | 'archive_pending' | 'archive_failed'> {
  try {
    const status = await archive(options.vault, client, binding, save);
    if (status === 'archive_pending') await reportFailure(options, { code: status, bindingId: binding.id });
    return status;
  } catch {
    try {
      recordAudit(options.vault, binding, 'error', 'revoke');
    } catch {
      console.error('[managed-agents] Archive audit unavailable');
    }
    await reportFailure(options, { code: 'archive_failed', bindingId: binding.id });
    return 'archive_failed';
  }
}

async function uploadAuthorized(
  vault: CredVault,
  binding: CredentialBinding,
  target: UploadPolicy,
  upload: CredentialBinding['possibleUploads'][number],
): Promise<boolean> {
  try {
    const { authority } = binding;
    let deadline: number | null;
    if (target.kind === 'b-cloud') {
      const { request, proxyUrl } = cloudContext(authority, target);
      if (binding.location.kind !== 'b-cloud' || binding.location.secretName !== target.secretName
        || binding.cloud?.proxyUrl !== proxyUrl || binding.cloud.expectedSessionId !== request.expectedSessionId) return false;
      deadline = await target.issuer.authorityDeadline(request, upload.authorizedAt);
    } else {
      if (binding.location.kind === 'b-cloud') return false;
      deadline = await authorize(vault, authority, target, upload.authorizedAt);
    }
    return deadline !== null && upload.expiresAt <= deadline && upload.expiresAt > Date.now();
  } catch (error) {
    if (error instanceof ManagedAgentsError) return false;
    throw error;
  }
}

function matchesMcpExpiry(expiresAt: string | null | undefined, requestedExpiry: number): boolean {
  // Date.parse drops fractional digits beyond milliseconds, which can hide an extension.
  if (typeof expiresAt !== 'string' || /\.\d{3}0*[1-9]/.test(expiresAt)) return false;
  const returnedExpiry = Date.parse(expiresAt);
  const wholeSecondExpiry = Math.floor(requestedExpiry / 1000) * 1000;
  return returnedExpiry === requestedExpiry || returnedExpiry === wholeSecondExpiry;
}

async function syncCredential(input: SyncOptions) {
  try {
    const { vault, store, workspaceId, vaultId } = input;
    const target = input.target.kind === 'b-cloud'
      ? { ...input.target } : { ...input.target, approvedScopes: [...input.target.approvedScopes] };
    const authority = authorityOf(input);
    const location: CredentialLocation = target.kind === 'b-cloud'
      ? { workspaceId, vaultId, kind: 'b-cloud', secretName: target.secretName }
      : { workspaceId, vaultId, mcpServerUrl: target.mcpServerUrl };
    const cloud = target.kind === 'b-cloud' ? cloudContext(authority, target) : undefined;
    if (target.kind !== 'b-cloud') validateTarget(target, authority);
    if (!/^wrkspc_[A-Za-z0-9]+$/.test(workspaceId) || !/^vlt_[A-Za-z0-9]+$/.test(vaultId)) {
      throw new ManagedAgentsError('invalid_configuration');
    }
    const client = quietClient(input.anthropic);
    const liveDeadline = (since: number) => target.kind === 'b-cloud'
      ? target.issuer.authorityDeadline(cloudContext(authority, target).request, since)
      : authorityDeadline(vault, authority, since);
    const canWrite = (remote: BetaManagedAgentsCredential, binding: CredentialBinding) =>
      isOwned(remote, binding) && (remote.auth.type === 'environment_variable'
        || (remote.auth.type === 'mcp_oauth' && remote.auth.refresh == null));
    const matchesPolicy = (remote: BetaManagedAgentsCredential, expiry: number) => cloud
      ? remote.auth.type === 'environment_variable'
        && remote.auth.injection_location?.header === true && remote.auth.injection_location.body === false
        && remote.auth.networking?.type === 'limited' && Array.isArray(remote.auth.networking.allowed_hosts)
        && remote.auth.networking.allowed_hosts.length === 1
        && remote.auth.networking.allowed_hosts[0] === cloud.hostname
      : remote.auth.type === 'mcp_oauth' && remote.auth.refresh == null && matchesMcpExpiry(remote.auth.expires_at, expiry);
    return await store.withLock(location, async (current, save) => {
      if (await liveDeadline(Date.now()) === null) throw new ManagedAgentsError('authority_denied');
      let remote = await activeCredential(client, location);
      if (!remote && current?.credentialId && current.state !== 'archived') {
        const pinned = await retrieveBinding(client, current, current.credentialId);
        if (pinned?.archived_at === null) remote = pinned;
      }
      if (remote && (!current || current.state === 'archived' || !canWrite(remote, current))) {
        throw new ManagedAgentsError('binding_conflict');
      }
      if (current?.state === 'archive_pending' || (current && current.state !== 'archived'
        && (!sameAuthority(current.authority, authority) || current.location.kind !== location.kind
          || current.cloud?.proxyUrl !== cloud?.proxyUrl || current.cloud?.expectedSessionId !== cloud?.request.expectedSessionId))) {
        throw new ManagedAgentsError('binding_conflict');
      }
      let binding: CredentialBinding = current && current.state !== 'archived' && (!current.credentialId || remote)
        ? current
        : { id: randomUUID(), location, authority, state: 'syncing', possibleUploads: [],
          ...(cloud ? { cloud: { proxyUrl: cloud.proxyUrl, expectedSessionId: cloud.request.expectedSessionId } } : {}) };
      if (remote && !binding.credentialId) binding = { ...binding, credentialId: remote.id };
      const since = Date.now();
      const expiresBy = target.kind === 'b-cloud' ? await liveDeadline(since) : await authorize(vault, authority, target, since);
      if (expiresBy === null) throw new ManagedAgentsError('authority_denied');
      recordAudit(vault, binding, 'pending');
      const key = credentialLocationKey(location);
      const token = target.kind === 'b-cloud'
        ? await mintCloudToken(target, { ...cloudContext(authority, target).request, expiresBy })
        : await mintToken(target, { ...authority, resource: key, expiresBy });
      const expiresAt = new Date(token.expiresAt).toISOString();
      const mcpAuth = { type: 'mcp_oauth' as const, access_token: token.access_token, expires_at: expiresAt };
      const auth = cloud ? cloudCredentialAuth(key, cloud.hostname, token.access_token)
        : { create: { ...mcpAuth, mcp_server_url: key }, update: mcpAuth };
      const credentials = client.beta.vaults.credentials;
      const header = { workspace_id: workspaceId };
      const upload = { authorizedAt: since, expiresAt: token.expiresAt };
      const recheck = async () => {
        const deadline = target.kind === 'b-cloud' ? await liveDeadline(since) : await authorize(vault, authority, target, since);
        if (deadline === null || token.expiresAt > deadline || token.expiresAt <= Date.now()) throw new ManagedAgentsError('authority_denied');
      };

      // Commit correlation and the expiry bound before a request can reach Anthropic.
      binding = {
        ...binding, state: 'syncing',
        possibleUploads: [...binding.possibleUploads.filter(({ expiresAt }) => expiresAt > Date.now()), upload],
      };
      await save(binding);
      let uploadAttempted = false;
      let unsafeCloudWrite = false;
      try {
        await recheck();
        uploadAttempted = true;
        if (!remote) {
          try {
            remote = await credentials.create(vaultId, {
              ...header, auth: auth.create, metadata: { [cloud ? cloudCorrelationKey : correlationKey]: binding.id },
            });
          } catch (error) {
            if (!(error instanceof Anthropic.ConflictError)) throw new ManagedAgentsError('anthropic_unavailable');
            remote = await activeCredential(client, location);
            if (!remote || !canWrite(remote, binding)) {
              throw new ManagedAgentsError('binding_conflict');
            }
            binding = { ...binding, credentialId: remote.id };
            await save(binding);
            await recheck();
            remote = await credentials.update(remote.id, { ...header, vault_id: vaultId, auth: auth.update });
          }
        } else {
          remote = await credentials.update(remote.id, { ...header, vault_id: vaultId, auth: auth.update });
        }
        unsafeCloudWrite = cloud !== undefined;
        if (!isOwned(remote, binding) || remote.id.includes(token.access_token) || remote.archived_at !== null
          || !matchesPolicy(remote, token.expiresAt)) {
          throw new ManagedAgentsError('anthropic_unavailable');
        }
        unsafeCloudWrite = false;
        binding = { ...binding, credentialId: remote.id, state: 'active', possibleUploads: [upload] };
        await save(binding);
        if (!await uploadAuthorized(vault, binding, target, upload)) throw new ManagedAgentsError('sync_revoked');
        const auditEventId = recordAudit(vault, binding, 'success');
        return { result: { credentialId: remote.id, key, expiresAt, auditEventId }, binding, upload };
      } catch (error) {
        const live = await liveDeadline(since).catch(() => null);
        const possibleUploadDenied = uploadAttempted
          && !await uploadsRemainAuthorized(vault, binding, target).catch(() => false);
        if (live === null || token.expiresAt > live || possibleUploadDenied
          || (error instanceof ManagedAgentsError && error.code === 'sync_revoked')) {
          await archiveSafely(input, client, binding, save);
          throw new ManagedAgentsError('sync_revoked');
        }
        if (unsafeCloudWrite || (error instanceof ManagedAgentsError && error.code === 'audit_unavailable')) {
          await archiveSafely(input, client, binding, save);
        }
        if (error instanceof ManagedAgentsError) throw new ManagedAgentsError(error.code);
        throw new ManagedAgentsError('anthropic_unavailable');
      }
    });
  } catch (error) {
    if (error instanceof ManagedAgentsError) throw new ManagedAgentsError(error.code);
    throw new ManagedAgentsError('storage_unavailable');
  }
}

export async function syncToAnthropicVault(input: SyncOptions): Promise<{
  credentialId: string; key: string; expiresAt: string; auditEventId: string;
}> {
  const { result } = await syncCredential(input);
  return result;
}

async function uploadsRemainAuthorized(
  vault: CredVault,
  binding: CredentialBinding,
  target: UploadPolicy,
): Promise<boolean> {
  if (!binding.possibleUploads.length) return false;
  for (const upload of binding.possibleUploads) {
    if (!await uploadAuthorized(vault, binding, target, upload)) return false;
  }
  return true;
}

type ArchiveResult = 'archived' | 'archive_pending' | 'archive_failed' | 'unchanged';

/** Reconcile one binding against current Cred authority, with a generation check under lock. */
export async function revokeFromAnthropicVault(options: RevocationOptions & {
  vault: CredVault;
  binding: Pick<CredentialBinding, 'id' | 'location'>;
}): Promise<ArchiveResult> {
  const { binding, store, workspaceId } = options;
  if (binding.location.workspaceId !== workspaceId) return 'unchanged';
  try {
    return await store.withLock(binding.location, async (current, save) => {
      if (!current || current.id !== binding.id || current.state === 'archived') return 'unchanged';
      if (current.state !== 'archive_pending') {
        const policy = await options.resolvePolicy(current);
        const uploadPolicy = policy && ('kind' in policy && policy.kind === 'b-cloud' ? policy
          : current.location.kind === 'b-cloud' ? null : { ...policy, mcpServerUrl: current.location.mcpServerUrl });
        if (uploadPolicy && await uploadsRemainAuthorized(options.vault, current, uploadPolicy)) return 'unchanged';
      }
      return archiveSafely(options, quietClient(options.anthropic), current, save);
    });
  } catch {
    const bindingId = /^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/.test(binding.id) ? binding.id : undefined;
    await reportFailure(options, { code: 'archive_failed', bindingId });
    return 'archive_failed';
  }
}

/** Schedule periodic scans to recover commits that happened before an observer was notified. */
export async function reconcileAnthropicVaultRevocations(
  options: RevocationOptions & { vault: CredVault },
): Promise<void> {
  try {
    for await (const binding of options.store.list(options.workspaceId)) {
      await revokeFromAnthropicVault({ ...options, binding });
    }
  } catch {
    await reportFailure(options, { code: 'reconcile_failed' });
  }
}

export function createAnthropicRevocationAdapter(options: RevocationOptions): RevocationObserver {
  // A committed delegation revocation can also place a hold on Permission-only bindings.
  return (vault) => reconcileAnthropicVaultRevocations({ ...options, vault });
}

export type SessionOptions = VaultOptions
  & Pick<SessionCreateParams, 'agent' | 'title' | 'budget' | 'initial_events' | 'metadata'>
  & {
    environmentId: SessionCreateParams['environment_id'];
    vaultIds?: readonly string[];
    sync: readonly (Omit<SyncOptions, keyof VaultOptions | 'target'> & { target: A1Target })[];
  };

export async function createSessionWithCred(input: SessionOptions): Promise<Pick<BetaManagedAgentsSession, 'id'>> {
  const vaultIds = new Set(input.vaultIds);
  if (!/^wrkspc_[A-Za-z0-9]+$/.test(input.workspaceId) || [...vaultIds].some((id) => !/^vlt_[A-Za-z0-9]+$/.test(id))) {
    throw new ManagedAgentsError('invalid_configuration');
  }
  const synced = [];
  for (const request of input.sync) {
    const { binding, upload } = await syncCredential({
      ...request, anthropic: input.anthropic, workspaceId: input.workspaceId, store: input.store,
      onArchiveFailure: input.onArchiveFailure,
    });
    vaultIds.add(request.vaultId);
    synced.push({ request, binding, upload });
  }
  try {
    const checked = [];
    for (const item of synced) {
      const authorized = await uploadAuthorized(item.request.vault, item.binding, item.request.target, item.upload);
      checked.push({ ...item, authorized });
    }
    const now = Date.now();
    const rejected = checked.filter(({ authorized, upload }) => !authorized || upload.expiresAt <= now);
    if (rejected.length) {
      for (const { request, binding } of rejected) {
        await revokeFromAnthropicVault({
          anthropic: input.anthropic, workspaceId: input.workspaceId, store: input.store,
          onArchiveFailure: input.onArchiveFailure, vault: request.vault, binding,
          resolvePolicy: () => request.target,
        });
      }
      throw new ManagedAgentsError('sync_revoked');
    }
  } catch (error) {
    if (error instanceof ManagedAgentsError) throw error;
    throw new ManagedAgentsError('storage_unavailable');
  }
  const { agent, title, budget, initial_events, metadata, environmentId, workspaceId } = input;
  try {
    const session = await quietClient(input.anthropic).beta.sessions.create({
      agent, title, budget, initial_events, metadata, environment_id: environmentId, workspace_id: workspaceId,
      vault_ids: [...vaultIds],
    });
    if (typeof session.id !== 'string' || !/^sesn_[A-Za-z0-9]+$/.test(session.id)) {
      throw new ManagedAgentsError('anthropic_unavailable');
    }
    return { id: session.id };
  } catch {
    throw new ManagedAgentsError('anthropic_unavailable');
  }
}
