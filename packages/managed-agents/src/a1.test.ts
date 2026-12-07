import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import type { Server } from 'node:http';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createServer } from '@credninja/server';
import { CRED_DELEGATION_TYPE } from '@credninja/attenuation';
import { CredGuard, maxTtlPolicy, rateLimitPolicy, scopeFilterPolicy, timeWindowPolicy, urlAllowlistPolicy } from '@credninja/guard';
import { CredVault, type Permission } from '@credninja/vault';
import {
  createAnthropicRevocationAdapter, createSessionWithCred, reconcileAnthropicVaultRevocations,
  revokeFromAnthropicVault, syncToAnthropicVault,
  type CredentialBindingStore, type RevocationOptions, type SyncOptions,
} from './index.js';
import { approvedScope, barrier, provider, refreshSecret, resource, startHttpFixture, subject, vaultId, workspaceId } from './__tests__/http-fixture.js';
import { bindings } from './__tests__/binding-store.js';

const agentId = 'did:key:fixtureagent';
const parentAgent = 'did:key:fixtureparent';
const adminToken = `cred_admin_${randomUUID().replaceAll('-', '')}`;
const agentToken = `cred_at_${randomUUID().replaceAll('-', '')}`;
const stops: Array<() => Promise<void>> = [];

afterEach(async () => {
  for (const close of stops.splice(0).reverse()) await close();
});

async function grant(vault: CredVault, holder = agentId) {
  return vault.createPermission({
    agentId: holder, connectionId: provider, subject, createdBy: 'fixture', allowedScopes: [approvedScope],
    requiresApproval: false, delegatable: true, maxDelegationDepth: 2,
  });
}

async function setup(mode: 'vault' | 'server' | 'unobserved' = 'vault') {
  const dir = await mkdtemp(join(tmpdir(), 'cred-managed-agents-'));
  stops.push(() => rm(dir, { recursive: true, force: true }));
  const bindingDir = join(dir, 'bindings');
  await mkdir(bindingDir);
  const store = bindings(bindingDir);
  const http = await startHttpFixture();
  stops.push(http.close);
  const onArchiveFailure = vi.fn<NonNullable<RevocationOptions['onArchiveFailure']>>();
  const guard = new CredGuard({ policies: [maxTtlPolicy({ maxTtlSeconds: 8 })] });
  const options = {
    anthropic: http.anthropic, store, workspaceId, onArchiveFailure,
    resolvePolicy: () => ({ maxTtlSeconds: 30, guard }),
  };
  const onCommittedRevocation = createAnthropicRevocationAdapter(options);
  const path = join(dir, 'vault.sqlite');
  const passphrase = 'fixture-vault-passphrase';
  const credServer = mode === 'server' ? createServer({
    host: '127.0.0.1', port: 0, vaultStorage: 'sqlite', vaultPath: path, vaultPassphrase: passphrase,
    tofuStorage: 'file', tofuPath: join(dir, 'tofu.json'), redirectBaseUri: 'https://cred.fixture.test',
    adminToken, agentToken, providers: [], onCommittedRevocation,
  }) : undefined;
  const vault = credServer?.vault ?? new CredVault({
    path, passphrase, storage: 'sqlite', ...(mode === 'vault' ? { onCommittedRevocation } : {}),
  });
  await vault.store({ provider, userId: subject, accessToken: 'fixture-original-broad-access', refreshToken: refreshSecret,
    scopes: [approvedScope, 'calendar.write'] });
  const permission = await grant(vault);
  const target = {
    provider, mcpServerUrl: resource, approvedScopes: [approvedScope], maxTtlSeconds: 30,
    guard, issuer: http.issuer,
  };
  const input = { ...options, vault, vaultId, target, permissionId: permission.id, agentId, subject, scopes: [approvedScope] } satisfies SyncOptions;
  let listener: Server | undefined;
  if (credServer) {
    listener = credServer.app.listen(0, '127.0.0.1');
    await once(listener, 'listening');
    const started = listener;
    stops.push(async () => {
      const closed = once(started, 'close');
      started.close();
      started.closeAllConnections();
      await closed;
    });
  }
  async function request(path: string, token: string, init: RequestInit) {
    const address = listener?.address();
    if (!address || typeof address === 'string') throw new Error('expected fixture Cred server');
    const headers = new Headers(init.headers);
    headers.set('authorization', `Bearer ${token}`);
    return fetch(`http://127.0.0.1:${address.port}${path}`, { ...init, headers });
  }
  return {
    input, http, options, vault, permission, request,
    newStore: () => bindings(bindingDir),
    async binding() {
      for await (const record of store.list(workspaceId)) return record;
      throw new Error('expected fixture binding');
    },
    remove: (path: string, token: string) => request(path, token, { method: 'DELETE' }),
  };
}

async function lineage(vault: CredVault, child: Permission) {
  const parent = await grant(vault, parentAgent);
  const rootId = `del_${randomUUID()}`;
  const childId = `del_${randomUUID()}`;
  const scopes = [approvedScope];
  const details = [{ type: CRED_DELEGATION_TYPE, provider, operations: scopes }];
  const expiry = new Date(Date.now() + 60_000).toISOString();
  const consent = await vault.recordConsent({
    id: `consent_${randomUUID()}`, subject, agentDid: parentAgent, service: provider, capabilities: details,
    source: 'permission', approvedBy: 'fixture', expiresAt: expiry, chainContext: {},
  });
  for (const [id, parentId, holder, depth] of [
    [rootId, null, parent, 0] as const,
    [childId, rootId, child, 1] as const,
  ]) {
    await vault.recordDelegation({
      id, parentId, service: provider, userId: subject, agentDid: holder.agentId, expiresAt: expiry, chainDepth: depth,
      grant: {
        credentialHandle: 'fixture-handle', consentId: consent.id, jkt: 'fixture-jkt', appClientId: 'fixture',
        scopes, authorizationDetails: details, permissionId: holder.id, permissionIds: [holder.id],
      },
    });
  }
  return { rootId, childId, consentId: consent.id };
}

describe('Managed Agents A1 HTTP boundaries', () => {
  it('creates and updates one paginated credential with upstream-enforced scope, resource, subject and expiry', async () => {
    const f = await setup();
    f.http.addCredential('vcrd_OffPage', 'https://unrelated.example.test/mcp');
    const before = Date.now();
    const initial = await syncToAnthropicVault(f.input);
    const repeated = await syncToAnthropicVault({ ...f.input, store: f.newStore() });
    expect(repeated.credentialId).toBe(initial.credentialId);
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'update']);
    expect(Date.parse(initial.expiresAt)).toBeLessThanOrEqual(before + 8_250);
    const payload = f.http.writes[1].body;
    expect(payload.auth).toEqual({
      type: 'mcp_oauth', access_token: expect.stringMatching(/^fixture-access-/), expires_at: repeated.expiresAt,
    });
    expect((await f.http.exercise(repeated.credentialId)).status).toBe(200);
    expect((await f.http.exercise(repeated.credentialId, { scope: 'calendar.write' })).status).toBe(403);
    expect((await f.http.exercise(repeated.credentialId, { resource: 'https://other.example.test/mcp' })).status).toBe(403);
    expect((await f.http.exercise(repeated.credentialId, { subject: 'other' })).status).toBe(403);
    f.http.settings.exerciseTimeOffset = 8_100;
    expect((await f.http.exercise(repeated.credentialId)).status).toBe(403);
    const audit = f.vault.queryAuditEvents({ resourceId: f.permission.id });
    expect(audit.find((event) => event.id === repeated.auditEventId)?.outcome).toBe('success');
    const surfaced = JSON.stringify({ audit, initial, repeated, logs: f.http.logs, binding: await f.binding() });
    expect(surfaced).not.toContain(refreshSecret);
    expect(surfaced).not.toContain('fixture-original-broad-access');
    for (const accessToken of f.http.issued.keys()) expect(surfaced).not.toContain(accessToken);
  });

  it('recovers a matching duplicate-key 409 only after a second lookup', async () => {
    const f = await setup();
    f.http.addCredential('vcrd_OffPage', 'https://unrelated.example.test/mcp');
    f.http.settings.create = 'conflict-after-create';
    const result = await syncToAnthropicVault(f.input);
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'update']);
    expect(f.http.writes.every((entry) => entry.id === result.credentialId)).toBe(true);
    expect(f.http.requests.filter((entry) => entry.startsWith('GET '))).toHaveLength(3);
  });

  it('serializes concurrent syncs across store clients on the same vault and key', async () => {
    const f = await setup();
    f.http.settings.uploadBarrier = barrier();
    const first = syncToAnthropicVault(f.input);
    await f.http.settings.uploadBarrier.entered;
    const second = syncToAnthropicVault({ ...f.input, store: f.newStore() });
    f.http.settings.uploadBarrier.release();
    const [initial, repeated] = await Promise.all([first, second]);
    expect(initial.credentialId).toBe(repeated.credentialId);
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'update']);
  });

  it('leaves a same-key collision untouched, including when it appears on create', async () => {
    const f = await setup();
    f.http.addCredential('vcrd_Unrelated', resource);
    await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({ code: 'binding_conflict' });
    expect(f.http.writes).toEqual([]);
    f.http.credentials.clear();
    f.http.settings.mintBarrier = barrier();
    const sync = syncToAnthropicVault(f.input);
    await f.http.settings.mintBarrier.entered;
    f.http.addCredential('vcrd_Unrelated', resource);
    f.http.settings.mintBarrier.release();
    await expect(sync).rejects.toMatchObject({ code: 'binding_conflict' });
    const binding = await f.binding();
    expect((await f.vault.revokePermission(f.permission.id))?.id).toBe(f.permission.id);
    expect(await revokeFromAnthropicVault({ ...f.options, vault: f.vault, binding })).toBe('archive_pending');
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create']);
    expect(f.http.credentials.get('vcrd_Unrelated')?.archived_at).toBeNull();
  });

  it('finds an interrupted upload after a missed observer and archives using persistent correlation', async () => {
    const f = await setup('unobserved');
    f.http.settings.create = 'lost-after-create';
    await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({ code: 'anthropic_unavailable' });
    expect((await f.binding()).credentialId).toBeUndefined();
    await f.vault.revokePermission(f.permission.id);
    await reconcileAnthropicVaultRevocations({ ...f.options, vault: f.vault, store: f.newStore() });
    expect((await f.binding()).state).toBe('archived');
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'archive']);
  });

  it('retries a local Permission archive without touching a replacement or reopening the old binding', async () => {
    const f = await setup();
    const initial = await syncToAnthropicVault(f.input);
    const previous = await f.binding();
    f.http.settings.archiveFails = true;
    expect((await f.vault.revokePermission(f.permission.id))?.id).toBe(f.permission.id);
    expect(await f.vault.getPermissionById(f.permission.id)).toBeNull();
    await vi.waitFor(() => expect(f.options.onArchiveFailure).toHaveBeenCalledWith({ code: 'archive_failed', bindingId: previous.id }));
    expect((await f.binding()).state).toBe('archive_pending');
    f.http.settings.archiveFails = false;
    // Simulate an already archived bound ID and a different owner replacing the key.
    const old = f.http.credentials.get(initial.credentialId);
    if (!old) throw new Error('expected remote credential');
    old.archived_at = new Date().toISOString();
    f.http.addCredential('vcrd_Replacement', resource, old.metadata);
    await reconcileAnthropicVaultRevocations({ ...f.options, vault: f.vault, store: f.newStore() });
    expect((await f.binding()).state).toBe('archived');
    expect(await revokeFromAnthropicVault({ ...f.options, vault: f.vault, binding: previous })).toBe('unchanged');
    expect(f.http.credentials.get('vcrd_Replacement')?.archived_at).toBeNull();
    expect(f.http.writes.filter(({ operation }) => operation === 'archive').map(({ id }) => id)).toEqual([initial.credentialId]);
  });

  it('archives a successful in-flight upload when local revocation commits before the response', async () => {
    const f = await setup();
    f.http.settings.uploadBarrier = barrier();
    const sync = syncToAnthropicVault(f.input);
    await f.http.settings.uploadBarrier.entered;
    expect((await f.binding()).state).toBe('syncing');
    await f.vault.revokePermission(f.permission.id);
    expect(await f.vault.getPermissionById(f.permission.id)).toBeNull();
    f.http.settings.uploadBarrier.release();
    await expect(sync).rejects.toMatchObject({ code: 'sync_revoked' });
    expect((await f.binding()).state).toBe('archived');
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'archive']);
    await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({ code: 'authority_denied' });
    expect(f.http.issued.size).toBe(1);
  });

  it('refuses upload when live authority is narrowed during issuance', async () => {
    const f = await setup();
    f.http.settings.mintBarrier = barrier();
    const sync = syncToAnthropicVault(f.input);
    await f.http.settings.mintBarrier.entered;
    await f.vault.updatePermission(f.permission.id, { allowedScopes: [] });
    f.http.settings.mintBarrier.release();
    await expect(sync).rejects.toMatchObject({ code: 'sync_revoked' });
    expect(f.http.writes).toEqual([]);
  });

  it('applies a changed Guard ceiling before upload', async () => {
    const f = await setup();
    f.http.settings.mintBarrier = barrier();
    const sync = syncToAnthropicVault(f.input);
    await f.http.settings.mintBarrier.entered;
    f.input.target.guard.addPolicy(maxTtlPolicy({ maxTtlSeconds: 1 }));
    f.http.settings.mintBarrier.release();
    await expect(sync).rejects.toMatchObject({ code: 'authority_denied' });
    expect(f.http.writes).toEqual([]);
  });

  it('archives the child from a real local delegation cascade', async () => {
    const f = await setup();
    const ids = await lineage(f.vault, f.permission);
    const synced = await syncToAnthropicVault({ ...f.input, delegationId: ids.childId });
    const result = await f.vault.revokeDelegations({ delegationIds: [ids.rootId] });
    expect(result.revokedIds).toEqual([ids.rootId, ids.childId]);
    await vi.waitFor(async () => expect((await f.binding()).state).toBe('archived'));
    expect(f.http.credentials.get(synced.credentialId)?.archived_at).toEqual(expect.any(String));
  });

  it('preserves the admin response and audit when Anthropic fails, then completes archive on retry', async () => {
    const f = await setup('server');
    const synced = await syncToAnthropicVault(f.input);
    f.http.settings.archiveFails = true;
    const removed = await f.remove(`/admin/permissions/${f.permission.id}`, adminToken);
    expect(removed.status).toBe(204);
    expect(f.vault.queryAuditEvents({ action: 'revoke', actorId: 'admin', resourceId: f.permission.id })).toHaveLength(1);
    await vi.waitFor(() => expect(f.options.onArchiveFailure).toHaveBeenCalled());
    expect((await f.binding()).state).toBe('archive_pending');
    f.http.settings.archiveFails = false;
    await reconcileAnthropicVaultRevocations({ ...f.options, vault: f.vault, store: f.newStore() });
    expect(f.http.credentials.get(synced.credentialId)?.archived_at).toEqual(expect.any(String));
    await reconcileAnthropicVaultRevocations({ ...f.options, vault: f.vault, store: f.newStore() });
    expect(f.http.writes.filter(({ operation }) => operation === 'archive')).toHaveLength(2);
    const attempts = f.vault.queryAuditEvents({
      action: 'revoke', actorId: 'managed-agents', resourceId: f.permission.id,
    });
    expect(attempts).toHaveLength(2);
    expect(attempts).toEqual(expect.arrayContaining([
      expect.objectContaining({ outcome: 'error', metadata: expect.objectContaining({ stage: 'archive' }) }),
      expect.objectContaining({ outcome: 'success', metadata: expect.objectContaining({ stage: 'archive' }) }),
    ]));
    expect(attempts.every((event) => event.correlationId === attempts[0]?.correlationId)).toBe(true);
    expect(JSON.stringify({ archiveReports: f.options.onArchiveFailure.mock.calls, audits: f.vault.queryAuditEvents({}),
      sdkLogs: f.http.logs })).not.toContain(refreshSecret);
  });

  it('archives an in-flight upload if the Guard ceiling is shortened before the response', async () => {
    const f = await setup();
    f.http.settings.uploadBarrier = barrier();
    const sync = syncToAnthropicVault(f.input);
    await f.http.settings.uploadBarrier.entered;
    f.input.target.guard.addPolicy(maxTtlPolicy({ maxTtlSeconds: 1 }));
    f.http.settings.uploadBarrier.release();
    await expect(sync).rejects.toMatchObject({ code: 'sync_revoked' });
    expect((await f.binding()).state).toBe('archived');
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'archive']);
  });

  it('reconciles a lost upload response against a Guard change before returning', async () => {
    const f = await setup();
    f.http.settings.create = 'lost-after-create';
    f.http.settings.uploadBarrier = barrier();
    const sync = syncToAnthropicVault(f.input);
    await f.http.settings.uploadBarrier.entered;
    f.input.target.guard.addPolicy(maxTtlPolicy({ maxTtlSeconds: 1 }));
    f.http.settings.uploadBarrier.release();
    await expect(sync).rejects.toMatchObject({ code: 'sync_revoked' });
    expect((await f.binding()).state).toBe('archived');
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'archive']);
  });

  it.each(['vault', 'server'] as const)('archives a delegation credential after consent revocation via %s', async (mode) => {
    const f = await setup(mode);
    const ids = await lineage(f.vault, f.permission);
    const synced = await syncToAnthropicVault({ ...f.input, delegationId: ids.childId });
    if (mode === 'server') {
      const response = await f.request('/admin/consents/revoke', adminToken, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ consent_ids: [ids.consentId] }),
      });
      expect(response.status).toBe(200);
      expect(await response.json()).toMatchObject({ revoked_count: 1, revoked_ids: [ids.consentId] });
      expect(f.vault.queryAuditEvents({ action: 'revoke', resourceId: 'consents' })).toHaveLength(1);
    } else {
      await expect(f.vault.revokeConsents({ consentIds: [ids.consentId] }, 'fixture')).resolves.toEqual([ids.consentId]);
    }
    await vi.waitFor(async () => expect((await f.binding()).state).toBe('archived'));
    expect(f.http.credentials.get(synced.credentialId)?.archived_at).toEqual(expect.any(String));
  });

  it('reconciles an existing token against the current deployment Guard', async () => {
    const f = await setup();
    const synced = await syncToAnthropicVault(f.input);
    f.input.target.guard.addPolicy(maxTtlPolicy({ maxTtlSeconds: 1 }));
    await reconcileAnthropicVaultRevocations({ ...f.options, vault: f.vault });
    expect((await f.binding()).state).toBe('archived');
    expect(f.http.credentials.get(synced.credentialId)?.archived_at).toEqual(expect.any(String));
  });

  it('archives a Permission-only binding affected by a real server delegation hold', async () => {
    const f = await setup('server');
    const ids = await lineage(f.vault, f.permission);
    const synced = await syncToAnthropicVault(f.input);
    const response = await f.remove(`/api/v1/delegations/${ids.childId}?user_id=${subject}`, agentToken);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ revoked_count: 1, revoked_ids: [ids.childId] });
    await vi.waitFor(async () => expect((await f.binding()).state).toBe('archived'));
    expect(f.http.credentials.get(synced.credentialId)?.archived_at).toEqual(expect.any(String));
  });

  it.each(['vault', 'server'] as const)('archives a Permission-only credential after agent revocation via %s', async (mode) => {
    const f = await setup(mode);
    const recordId = 'agt_managed_agents';
    const now = new Date().toISOString();
    await f.vault.registerAgent({
      id: recordId, did: agentId, name: 'Managed Agents fixture', fingerprint: 'fixture-fingerprint',
      scopeCeiling: [], status: 'active', createdBy: 'fixture', createdAt: now, updatedAt: now,
    });
    const synced = await syncToAnthropicVault(f.input);

    if (mode === 'server') {
      const response = await f.remove(`/admin/agents/${recordId}`, adminToken);
      expect(response.status).toBe(204);
      expect(f.vault.queryAuditEvents({ action: 'revoke', resourceId: recordId })[0]?.metadata?.revokedCount).toBe(0);
    } else {
      expect((await f.vault.revokeAgentCascade(recordId)).revokedIds).toEqual([]);
    }
    expect((await f.vault.getAgent(recordId))?.status).toBe('revoked');
    await vi.waitFor(async () => expect((await f.binding()).state).toBe('archived'));
    expect(f.http.credentials.get(synced.credentialId)?.archived_at).toEqual(expect.any(String));
  });

  it('uses the committed child IDs and audit from the real server cascade', async () => {
    const f = await setup('server');
    const ids = await lineage(f.vault, f.permission);
    const synced = await syncToAnthropicVault({ ...f.input, delegationId: ids.childId });
    const response = await f.remove(`/api/v1/delegations/${ids.rootId}?user_id=${subject}`, agentToken);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ revoked_count: 2, revoked_ids: [ids.rootId, ids.childId] });
    expect(f.vault.queryAuditEvents({ action: 'revoke' }).map((event) => event.metadata?.delegationId))
      .toEqual(expect.arrayContaining([ids.rootId, ids.childId]));
    await vi.waitFor(async () => expect((await f.binding()).state).toBe('archived'));
    expect(f.http.credentials.get(synced.credentialId)?.archived_at).toEqual(expect.any(String));
  });

  it.each(['deny', 'overlong', 'wrong-scope', 'wrong-resource', 'wrong-subject', 'wrong-provider', 'expired'] as const)(
    'withholds upload when the issuer returns %s',
    async (failure) => {
      const f = await setup();
      f.http.settings.issuer = failure;
      await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({
        code: failure === 'deny' ? 'issuer_denied' : 'issuer_authority_mismatch',
        message: failure === 'deny' ? 'issuer_denied' : 'issuer_authority_mismatch',
      });
      expect(f.http.writes).toEqual([]);
    },
  );

  it('denies nonmatching subject, provider, scopes, approval-only Permission, and the configured Guard', async () => {
    const f = await setup();
    await expect(syncToAnthropicVault({ ...f.input, subject: 'other' })).rejects.toMatchObject({ code: 'authority_denied' });
    await expect(syncToAnthropicVault({ ...f.input, target: { ...f.input.target, provider: 'other' } }))
      .rejects.toMatchObject({ code: 'authority_denied' });
    await expect(syncToAnthropicVault({ ...f.input, scopes: ['calendar.write'] })).rejects.toMatchObject({ code: 'invalid_configuration' });
    await f.vault.updatePermission(f.permission.id, { requiresApproval: true });
    await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({ code: 'authority_denied' });
    await f.vault.updatePermission(f.permission.id, { requiresApproval: false });
    f.input.target.guard.addPolicy(scopeFilterPolicy({ allowedScopes: { [provider]: ['calendar.write'] } }));
    await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({ code: 'guard_denied' });
    expect(f.http.issued.size).toBe(0);
  });

  it('accepts the supported built-in credential authority policies', async () => {
    const f = await setup();
    const { guard } = f.input.target;
    guard.addPolicy(scopeFilterPolicy({ allowedScopes: { [provider]: [approvedScope] } }));
    guard.addPolicy(timeWindowPolicy({ allowedHours: { start: 0, end: 24 } }));
    guard.addPolicy(urlAllowlistPolicy({ allowedUrls: { [provider]: [resource] } }));

    await expect(syncToAnthropicVault(f.input)).resolves.toMatchObject({ key: resource });
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create']);
  });

  it('refuses a custom policy with a built-in credential policy name', async () => {
    const f = await setup();
    const evaluate = vi.fn(() => ({ decision: 'ALLOW' as const, policy: 'url-allowlist' }));
    f.input.target.guard.addPolicy({ name: 'url-allowlist', evaluate });

    await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({ code: 'guard_denied' });
    expect(evaluate).not.toHaveBeenCalled();
    expect(f.http.issued.size).toBe(0);
    expect(f.http.writes).toHaveLength(0);
  });

  it('refuses a built-in request limiter for direct upstream credentials', async () => {
    const f = await setup();
    f.input.target.guard.addPolicy(rateLimitPolicy({ maxRequests: 1, windowMs: 60_000 }));

    await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({ code: 'guard_denied' });
    expect(f.http.issued.size).toBe(0);
    expect(f.http.writes).toHaveLength(0);
  });

  it('applies the current subject Permission for each alias before minting', async () => {
    const f = await setup();
    const recordId = 'agt_managed_agents';
    const now = new Date().toISOString();
    await f.vault.registerAgent({
      id: recordId, did: agentId, name: 'Managed Agents fixture', fingerprint: 'fixture-fingerprint',
      scopeCeiling: [], status: 'active', createdBy: 'fixture', createdAt: now, updatedAt: now,
    });
    const alias = await grant(f.vault, recordId);
    await f.vault.updatePermission(alias.id, { allowedScopes: [] });
    await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({ code: 'authority_denied' });
    await f.vault.updatePermission(alias.id, { allowedScopes: [approvedScope], requiresApproval: true });
    await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({ code: 'authority_denied' });
    expect(f.http.issued.size).toBe(0);

    await f.vault.updatePermission(alias.id, { requiresApproval: false });
    await expect(syncToAnthropicVault(f.input)).resolves.toMatchObject({ key: resource });
    await f.vault.revokePermission(alias.id);
    await vi.waitFor(async () => expect((await f.binding()).state).toBe('archived'));
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'archive']);
  });

  it.each(['vault', 'server'] as const)('archives immediately when its Permission TTL is shortened via %s', async (mode) => {
    const f = await setup(mode);
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const synced = await syncToAnthropicVault(f.input);
      expect(Date.parse(synced.expiresAt)).toBeGreaterThan(Date.now() + 2000);
      await reconcileAnthropicVaultRevocations({ ...f.options, vault: f.vault });
      expect((await f.binding()).state).toBe('active');
      if (mode === 'server') {
        const response = await f.request(`/admin/permissions/${f.permission.id}`, adminToken, {
          method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ttlOverride: 2 }),
        });
        expect(response.status).toBe(200);
      } else {
        await f.vault.updatePermission(f.permission.id, { ttlOverride: 2 });
      }
      await vi.waitFor(async () => expect((await f.binding()).state).toBe('archived'));
      expect(f.http.credentials.get(synced.credentialId)?.archived_at).toEqual(expect.any(String));
      expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'archive']);
    } finally {
      vi.useRealTimers();
    }
  });

  it('archives after a committed scope narrowing even when the admin audit write fails', async () => {
    const f = await setup('server');
    const synced = await syncToAnthropicVault(f.input);
    const audit = vi.spyOn(f.vault, 'writeAuditEvent').mockImplementationOnce(() => {
      throw new Error('fixture audit write unavailable');
    });
    try {
      const response = await f.request(`/admin/permissions/${f.permission.id}`, adminToken, {
        method: 'PATCH', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ allowedScopes: [] }),
      });
      expect(response.status).toBe(500);
      expect(await f.vault.getPermissionById(f.permission.id)).toMatchObject({ allowedScopes: [] });
      await vi.waitFor(async () => expect((await f.binding()).state).toBe('archived'));
      expect(f.http.credentials.get(synced.credentialId)?.archived_at).toEqual(expect.any(String));
    } finally {
      audit.mockRestore();
    }
  });

  it.each(['vault', 'server'] as const)('archives a Permission-only credential after disconnect via %s', async (mode) => {
    const f = await setup(mode);
    const synced = await syncToAnthropicVault(f.input);
    if (mode === 'server') {
      const response = await f.remove(`/api/v1/connections/${provider}?user_id=${subject}`, agentToken);
      expect(response.status).toBe(204);
    } else {
      await f.vault.delete({ provider, userId: subject });
    }
    await vi.waitFor(async () => expect((await f.binding()).state).toBe('archived'));
    expect(f.http.credentials.get(synced.credentialId)?.archived_at).toEqual(expect.any(String));
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'archive']);
  });

  it('redacts upstream errors even with SDK debug logging configured', async () => {
    const f = await setup();
    f.http.settings.create = 'error';
    await expect(syncToAnthropicVault(f.input)).rejects.toMatchObject({
      message: 'anthropic_unavailable', code: 'anthropic_unavailable',
    });
    const surfaced = JSON.stringify({ logs: f.http.logs, audit: f.vault.queryAuditEvents({}), binding: await f.binding() });
    expect(surfaced).not.toContain(refreshSecret);
    for (const token of f.http.issued.keys()) expect(surfaced).not.toContain(token);
  });

  it('creates a session after required syncs and deduplicates vault IDs', async () => {
    const f = await setup();
    const options = {
      ...f.options, agent: 'agent_Fixture', environmentId: 'env_Fixture',
      vaultIds: ['vlt_Extra', vaultId, 'vlt_Extra'], sync: [f.input, { ...f.input, vaultId: 'vlt_Other' }],
    };
    await expect(createSessionWithCred(options)).resolves.toEqual({ id: 'sesn_Fixture' });
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'create', 'session']);
    expect(f.http.writes.at(-1)?.body).toMatchObject({
      agent: 'agent_Fixture', environment_id: 'env_Fixture', vault_ids: ['vlt_Extra', vaultId, 'vlt_Other'],
    });
    await f.vault.revokePermission(f.permission.id);
    await expect(createSessionWithCred(options)).rejects.toMatchObject({ code: 'authority_denied' });
    expect(f.http.writes.filter(({ operation }) => operation === 'session')).toHaveLength(1);
    await reconcileAnthropicVaultRevocations({ ...f.options, vault: f.vault });
  });

  it('creates a session after the vault truncates a credential expiry to whole seconds', async () => {
    const f = await setup();
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.setSystemTime(Math.floor(Date.now() / 1000) * 1000 + 137);
      f.http.settings.mcpExpiryResponse = (expiresAt) => expiresAt.replace(/\.\d{3}Z$/, '.000Z');
      await expect(createSessionWithCred({
        ...f.options, agent: 'agent_Fixture', environmentId: 'env_Fixture', sync: [f.input],
      })).resolves.toEqual({ id: 'sesn_Fixture' });
      expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'session']);
      expect(f.http.writes[0]?.body).toMatchObject({ auth: { expires_at: expect.stringMatching(/\.137Z$/) } });
      expect(f.http.credentials.get(f.http.writes[0]?.id ?? '')?.auth.expires_at).toMatch(/\.000Z$/);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ['one millisecond', (expiresAt: string) => new Date(Date.parse(expiresAt) + 1).toISOString()],
    ['less than one millisecond', (expiresAt: string) => expiresAt.replace(/Z$/, '1Z')],
  ] as const)('refuses to create a session when the vault extends the credential expiry by %s', async (_, extend) => {
    const f = await setup();
    f.http.settings.mcpExpiryResponse = extend;
    await expect(createSessionWithCred({
      ...f.options, agent: 'agent_Fixture', environmentId: 'env_Fixture', sync: [f.input],
    })).rejects.toMatchObject({ code: 'anthropic_unavailable' });
    expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create']);
  });

  it.each([false, true])('refuses and reconciles a token outside the final session authority check (archive failure %s)', async (archiveFails) => {
    const f = await setup();
    f.http.settings.archiveFails = archiveFails;
    const original = f.options.store;
    const store: CredentialBindingStore = {
      ...original,
      async withLock(location, run) {
        const result = await original.withLock(location, run);
        await f.vault.updatePermission(f.permission.id, { expiresAt: new Date(Date.now() + 1000) });
        return result;
      },
    };

    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      await expect(createSessionWithCred({
        ...f.options, store, agent: 'agent_Fixture', environmentId: 'env_Fixture', sync: [f.input],
      })).rejects.toMatchObject({ code: 'sync_revoked' });
      expect(f.http.writes.map(({ operation }) => operation)).toEqual(['create', 'archive']);
      expect((await f.binding()).state).toBe(archiveFails ? 'archive_pending' : 'archived');
    } finally {
      vi.useRealTimers();
    }
  });
});
