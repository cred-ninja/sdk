import type { CredVault } from './vault.js';

export type CommittedRevocation =
  | { kind: 'agent'; agentId: string }
  | { kind: 'consents'; consentIds: readonly string[] }
  | { kind: 'permission'; permissionId: string }
  | { kind: 'permission_changed'; permissionId: string }
  | { kind: 'connection'; provider: string; userId: string }
  | { kind: 'delegations'; delegationIds: readonly string[] };

export type RevocationObserver = (vault: CredVault, event: CommittedRevocation) => void | Promise<void>;

/** Downstream work is independent of committed Cred revocation and its audit. */
export function notifyCommittedRevocation(
  observer: RevocationObserver | undefined,
  vault: CredVault,
  event: CommittedRevocation,
): void {
  if (!observer) return;
  void Promise.resolve().then(() => observer(vault, event)).catch(() => {
    console.error('[revocation] Downstream observer failed');
  });
}
