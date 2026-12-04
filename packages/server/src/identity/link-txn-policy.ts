import type { Connection } from '@credninja/protocol';
import type { LinkTxnTokenPolicy } from '../config.js';
import { txnTokenExpired, type TxnTokenTrust, type VerifiedTxnToken } from './txn-token.js';
import type { VerifiedExternalIdentity } from './types.js';
import { validateWorkloadIdentifier } from './wimse.js';

export interface ConfiguredLinkTxnPolicy extends Omit<LinkTxnTokenPolicy, 'subjects'> {
  trustDomain: string;
  subjects: ReadonlyMap<string, string>;
}

export function configureLinkTxnPolicies(
  configured: readonly LinkTxnTokenPolicy[],
  trust: Readonly<Record<string, TxnTokenTrust>> | undefined,
  linkEnabled: boolean,
): readonly ConfiguredLinkTxnPolicy[] {
  if (configured.length > 0 && !linkEnabled) throw new Error('linkTxnTokens requires Cred Link');

  const policies: ConfiguredLinkTxnPolicy[] = [];
  for (const policy of configured) {
    const { clientId, agentId } = policy;
    if (!clientId?.trim() || !agentId?.trim()) {
      throw new Error('linkTxnTokens requires a clientId and agentId');
    }
    const { trustDomain, identifier: workloadSubject } = validateWorkloadIdentifier(policy.workloadSubject);
    if (!trust?.[trustDomain]?.userSubject) {
      throw new Error('linkTxnTokens requires Txn-Token user subject trust for its workload domain');
    }
    if (policies.some((p) => p.clientId === clientId && (p.agentId === agentId || p.workloadSubject === workloadSubject))) {
      throw new Error('linkTxnTokens has a duplicate agent or workload for this client');
    }
    const subjects = new Map(Object.entries(policy.subjects));
    if (subjects.size === 0 || [...subjects].some(([user, subject]) =>
      !user.trim() || typeof subject !== 'string' || !subject.trim())) {
      throw new Error('linkTxnTokens requires a non-empty mapping of transaction users to Link subjects');
    }
    policies.push({ clientId, agentId, workloadSubject, trustDomain, subjects });
  }
  return policies;
}

type VerifiedTransaction = { token: VerifiedTxnToken; trust: TxnTokenTrust };

export function checkLinkTxnSubject(
  policy: ConfiguredLinkTxnPolicy,
  connection: Pick<Connection, 'client_id' | 'subject' | 'subject_type'>,
  identity: VerifiedExternalIdentity | undefined,
  txn: VerifiedTransaction | undefined,
): { txn: VerifiedTransaction } | { error: string; message: string } {
  if (!txn) return { error: 'txn_token_required', message: 'This Link agent requires a bound Txn-Token' };
  if (identity?.kind !== 'wimse' || identity.subject !== policy.workloadSubject || identity.trustDomain !== policy.trustDomain) {
    return { error: 'txn_workload_mismatch', message: 'This workload is not configured for this Link agent' };
  }
  if (txnTokenExpired(txn.token.exp, txn.trust)) {
    return { error: 'txn_token_expired', message: 'The transaction expired before credentials could be used' };
  }
  if (txn.token.userId === undefined) {
    return { error: 'txn_autonomous', message: 'This transaction names no user, so it cannot use a Link connection' };
  }
  if (connection.client_id !== policy.clientId || connection.subject_type !== 'user'
    || policy.subjects.get(txn.token.userId) !== connection.subject) {
    return { error: 'txn_user_mismatch', message: 'The transaction does not name this Link connection\'s user' };
  }
  return { txn };
}
