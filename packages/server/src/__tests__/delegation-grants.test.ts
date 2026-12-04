import { describe, expect, it } from 'vitest';
import { createDelegationGrantStore, type PendingDelegationGrant } from '../delegation-grants.js';

const fixture = {
  agentDid: 'did:example:recipient',
  delegatorDid: 'did:example:delegator',
  service: 'example',
  userId: 'test-user',
  appClientId: 'test-client',
  scopes: ['read'],
  constraints: [],
  delegationId: 'child',
  parentDelegationId: 'parent',
  chainDepth: 1,
  receipt: 'fixture',
  lineage: ['did:example:delegator'],
  expiresAt: 2_000,
} satisfies PendingDelegationGrant;

describe('delegation grant store', () => {
  it('expires at the recorded boundary without affecting a later grant', () => {
    let now = 1_000;
    const store = createDelegationGrantStore(() => now);
    const expiresFirst = store.issue(fixture);
    const expiresLater = store.issue({ ...fixture, delegationId: 'later', expiresAt: 3_000 });

    now = 1_999;
    expect(store.peek(expiresFirst)).toEqual(fixture);
    now = 2_000;
    expect(store.peek(expiresFirst)).toBeUndefined();
    expect(store.redeem(expiresFirst)).toBeUndefined();
    expect(store.peek(expiresLater)?.delegationId).toBe('later');
  });

  it('consumes a live grant exactly once', () => {
    const store = createDelegationGrantStore(() => 1_000);
    const grant = store.issue(fixture);

    expect(store.peek(grant)).toEqual(fixture);
    expect(store.redeem(grant)).toEqual(fixture);
    expect(store.peek(grant)).toBeUndefined();
    expect(store.redeem(grant)).toBeUndefined();
  });
});
