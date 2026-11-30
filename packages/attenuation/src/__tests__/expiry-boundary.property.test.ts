/**
 * Every validity window in this package is half-open. A receipt-chain hop,
 * an agent_delegation token and a Delegation Token are usable while
 * now < exp + clockSkew, and refused at the instant exp + clockSkew and at
 * every instant after it. A token carrying nbf is usable from nbf - clockSkew.
 *
 * Fixed bugs this covers:
 * - a9b85f6 verifyDelegationChain tested now > exp + skew, so a receipt-chain
 *   hop was accepted at the instant it expired.
 * - cc5f13c verifyAgentDelegationChain tested now > exp + skew (the draft -02
 *   rule), so a token was accepted at now = exp.
 * - 80b0458 verifyDelegationToken accepted a Delegation Token at exactly exp.
 */
import { describe, expect, it } from 'vitest';
import fc from 'fast-check';
import { verifyAgentDelegationChain } from '../agent-delegation.js';
import { verifyDelegationChain, type DelegationChainHop } from '../chain-verify.js';
import { mintDelegationToken, verifyDelegationToken, type DelegationTokenClaims } from '../delegation-token.js';
import {
  ACCEPTED_ALGS,
  boundaryOffsetArb,
  resolveKey,
  signer,
  signRawChain,
  skewArb,
} from './attenuation-property-helpers.js';

const expArb = fc.integer({ min: 1_000_000, max: 2_000_000_000 });

/** Expiries from root to leaf, never increasing, as a valid chain requires. */
const chainExpiriesArb = fc
  .tuple(expArb, fc.array(fc.integer({ min: 0, max: 5 }), { minLength: 0, maxLength: 3 }))
  .map(([rootExp, steps]) => {
    const exps = [rootExp];
    for (const step of steps) exps.push(exps[exps.length - 1]! - step);
    return exps;
  });

function receiptChain(exps: readonly number[]): DelegationChainHop[] {
  return exps.map((exp, depth) => ({
    agentDid: `did:key:z6MkAgent${depth}`,
    delegationId: `del-${depth}`,
    chainDepth: depth,
    scopes: ['crm.read'],
    signatureValid: true,
    exp,
    selfHash: `hash-${depth}`,
    ...(depth > 0 ? { parentHash: `hash-${depth - 1}` } : {}),
  }));
}

describe('expiry is exclusive in every verifier', () => {
  it('a receipt-chain hop is usable only while now < exp + skew', () => {
    fc.assert(
      fc.property(chainExpiriesArb, fc.nat({ max: 3 }), skewArb, boundaryOffsetArb, (exps, pick, skew, offset) => {
        const boundary = exps[pick % exps.length]! + skew;
        const now = boundary + offset;
        const result = verifyDelegationChain(receiptChain(exps), { now, clockSkewSeconds: skew });
        const live = exps.every((exp) => now < exp + skew);
        expect(result.ok).toBe(live);
        if (!result.ok) {
          expect(result.reason).toBe('expired');
          expect(now >= exps[result.hop]! + skew).toBe(true);
        }
      }),
      { examples: [[[1_800_000_000], 0, 0, 0], [[1_800_000_000, 1_800_000_000], 1, 60, 0]] },
    );
  });

  it('a receipt chain with zero skew is refused at now = exp of any hop', () => {
    fc.assert(
      fc.property(chainExpiriesArb, fc.nat({ max: 3 }), (exps, pick) => {
        const now = exps[pick % exps.length]!;
        const result = verifyDelegationChain(receiptChain(exps), { now });
        expect(result.ok).toBe(false);
      }),
    );
  });

  it('an agent_delegation token is usable only while nbf - skew <= now < exp + skew', () => {
    fc.assert(
      fc.property(
        chainExpiriesArb,
        fc.array(fc.option(fc.integer({ min: 0, max: 6 }), { nil: undefined }), { minLength: 4, maxLength: 4 }),
        fc.nat({ max: 3 }),
        fc.boolean(),
        skewArb,
        boundaryOffsetArb,
        (exps, nbfBack, pick, aimAtNbf, skew, offset) => {
          const specs = exps.map((exp, i) => ({
            exp,
            delMaxDepth: i === 0 ? 8 : undefined,
            nbf: nbfBack[i] === undefined ? undefined : exps[exps.length - 1]! - nbfBack[i]!,
          }));
          const target = specs[pick % specs.length]!;
          const boundary = aimAtNbf && target.nbf !== undefined ? target.nbf - skew : target.exp + skew;
          const now = boundary + offset;
          const result = verifyAgentDelegationChain(signRawChain(specs), {
            acceptedAlgs: ACCEPTED_ALGS,
            resolveKey,
            now,
            clockSkewSeconds: skew,
          });
          const live = specs.every((s) => now < s.exp + skew && (s.nbf === undefined || now + skew >= s.nbf));
          expect(result.ok).toBe(live);
          if (!result.ok) expect(result.reason).toBe('expired');
        },
      ),
      { examples: [[[4600], [undefined, undefined, undefined, undefined], 0, false, 0, 0]] },
    );
  });

  it('a Delegation Token is usable only while now < exp + skew, with the default skew when none is given', () => {
    fc.assert(
      fc.property(
        expArb,
        fc.integer({ min: 1, max: 3600 }),
        fc.option(skewArb, { nil: undefined }),
        boundaryOffsetArb,
        (exp, lifetime, skew, offset) => {
          const claims: DelegationTokenClaims = {
            iss: 'https://ds.example',
            sub: 'user:alice',
            client_id: 'did:key:z6MkAgent',
            act: { sub: 'did:key:z6MkAgent' },
            authorization_details: [{ type: 'cred_delegation', provider: 'github', operations: ['repos.read'] }],
            cnf: { jkt: 'thumbprint' },
            iat: exp - lifetime,
            exp,
            jti: 'jti-1',
            consent_id: 'consent-1',
            credential_handle: 'handle-1',
            prf: ['receipt-1'],
          };
          const effectiveSkew = skew ?? 60;
          const now = exp + effectiveSkew + offset;
          const result = verifyDelegationToken(mintDelegationToken(claims, signer), {
            issuer: 'https://ds.example',
            acceptedAlgs: ACCEPTED_ALGS,
            resolveKey,
            nowSeconds: now,
            ...(skew !== undefined ? { clockSkewSeconds: skew } : {}),
          });
          expect(result.ok).toBe(offset < 0);
          if (!result.ok) expect(result.reason).toBe('expired');
        },
      ),
      { examples: [[1_800_000_000, 600, 0, 0], [1_800_000_000, 600, undefined, 0]] },
    );
  });
});
