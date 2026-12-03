/**
 * A Delegation Chain is never deeper than the tightest del_max_depth any of
 * its tokens declares: every token's depth stays below every bound stated at
 * or above it, and no token raises a bound it inherited. The producer agrees
 * with the verifier: given the verified parent chain, it mints a child
 * exactly when the extended chain would verify.
 *
 * Fixed bugs this covers:
 * - 998c224 verifyAgentDelegationChain applied only DT_0's del_max_depth, so
 *   a child's tighter bound did not limit the chain beneath it.
 * - 754e10c mintAgentDelegationToken minted a child whose depth was not
 *   below the tightest del_max_depth, a token the verifier then refused, and
 *   could not see an ancestor's bound when the parent omitted the claim.
 */
import { describe, expect, it } from 'vitest';
import fc from 'fast-check';
import { AgentDelegationMintError, mintAgentDelegationToken, verifyAgentDelegationChain } from '../agent-delegation.js';
import { ACCEPTED_ALGS, HOLDER_CNF, resolveKey, signer, signRawChain, type RawTokenSpec } from './attenuation-property-helpers.js';

const EXP = 4600;
const NOW = 2000;
const verifyOptions = { acceptedAlgs: ACCEPTED_ALGS, resolveKey, now: NOW };

const boundArb = fc.integer({ min: 1, max: 6 });

/** Per-token del_max_depth, root first. The root always states one; a child may. */
const depthBoundsArb = fc
  .tuple(boundArb, fc.array(fc.option(boundArb, { nil: undefined }), { minLength: 0, maxLength: 5 }))
  .map(([root, children]) => [root, ...children] as Array<number | undefined>);

function specsFor(bounds: ReadonlyArray<number | undefined>): RawTokenSpec[] {
  return bounds.map((delMaxDepth) => ({ exp: EXP, delMaxDepth }));
}

type Verdict = { ok: true; depthBound: number } | { ok: false; reason: 'depth_invalid' | 'not_narrower' };

/** The rule stated directly: no bound is raised, and the leaf sits below the tightest one. */
function expectedVerdict(bounds: ReadonlyArray<number | undefined>): Verdict {
  const leafDepth = bounds.length - 1;
  const rootBound = bounds[0]!;
  if (leafDepth >= rootBound) return { ok: false, reason: 'depth_invalid' };
  let tightest = rootBound;
  for (const own of bounds.slice(1)) {
    if (own === undefined) continue;
    if (own > tightest) return { ok: false, reason: 'not_narrower' };
    tightest = own;
  }
  if (leafDepth >= tightest) return { ok: false, reason: 'depth_invalid' };
  return { ok: true, depthBound: tightest };
}

describe('del_max_depth bounds the whole chain beneath it', () => {
  it('the verifier accepts a chain exactly when no bound is raised and the leaf is below the tightest bound', () => {
    fc.assert(
      fc.property(depthBoundsArb, (bounds) => {
        const expected = expectedVerdict(bounds);
        const result = verifyAgentDelegationChain(signRawChain(specsFor(bounds)), verifyOptions);
        expect(result.ok).toBe(expected.ok);
        if (result.ok && expected.ok) {
          expect(result.depth).toBe(bounds.length - 1);
          expect(result.depthBound).toBe(expected.depthBound);
        }
        if (!result.ok && !expected.ok) expect(result.reason).toBe(expected.reason);
      }),
      { examples: [[[3, 1, undefined]], [[3, 2, undefined, undefined]], [[2, undefined, undefined]]] },
    );
  });

  it('a verified chain reports the tightest bound, and that bound is above its leaf', () => {
    fc.assert(
      fc.property(depthBoundsArb, (bounds) => {
        const result = verifyAgentDelegationChain(signRawChain(specsFor(bounds)), verifyOptions);
        fc.pre(result.ok);
        if (!result.ok) return;
        const stated = bounds.filter((b): b is number => b !== undefined);
        expect(result.depthBound).toBe(Math.min(...stated));
        expect(result.depth).toBeLessThan(result.depthBound);
      }),
    );
  });

  it('the producer mints a child exactly when the extended chain verifies', () => {
    fc.assert(
      fc.property(depthBoundsArb, (bounds) => {
        const specs = specsFor(bounds);
        const raw = signRawChain(specs);
        for (let depth = 1; depth < raw.length; depth++) {
          const parentChain = verifyAgentDelegationChain(raw.slice(0, depth), verifyOptions);
          if (!parentChain.ok) return;
          const extended = verifyAgentDelegationChain(raw.slice(0, depth + 1), verifyOptions);
          let minted: string | undefined;
          let refusal: string | undefined;
          try {
            minted = mintAgentDelegationToken({
              signer,
              iss: 'https://ds.example.com',
              sub: 'user:alice',
              clientId: `did:key:z6MkAgent${depth}`,
              aud: 'https://rs.example.com',
              cnf: HOLDER_CNF,
              jti: `dt-${depth}`,
              iat: 1000,
              exp: EXP,
              scopes: ['crm.read'],
              constraints: [],
              parent: raw[depth - 1],
              chainDepthBound: parentChain.depthBound,
              ...(bounds[depth] !== undefined ? { delMaxDepth: bounds[depth] } : {}),
            });
          } catch (err) {
            if (!(err instanceof AgentDelegationMintError)) throw err;
            refusal = err.reason;
          }
          expect(minted !== undefined).toBe(extended.ok);
          if (minted !== undefined) expect(minted).toBe(raw[depth]);
          if (!extended.ok) expect(['depth_invalid', 'not_narrower']).toContain(refusal);
        }
      }),
      { examples: [[[2, undefined, undefined]], [[3, 1, undefined]], [[3, undefined, 5]]] },
    );
  });
});
