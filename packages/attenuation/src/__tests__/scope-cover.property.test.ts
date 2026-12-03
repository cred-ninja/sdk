/**
 * Scope coverage is one-directional and stops at the dot boundary. A granted
 * wildcard covers the literals and longer wildcards beneath its prefix at any
 * depth; nothing covers a wildcard above it, a sibling that merely shares
 * leading characters, an opaque provider scope or a malformed string. Any
 * non-blank scope covers itself, whatever its class, so a legacy grant can
 * always be renewed through the default-request path. A sub-delegation never
 * holds a scope its parent and the delegate's Permission do not both cover.
 *
 * Fixed bugs this covers:
 * - docs/solutions/conformance/scope-subsumption-review-checklist.md records
 *   the defects found when wildcard subsumption was introduced: coverage that
 *   ran in both directions, a prefix test without the dot boundary (crm.*
 *   covering crmx.read, crm and crm.), and malformed legacy scopes that no
 *   longer covered themselves, which broke renewal of existing chains.
 */
import { describe, expect, it } from 'vitest';
import fc from 'fast-check';
import {
  classifyScope,
  DelegationChainError,
  scopeCoveredBy,
  scopeCovers,
  validateSubDelegation,
} from '../delegation-chain.js';
import type { ValidateSubDelegationInput } from '../types.js';
import {
  coveredByArb,
  literalScopeArb,
  malformedScopeArb,
  modelCoveredBy,
  modelCovers,
  oddBeneathArb,
  opaqueScopeArb,
  scopeArb,
  scopePairArb,
  wildcardScopeArb,
  type ModelScope,
} from './attenuation-property-helpers.js';

const scopeListArb = fc.array(scopeArb, { minLength: 0, maxLength: 4 });

function subDelegation(
  parentScopes: readonly ModelScope[],
  allowedScopes: readonly ModelScope[],
  requestedScopes: readonly ModelScope[] | undefined,
): ValidateSubDelegationInput {
  return {
    parent: {
      delegationId: 'del-parent',
      agentDid: 'did:key:z6MkParent',
      service: 'crm',
      userId: 'user-1',
      appClientId: 'app-1',
      scopesGranted: parentScopes.map((s) => s.text),
      chainDepth: 0,
    },
    childAgentDid: 'did:key:z6MkChild',
    service: 'crm',
    userId: 'user-1',
    appClientId: 'app-1',
    ...(requestedScopes !== undefined ? { requestedScopes: requestedScopes.map((s) => s.text) } : {}),
    permission: { allowedScopes: allowedScopes.map((s) => s.text), delegatable: true, maxDelegationDepth: 3 },
  };
}

describe('scope grammar', () => {
  it('classifies every generated scope as the class it was built as', () => {
    fc.assert(
      fc.property(scopeArb, (scope) => {
        expect(classifyScope(scope.text)).toBe(scope.kind);
      }),
    );
  });
});

describe('scopeCovers', () => {
  it('agrees with coverage decided from the scope structure', () => {
    fc.assert(
      fc.property(scopePairArb, ([granted, requested]) => {
        expect(scopeCovers(granted.text, requested.text)).toBe(modelCovers(granted, requested));
      }),
      {
        examples: [
          [[{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }, { kind: 'literal', text: 'crmx.read', segments: ['crmx', 'read'] }]],
          [[{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }, { kind: 'opaque', text: 'crm', segments: [] }]],
          [[{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }, { kind: 'opaque', text: 'crm.', segments: [] }]],
          [[{ kind: 'literal', text: 'crm.contacts.read', segments: ['crm', 'contacts', 'read'] }, { kind: 'wildcard', text: 'crm.*', segments: ['crm'] }]],
          [[{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }, { kind: 'literal', text: 'crm.contacts.read', segments: ['crm', 'contacts', 'read'] }]],
        ],
      },
    );
  });

  it('a wildcard covers every literal and longer wildcard beneath it, and none of them covers it back', () => {
    fc.assert(
      fc.property(wildcardScopeArb, fc.oneof(literalScopeArb, wildcardScopeArb), (wildcard, tail) => {
        const descendantSegments = [...wildcard.segments, ...tail.segments];
        const descendant = tail.kind === 'wildcard' ? `${descendantSegments.join('.')}.*` : descendantSegments.join('.');
        expect(scopeCovers(wildcard.text, descendant)).toBe(true);
        expect(scopeCovers(descendant, wildcard.text)).toBe(false);
      }),
    );
  });

  it('a wildcard stops at its dot: not its bare prefix, not the prefix with a dot, not a sibling that extends the last segment', () => {
    fc.assert(
      fc.property(
        wildcardScopeArb,
        fc.stringMatching(/^[a-z0-9_-]{1,4}$/),
        fc.oneof(literalScopeArb, wildcardScopeArb),
        (wildcard, suffix, tail) => {
          const prefix = wildcard.segments.join('.');
          expect(scopeCovers(wildcard.text, prefix)).toBe(false);
          expect(scopeCovers(wildcard.text, `${prefix}.`)).toBe(false);
          expect(scopeCovers(wildcard.text, `${prefix}${suffix}.${tail.text}`)).toBe(false);
          expect(scopeCovers(wildcard.text, `${prefix}${suffix}`)).toBe(false);
        },
      ),
      { examples: [[{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }, 'x', { kind: 'literal', text: 'contacts.read', segments: ['contacts', 'read'] }]] },
    );
  });

  it('a wildcard never covers an opaque or malformed string beneath its prefix', () => {
    fc.assert(
      fc.property(wildcardScopeArb.chain((wildcard) => fc.tuple(fc.constant(wildcard), oddBeneathArb(wildcard))), ([wildcard, odd]) => {
        expect(['opaque', 'malformed']).toContain(classifyScope(odd));
        expect(scopeCovers(wildcard.text, odd)).toBe(false);
        expect(scopeCovers(odd, wildcard.text)).toBe(false);
      }),
      { examples: [[[{ kind: 'wildcard', text: 'drive.*', segments: ['drive'] }, 'drive.Read']]] },
    );
  });

  it('an opaque or malformed scope covers and is covered by nothing but its own exact text', () => {
    fc.assert(
      fc.property(fc.oneof(opaqueScopeArb, malformedScopeArb), scopeArb, (odd, other) => {
        fc.pre(odd.text !== other.text);
        expect(scopeCovers(odd.text, other.text)).toBe(false);
        expect(scopeCovers(other.text, odd.text)).toBe(false);
      }),
    );
  });

  it('every non-blank scope covers itself, so a legacy grant renews', () => {
    fc.assert(
      fc.property(fc.oneof(scopeArb.map((s) => s.text), fc.string({ minLength: 1 })), (text) => {
        expect(scopeCovers(text, text)).toBe(text.trim().length > 0);
      }),
    );
  });

  it('is transitive and antisymmetric', () => {
    fc.assert(
      fc.property(
        scopeArb.chain((a) => coveredByArb(a).chain((b) => fc.tuple(fc.constant(a), fc.constant(b), fc.oneof(coveredByArb(b), scopeArb)))),
        ([a, b, c]) => {
          expect(scopeCovers(a.text, b.text)).toBe(true);
          if (scopeCovers(b.text, c.text)) expect(scopeCovers(a.text, c.text)).toBe(true);
          if (scopeCovers(b.text, a.text)) expect(a.text).toBe(b.text);
        },
      ),
    );
  });

  it('a set covers a scope exactly when one of its members does', () => {
    fc.assert(
      fc.property(scopeListArb, scopeArb, (granted, requested) => {
        expect(scopeCoveredBy(granted.map((g) => g.text), requested.text)).toBe(modelCoveredBy(granted, requested));
      }),
    );
  });
});

describe('validateSubDelegation scopes', () => {
  it('grants only requested scopes that the parent and the Permission both cover, and refuses any request the parent does not cover', () => {
    const scenarioArb = fc.array(scopeArb, { minLength: 1, maxLength: 3 }).chain((parentScopes) => {
      const beneathParent = fc.constantFrom(...parentScopes).chain(coveredByArb);
      return fc.tuple(
        fc.constant(parentScopes),
        fc.array(fc.oneof({ weight: 3, arbitrary: fc.constantFrom(...parentScopes) }, { weight: 1, arbitrary: beneathParent }, { weight: 1, arbitrary: scopeArb }), { maxLength: 4 }),
        fc.array(fc.oneof({ weight: 4, arbitrary: beneathParent }, { weight: 1, arbitrary: scopeArb }), { minLength: 1, maxLength: 4 }),
      );
    });
    fc.assert(
      fc.property(scenarioArb, ([parentScopes, allowed, requested]) => {
        const escalates = requested.some((r) => !modelCoveredBy(parentScopes, r));
        const expected = requested.filter((r) => modelCoveredBy(parentScopes, r) && modelCoveredBy(allowed, r)).map((r) => r.text);
        let granted: string[] | undefined;
        let code: string | undefined;
        try {
          granted = validateSubDelegation(subDelegation(parentScopes, allowed, requested)).grantedScopes;
        } catch (err) {
          if (!(err instanceof DelegationChainError)) throw err;
          code = err.code;
        }
        if (escalates || expected.length === 0) {
          expect(granted).toBeUndefined();
          expect(['scope_escalation_denied', 'no_scopes_granted']).toContain(code);
        } else {
          expect(granted).toEqual(expected);
        }
      }),
      {
        examples: [
          [[
            [{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }],
            [{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }],
            [{ kind: 'literal', text: 'crm.read', segments: ['crm', 'read'] }],
          ]],
          [[
            [{ kind: 'literal', text: 'crm.read', segments: ['crm', 'read'] }],
            [{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }],
            [{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }],
          ]],
          [[
            [{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }],
            [{ kind: 'wildcard', text: 'crm.*', segments: ['crm'] }],
            [{ kind: 'literal', text: 'crm.read', segments: ['crm', 'read'] }, { kind: 'literal', text: 'crmx.read', segments: ['crmx', 'read'] }],
          ]],
        ],
      },
    );
  });

  it('a renewal that requests nothing receives the parent grant unchanged, whatever class its scopes are', () => {
    fc.assert(
      fc.property(fc.array(scopeArb, { minLength: 1, maxLength: 4 }), (parentScopes) => {
        const result = validateSubDelegation(subDelegation(parentScopes, parentScopes, undefined));
        expect(result.grantedScopes).toEqual(parentScopes.map((s) => s.text));
      }),
      { examples: [[[{ kind: 'malformed', text: 'read:*', segments: [] }]], [[{ kind: 'opaque', text: 'crm', segments: [] }]]] },
    );
  });
});
