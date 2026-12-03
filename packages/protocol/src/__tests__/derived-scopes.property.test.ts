/**
 * A derived read scope (github.read, salesforce.read, notion.read) is Cred's
 * name for access the stored token already carries, so it is derived only
 * when the grant names a source at least as wide as the widest source the
 * token holds. Derivation runs one way, from a source to the read: it never
 * adds a provider scope, never drops a scope, and never reaches a provider.
 *
 * Fixed bugs this covers:
 * - CHANGELOG 2.1.0 "Fixed: permission rate limits, user binding and provider
 *   tables": a derived read was judged over what a receipt or grant named,
 *   so public_repo handed on github.read over a token holding repo, api
 *   handed on salesforce.read over a token holding full, and read_content
 *   handed on notion.read over a token holding content.
 * - Same section: a Notion connection with no stored scopes is the whole
 *   connection, so it counts as content and read_content derives no
 *   notion.read through it.
 */
import { describe, expect, it } from 'vitest';
import fc from 'fast-check';
import {
  hasDerivedReadScope,
  isBrokerOnlyScope,
  providerScopesFor,
  widestDerivedReadSources,
  withDerivedScopes,
  withDerivedScopesUnder,
  withoutRedundantDerivedScopes,
  withStoredDerivedScopes,
} from '../derived-scopes.js';

interface Family {
  service: string;
  read: string;
  narrower: string;
  wider: string;
}

const FAMILIES: readonly Family[] = [
  { service: 'github', read: 'github.read', narrower: 'public_repo', wider: 'repo' },
  { service: 'salesforce', read: 'salesforce.read', narrower: 'api', wider: 'full' },
  { service: 'notion', read: 'notion.read', narrower: 'read_content', wider: 'content' },
];

const UNRELATED = ['read:org', 'gist', 'refresh_token', 'insert_content', 'user:email', 'repo:status', 'Repo', 'repo ', 'public_repo.read'] as const;

const familyArb = fc.constantFrom(...FAMILIES);

function scopeListArb(family: Family): fc.Arbitrary<string[]> {
  const other = FAMILIES.filter((f) => f !== family).flatMap((f) => [f.read, f.narrower, f.wider]);
  return fc.uniqueArray(
    fc.oneof(
      { weight: 5, arbitrary: fc.constantFrom(family.read, family.narrower, family.wider) },
      { weight: 2, arbitrary: fc.constantFrom(...UNRELATED) },
      { weight: 1, arbitrary: fc.constantFrom(...other) },
    ),
    { maxLength: 5 },
  );
}

const caseArb = familyArb.chain((family) => fc.tuple(fc.constant(family), scopeListArb(family), scopeListArb(family)));

/** How far a list reaches along one family's sources: 0 none, 1 the narrower, 2 the wider. */
function reach(family: Family, scopes: readonly string[]): number {
  if (scopes.includes(family.wider)) return 2;
  return scopes.includes(family.narrower) ? 1 : 0;
}

describe('derived read scopes', () => {
  it('a read is derived over a token only when the grant reaches at least as far as the token does', () => {
    fc.assert(
      fc.property(caseArb, ([family, scopes, held]) => {
        const result = withDerivedScopesUnder(family.service, scopes, held);
        const named = scopes.includes(family.read);
        const grantReach = reach(family, scopes);
        const derives = !named && grantReach > 0 && grantReach >= reach(family, held);
        expect(result).toEqual(derives ? [...scopes, family.read] : scopes);
      }),
      {
        examples: [
          [[FAMILIES[0]!, ['public_repo'], ['repo']]],
          [[FAMILIES[1]!, ['api'], ['full']]],
          [[FAMILIES[2]!, ['read_content'], ['content']]],
          [[FAMILIES[0]!, ['public_repo'], ['public_repo']]],
          [[FAMILIES[0]!, ['public_repo'], ['repo', 'public_repo']]],
        ],
      },
    );
  });

  it('a token that holds more never yields a read that the same grant did not derive over less', () => {
    fc.assert(
      fc.property(caseArb, fc.array(fc.constantFrom(...FAMILIES.flatMap((f) => [f.narrower, f.wider])), { maxLength: 3 }), ([family, scopes, held], more) => {
        const overMore = withDerivedScopesUnder(family.service, scopes, [...held, ...more]);
        const overLess = withDerivedScopesUnder(family.service, scopes, held);
        if (overMore.includes(family.read)) expect(overLess).toContain(family.read);
      }),
    );
  });

  it('derivation only ever appends the one read scope: nothing is dropped and no provider scope is added', () => {
    fc.assert(
      fc.property(caseArb, ([family, scopes, held]) => {
        for (const result of [
          withDerivedScopes(family.service, scopes),
          withDerivedScopesUnder(family.service, scopes, held),
          withStoredDerivedScopes(family.service, scopes),
        ]) {
          expect(result.slice(0, scopes.length)).toEqual(scopes);
          const added = result.slice(scopes.length);
          if (family.service === 'notion' && scopes.length === 0 && result.length === 2) {
            expect(added).toEqual(['notion.read', 'content']);
          } else {
            expect(added.every((scope) => scope === family.read)).toBe(true);
            expect(added.length).toBeLessThanOrEqual(1);
          }
        }
      }),
    );
  });

  it('an empty grant derives nothing, and only an empty stored Notion connection is the whole connection', () => {
    fc.assert(
      fc.property(familyArb, scopeListArb(FAMILIES[0]!), (family, held) => {
        expect(withDerivedScopes(family.service, [])).toEqual([]);
        expect(withDerivedScopesUnder(family.service, [], held)).toEqual([]);
        expect(withStoredDerivedScopes(family.service, [])).toEqual(family.service === 'notion' ? ['notion.read', 'content'] : []);
      }),
    );
  });

  it('read_content derives no notion.read through a Notion connection that stores no scopes', () => {
    const held = withStoredDerivedScopes('notion', []);
    expect(withDerivedScopesUnder('notion', ['read_content'], held)).toEqual(['read_content']);
    expect(withDerivedScopesUnder('notion', ['content'], held)).toEqual(['content', 'notion.read']);
  });

  it('a service with no derived read is left alone, whatever its name', () => {
    fc.assert(
      fc.property(
        fc.oneof(fc.constantFrom('google', 'slack', 'constructor', '__proto__', 'toString', 'hasOwnProperty', 'GitHub', 'github ', ''), fc.string()),
        scopeListArb(FAMILIES[0]!),
        scopeListArb(FAMILIES[0]!),
        (service, scopes, held) => {
          fc.pre(!FAMILIES.some((f) => f.service === service));
          expect(hasDerivedReadScope(service)).toBe(false);
          expect(withDerivedScopes(service, scopes)).toEqual(scopes);
          expect(withDerivedScopesUnder(service, scopes, held)).toEqual(scopes);
          expect(withStoredDerivedScopes(service, scopes)).toEqual(scopes);
          expect(withoutRedundantDerivedScopes(service, scopes)).toEqual(scopes);
          expect(scopes.some((scope) => isBrokerOnlyScope(service, scope))).toBe(false);
          expect(providerScopesFor(service, scopes)).toEqual([...new Set(scopes)]);
        },
      ),
    );
  });

  it('a broker-only read never reaches a provider, and Notion is asked for no scopes', () => {
    fc.assert(
      fc.property(caseArb, ([family, scopes]) => {
        const asked = providerScopesFor(family.service, scopes);
        expect(asked.some((scope) => isBrokerOnlyScope(family.service, scope))).toBe(false);
        if (family.service === 'notion') {
          expect(asked).toEqual([]);
        } else {
          for (const scope of scopes) {
            if (scope !== family.read) expect(asked).toContain(scope);
          }
          if (scopes.includes(family.read)) expect(asked.some((scope) => scope === family.narrower || scope === family.wider)).toBe(true);
          expect(asked.every((scope) => scopes.includes(scope) || scope === family.narrower || scope === family.wider)).toBe(true);
          expect(new Set(asked).size).toBe(asked.length);
        }
        expect(isBrokerOnlyScope(family.service, family.read)).toBe(true);
        expect(isBrokerOnlyScope(family.service, family.narrower)).toBe(false);
        expect(isBrokerOnlyScope(family.service, family.wider)).toBe(false);
      }),
    );
  });

  it('removing a redundant read drops only the read, only when its source is listed, and is idempotent', () => {
    fc.assert(
      fc.property(caseArb, ([family, scopes]) => {
        const result = withoutRedundantDerivedScopes(family.service, scopes);
        const sources = family.service === 'notion' ? [family.wider] : [family.narrower, family.wider];
        const covered = sources.some((scope) => scopes.includes(scope));
        expect(result).toEqual(covered ? scopes.filter((scope) => scope !== family.read) : scopes);
        expect(withoutRedundantDerivedScopes(family.service, result)).toEqual(result);
      }),
    );
  });

  it('every source a derived read can come from is listed as a widest source', () => {
    const sources = widestDerivedReadSources();
    for (const family of FAMILIES) {
      expect(sources).toContain(family.narrower);
      expect(sources).toContain(family.wider);
      expect(sources).not.toContain(family.read);
    }
  });
});
