/**
 * Shared generators and builders for the property tests in this package.
 *
 * Scopes are generated as structured values (a class plus its segments), so
 * a test can decide coverage from the structure and compare that with what
 * the string-based implementation answers. Segments come from a small
 * alphabet on purpose: independent draws then share prefixes, differ by one
 * character, or nest, which is where coverage bugs live.
 */
import { generateKeyPairSync } from 'node:crypto';
import fc from 'fast-check';
import { agentDelegationCommitment, AGENT_DELEGATION_TYPE } from '../agent-delegation.js';
import { createKeySigner, createVerificationKey, jwkThumbprint, signCompactJws, staticKeyResolver } from '../jws.js';

export type ScopeKind = 'literal' | 'wildcard' | 'opaque' | 'malformed';

export interface ModelScope {
  kind: ScopeKind;
  text: string;
  segments: string[];
}

const SEGMENTS = ['crm', 'crmx', 'cr', 'contacts', 'read', 'write', 'a', 'a-b', 'a_b', 'r2'] as const;

const segmentArb = fc.constantFrom(...SEGMENTS);

export const literalScopeArb: fc.Arbitrary<ModelScope> = fc
  .array(segmentArb, { minLength: 2, maxLength: 4 })
  .map((segments) => ({ kind: 'literal' as const, text: segments.join('.'), segments }));

export const wildcardScopeArb: fc.Arbitrary<ModelScope> = fc
  .array(segmentArb, { minLength: 1, maxLength: 3 })
  .map((segments) => ({ kind: 'wildcard' as const, text: `${segments.join('.')}.*`, segments }));

const OPAQUE_TEXTS = [
  'crm',
  'crm.',
  'crm..read',
  '.crm.read',
  'Crm.read',
  'crm.Read',
  'crm.READ',
  'drive.Read',
  'repo:status',
  'read:org',
  'User.Read',
  'https://www.googleapis.com/auth/drive.readonly',
  'crm.read/extra',
  '2crm.read',
  'crm.-read',
] as const;

export const opaqueScopeArb: fc.Arbitrary<ModelScope> = fc
  .constantFrom(...OPAQUE_TEXTS)
  .map((text) => ({ kind: 'opaque' as const, text, segments: [] }));

const MALFORMED_TEXTS = [
  '*',
  'crm*',
  'cr*m.read',
  'crm.*.read',
  'crm.**',
  '*.read',
  'read:*',
  'crm.read ',
  ' crm.read',
  'crm .read',
  'crm.read\n',
  'crm.réad',
  'crm."read"',
  'crm\\.read',
] as const;

export const malformedScopeArb: fc.Arbitrary<ModelScope> = fc
  .constantFrom(...MALFORMED_TEXTS)
  .map((text) => ({ kind: 'malformed' as const, text, segments: [] }));

export const scopeArb: fc.Arbitrary<ModelScope> = fc.oneof(
  { weight: 4, arbitrary: literalScopeArb },
  { weight: 4, arbitrary: wildcardScopeArb },
  { weight: 1, arbitrary: opaqueScopeArb },
  { weight: 1, arbitrary: malformedScopeArb },
);

/** A scope the given one covers: itself, or for a wildcard something beneath its prefix. */
export function coveredByArb(scope: ModelScope): fc.Arbitrary<ModelScope> {
  if (scope.kind !== 'wildcard') return fc.constant(scope);
  return fc.oneof(
    fc.constant(scope),
    fc.array(segmentArb, { minLength: 1, maxLength: 2 }).chain((tail) => {
      const segments = [...scope.segments, ...tail];
      return fc.constantFrom<ModelScope>(
        { kind: 'literal', text: segments.join('.'), segments },
        { kind: 'wildcard', text: `${segments.join('.')}.*`, segments },
      );
    }),
  );
}

const ODD_TAILS = ['Read', 'READ', '.read', 'read/extra', '-read', '2read', 'a:b', '', '*.read', 'r*', '**', 'read ', 'r\u00e9ad'] as const;

/**
 * A string that begins with a wildcard's prefix and dot but is not a literal
 * or wildcard scope: opaque or malformed, so the wildcard must not cover it.
 */
export function oddBeneathArb(wildcard: ModelScope): fc.Arbitrary<string> {
  return fc.constantFrom(...ODD_TAILS).map((tail) => `${wildcard.segments.join('.')}.${tail}`);
}

/** A pair of scopes: independent, or the second one covered by the first. */
export const scopePairArb: fc.Arbitrary<[ModelScope, ModelScope]> = fc.oneof(
  fc.tuple(scopeArb, scopeArb),
  scopeArb.chain((granted) => coveredByArb(granted).map((requested): [ModelScope, ModelScope] => [granted, requested])),
  scopeArb.chain((requested) => coveredByArb(requested).map((granted): [ModelScope, ModelScope] => [granted, requested])),
);

function isProperPrefix(prefix: readonly string[], of: readonly string[]): boolean {
  return of.length > prefix.length && prefix.every((segment, i) => of[i] === segment);
}

/**
 * The covering relation decided from structure alone: identical text covers;
 * a wildcard covers a literal or a longer wildcard whose segments extend its
 * own; nothing else covers anything.
 */
export function modelCovers(granted: ModelScope, requested: ModelScope): boolean {
  if (granted.text === requested.text) return true;
  if (granted.kind !== 'wildcard') return false;
  if (requested.kind !== 'literal' && requested.kind !== 'wildcard') return false;
  return isProperPrefix(granted.segments, requested.segments);
}

export function modelCoveredBy(granted: readonly ModelScope[], requested: ModelScope): boolean {
  return granted.some((g) => modelCovers(g, requested));
}

const { privateKey, publicKey } = generateKeyPairSync('ed25519');

export const signer = createKeySigner(privateKey);
export const resolveKey = staticKeyResolver([createVerificationKey(publicKey)]);
export const ACCEPTED_ALGS = ['EdDSA'] as const;
export const HOLDER_CNF = { jkt: jwkThumbprint(publicKey) };

export interface RawTokenSpec {
  exp: number;
  nbf?: number;
  scopes?: string[];
  constraints?: unknown[];
  delMaxDepth?: number;
  sub?: string;
  clientId?: string;
}

/**
 * Sign a chain of agent_delegation tokens exactly as specified, without the
 * producer's checks, so a test can present chains the producer would refuse.
 */
export function signRawChain(specs: readonly RawTokenSpec[]): string[] {
  const tokens: string[] = [];
  specs.forEach((spec, depth) => {
    const parent = tokens[depth - 1];
    const claims: Record<string, unknown> = {
      iss: 'https://ds.example.com',
      sub: spec.sub ?? 'user:alice',
      client_id: spec.clientId ?? `did:key:z6MkAgent${depth}`,
      aud: 'https://rs.example.com',
      cnf: HOLDER_CNF,
      jti: `dt-${depth}`,
      iat: 1000,
      exp: spec.exp,
      del_depth: depth,
      authorization_details: [{ type: AGENT_DELEGATION_TYPE, scopes: spec.scopes ?? ['crm.read'], constraints: spec.constraints ?? [] }],
      ...(spec.nbf !== undefined ? { nbf: spec.nbf } : {}),
      ...(spec.delMaxDepth !== undefined ? { del_max_depth: spec.delMaxDepth } : {}),
      ...(parent !== undefined ? { par_hash: agentDelegationCommitment(parent) } : {}),
    };
    tokens.push(signCompactJws(claims, signer, { typ: 'at+jwt', c14n: 'JCS' }));
  });
  return tokens;
}

/**
 * Instants around a boundary: mostly within a few seconds either side of it,
 * sometimes far away.
 */
export const boundaryOffsetArb: fc.Arbitrary<number> = fc.oneof(
  { weight: 6, arbitrary: fc.integer({ min: -3, max: 3 }) },
  { weight: 1, arbitrary: fc.integer({ min: -100_000, max: 100_000 }) },
);

export const skewArb: fc.Arbitrary<number> = fc.oneof(fc.constant(0), fc.constantFrom(1, 5, 60, 300), fc.integer({ min: 0, max: 600 }));
