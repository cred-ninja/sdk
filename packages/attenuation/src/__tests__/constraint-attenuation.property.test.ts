/**
 * Constraint narrowing is sound: whenever constraintsSubsume accepts a child
 * under a parent, every value the child's constraint admits is one the
 * parent's constraint of the same key and type admits too. A child that
 * loosens, drops or retypes any single parent constraint is refused. A
 * constraint of a type this implementation does not define is carried byte
 * for byte, is covered only by an identical constraint, and never authorizes
 * an exercise. The exercise check is total: for any parsed constraint and
 * any measured value it answers a violation or null and never throws.
 *
 * Fixed bugs this covers:
 * - 527cf66 a constraint of an unknown type was rejected or set aside
 *   instead of carried, so a child could omit it and an exercise under it
 *   was not denied.
 * - This change: exerciseConstraintViolation threw a TypeError for a legacy
 *   rank label (no `order`) whose key names an Object.prototype member such
 *   as `constructor` or `__proto__`, because the registered orderings were
 *   read through the prototype chain.
 */
import { describe, expect, it } from 'vitest';
import fc from 'fast-check';
import { parseAgentDelegationDetail, verifyAgentDelegationChain } from '../agent-delegation.js';
import {
  constraintsSubsume,
  constraintTypeOf,
  exerciseConstraintViolation,
  parseConstraints,
  unknownConstraints,
  unresolvableRankLabels,
  type DelegationConstraint,
} from '../constraints.js';
import { canonicalJson } from '../jcs.js';
import { ACCEPTED_ALGS, resolveKey, signRawChain } from './attenuation-property-helpers.js';

type Wire = Record<string, unknown> & { key: string };

const KEYS = ['max_spend', 'egress', 'region', 'path', 'calls', 'constructor', '__proto__', 'toString'] as const;
const MEMBERS = ['a', 'b', 'c', '1', 1, 2, 0, true, false] as const;
const PREFIXES = ['', '/', '/a', '/a/', '/a/b', '/a/b/c', '/b'] as const;
const ORDERS = [['none', 'internal', 'any'], ['low', 'mid', 'high', 'top']] as const;
const UNKNOWN_TYPES = ['regex', 'geo_fence', 'x-custom', 'max_rate'] as const;
const RANK_ORDERINGS = { region: ['local', 'national', 'global'], path: ['one', 'two'] } as const;
const LEGACY_LABELS = ['none', 'internal', 'any', 'local', 'national', 'global', 'one', 'two', 'unlisted'] as const;

const keyArb = fc.constantFrom(...KEYS);
const boundArb = fc.oneof(fc.integer({ min: 0, max: 100 }), fc.integer({ min: 0, max: 200 }).map((n) => n / 2));
const memberSetArb = fc.uniqueArray(fc.constantFrom(...MEMBERS), { maxLength: 6, selector: (m) => `${typeof m}:${String(m)}` });
const jsonValueArb = fc.jsonValue({ maxDepth: 3 }).filter((v) => {
  try {
    return parseConstraints([{ key: 'k', probe: v }]).ok;
  } catch {
    return false;
  }
});

function own(key: string, type: string, value: unknown, extra: Record<string, unknown> = {}): Wire {
  const out = Object.create(null) as Wire;
  out.key = key;
  out[type] = value;
  for (const [k, v] of Object.entries(extra)) out[k] = v;
  return JSON.parse(JSON.stringify(out)) as Wire;
}

const wireConstraintArb: fc.Arbitrary<Wire> = keyArb.chain((key) =>
  fc.oneof(
    boundArb.map((v) => own(key, 'max', v)),
    fc.integer({ min: -50, max: 50 }).map((v) => own(key, 'min', v)),
    memberSetArb.map((v) => own(key, 'one_of', v)),
    memberSetArb.map((v) => own(key, 'not_one_of', v)),
    fc.constantFrom(...PREFIXES).map((v) => own(key, 'prefix', v)),
    fc.integer({ min: 0, max: 5 }).map((v) => own(key, 'rank', v)),
    fc.constantFrom(...ORDERS).chain((order) => fc.constantFrom(...order).map((label) => own(key, 'rank', label, { order: [...order] }))),
    fc.constantFrom(...LEGACY_LABELS).map((label) => own(key, 'rank', label)),
    boundArb.map((v) => own(key, 'max_lifetime', v)),
    boundArb.map((v) => own(key, 'max_subtree', v)),
    fc.tuple(fc.constantFrom(...UNKNOWN_TYPES), jsonValueArb).map(([type, v]) => own(key, type, v)),
  ),
);

function typeOfWire(c: Wire): string {
  return Object.keys(c).find((k) => k !== 'key' && k !== 'order')!;
}

function identity(c: Wire): string {
  return JSON.stringify([c.key, typeOfWire(c)]);
}

const wireListArb: fc.Arbitrary<Wire[]> = fc.uniqueArray(wireConstraintArb, { maxLength: 6, selector: identity });

function parsed(wire: readonly Wire[]): DelegationConstraint[] {
  const result = parseConstraints(wire);
  if (!result.ok) throw new Error(`generator produced a malformed list: ${result.message}`);
  return result.constraints;
}

/** A constraint at least as tight as the given one, of the same key and type. */
function narrowedArb(c: Wire): fc.Arbitrary<Wire> {
  const type = typeOfWire(c);
  const value = c[type];
  switch (type) {
    case 'max':
    case 'max_lifetime':
    case 'max_subtree':
      return fc.integer({ min: 0, max: 4 }).map((d) => own(c.key, type, Math.max(0, (value as number) - d / 2)));
    case 'min':
      return fc.integer({ min: 0, max: 4 }).map((d) => own(c.key, type, (value as number) + d));
    case 'one_of':
      return fc.subarray(value as unknown[]).map((v) => own(c.key, type, v));
    case 'not_one_of':
      return memberSetArb.map((more) => {
        const seen = new Set((value as unknown[]).map((m) => `${typeof m}:${String(m)}`));
        return own(c.key, type, [...(value as unknown[]), ...more.filter((m) => !seen.has(`${typeof m}:${String(m)}`))]);
      });
    case 'prefix':
      return fc.constantFrom('', 'x', '/deeper', '/a').map((tail) => own(c.key, type, `${value as string}${tail}`));
    case 'rank':
      if (typeof value === 'number') return fc.integer({ min: 0, max: value }).map((v) => own(c.key, type, v));
      if (Array.isArray(c.order)) {
        const order = c.order as string[];
        return fc.constantFrom(...order.slice(0, order.indexOf(value as string) + 1)).map((label) => own(c.key, type, label, { order }));
      }
      return fc.constant(c);
    default:
      return fc.constant(c);
  }
}

/** A constraint strictly looser than the given one, or undefined when its type has no looser form here. */
function loosenedArb(c: Wire): fc.Arbitrary<Wire> | undefined {
  const type = typeOfWire(c);
  const value = c[type];
  switch (type) {
    case 'max':
    case 'max_lifetime':
    case 'max_subtree':
      return fc.integer({ min: 1, max: 5 }).map((d) => own(c.key, type, (value as number) + d / 2));
    case 'min':
      return fc.integer({ min: 1, max: 5 }).map((d) => own(c.key, type, (value as number) - d));
    case 'one_of':
      return fc.constantFrom('zz', 99, 'true').map((extra) => own(c.key, type, [...(value as unknown[]), extra]));
    case 'not_one_of': {
      const members = value as unknown[];
      if (members.length === 0) return undefined;
      return fc.nat({ max: members.length - 1 }).map((drop) => own(c.key, type, members.filter((_, i) => i !== drop)));
    }
    case 'prefix': {
      const prefix = value as string;
      if (prefix.length === 0) return undefined;
      return fc.oneof(
        fc.nat({ max: prefix.length - 1 }).map((keep) => own(c.key, type, prefix.slice(0, keep))),
        fc.constant(own(c.key, type, `~${prefix}`)),
      );
    }
    case 'rank':
      if (typeof value === 'number') return fc.integer({ min: 1, max: 3 }).map((d) => own(c.key, type, value + d));
      if (Array.isArray(c.order)) {
        const order = c.order as string[];
        const above = order.slice(order.indexOf(value as string) + 1);
        const reordered = fc.constant(own(c.key, type, value, { order: [...order].reverse() }));
        return above.length === 0 ? reordered : fc.oneof(fc.constantFrom(...above).map((label) => own(c.key, type, label, { order })), reordered);
      }
      return undefined;
    default:
      return fc.constant(own(c.key, type, { changed: [value] }));
  }
}

const probeArb: fc.Arbitrary<unknown> = fc.oneof(
  fc.integer({ min: -60, max: 110 }),
  fc.integer({ min: -120, max: 220 }).map((n) => n / 2),
  fc.constantFrom<unknown>(...MEMBERS, ...PREFIXES, ...ORDERS.flat(), ...LEGACY_LABELS, '/a/b/c/d', '/ab', 'zz', 99, 'true', null, undefined, NaN, Infinity, -Infinity, -0),
  fc.anything(),
);

const PER_EXERCISE_TYPES = new Set(['max', 'min', 'one_of', 'not_one_of', 'prefix', 'rank']);
const options = { rankOrderings: RANK_ORDERINGS };

/** Values at and just past the edge of what one constraint admits. */
function witnesses(c: DelegationConstraint): unknown[] {
  const value = (c as Record<string, unknown>)[constraintTypeOf(c)];
  if (typeof value === 'number') return [value, value - 0.5, value + 0.5, value - 1, value + 1];
  if (Array.isArray(value)) return [...(value as unknown[])];
  if (typeof value === 'string') {
    const order = (c as { order?: string[] }).order;
    return order ? [...order] : [value, `${value}x`, `${value}/deeper`, value.slice(0, -1)];
  }
  return [];
}

function sameConstraint(list: readonly DelegationConstraint[], like: DelegationConstraint): DelegationConstraint | undefined {
  return list.find((c) => c.key === like.key && constraintTypeOf(c) === constraintTypeOf(like));
}

describe('constraint narrowing', () => {
  it('whatever a subsumed child admits, its parent admits', () => {
    const pairArb = wireListArb.chain((parent) => {
      const childEntries = parent.map((c) => {
        const loosened = loosenedArb(c);
        return fc.oneof(
          { weight: 6, arbitrary: narrowedArb(c).map((n): Wire[] => [n]) },
          { weight: 1, arbitrary: (loosened ?? fc.constant(c)).map((l): Wire[] => [l]) },
          { weight: 1, arbitrary: fc.constant<Wire[]>([]) },
        );
      });
      return fc.tuple(fc.constant(parent), fc.tuple(...childEntries), wireListArb).map(([p, kept, extra]): [Wire[], Wire[]] => {
        const child = kept.flat();
        const seen = new Set(child.map(identity));
        for (const e of extra) if (!seen.has(identity(e))) { child.push(e); seen.add(identity(e)); }
        return [p, child];
      });
    });
    fc.assert(
      fc.property(pairArb, fc.array(probeArb, { minLength: 12, maxLength: 24 }), ([parentWire, childWire], probes) => {
        const parent = parsed(parentWire);
        const child = parsed(childWire);
        if (!constraintsSubsume(parent, child, options).ok) return;
        for (const p of parent) {
          if (!PER_EXERCISE_TYPES.has(constraintTypeOf(p))) continue;
          const c = sameConstraint(child, p)!;
          expect(c).toBeDefined();
          for (const value of [...probes, ...witnesses(c), ...witnesses(p)]) {
            if (exerciseConstraintViolation(c, value, options) === null) {
              expect(exerciseConstraintViolation(p, value, options)).toBeNull();
            }
          }
        }
      }),
      { numRuns: 300 },
    );
  });

  it('a child built only by tightening or adding constraints is accepted', () => {
    const pairArb = wireListArb.chain((parent) =>
      fc.tuple(fc.constant(parent), fc.tuple(...parent.map(narrowedArb)), wireListArb).map(([p, narrowed, extra]): [Wire[], Wire[]] => {
        const child = [...narrowed];
        const seen = new Set(child.map(identity));
        for (const e of extra) if (!seen.has(identity(e))) { child.push(e); seen.add(identity(e)); }
        return [p, child];
      }),
    );
    fc.assert(
      fc.property(pairArb, ([parentWire, childWire]) => {
        const parent = parsed(parentWire);
        fc.pre(unresolvableRankLabels(parent, options).length === 0);
        expect(constraintsSubsume(parent, parsed(childWire), options)).toEqual({ ok: true });
      }),
    );
  });

  it('a child that loosens, drops or retypes any one parent constraint is refused, naming its key', () => {
    const caseArb = wireListArb
      .filter((list) => list.length > 0)
      .chain((parent) =>
        fc.nat({ max: parent.length - 1 }).chain((at) => {
          const target = parent[at]!;
          const loosened = loosenedArb(target);
          const retyped = own(target.key, typeOfWire(target) === 'min' ? 'max' : 'min', 1);
          const variants: fc.Arbitrary<Wire[]>[] = [fc.constant([]), fc.constant([retyped])];
          if (loosened) variants.push(loosened.map((l) => [l]));
          return fc.tuple(fc.constant(parent), fc.constant(at), fc.oneof(...variants));
        }),
      );
    fc.assert(
      fc.property(caseArb, ([parentWire, at, replacement]) => {
        const target = parentWire[at]!;
        const childWire = parentWire.flatMap((c, i) => (i === at ? replacement : [c])).filter((c, i, all) => all.findIndex((o) => identity(o) === identity(c)) === i);
        fc.pre(!childWire.some((c) => identity(c) === identity(target)) || replacement.length > 0);
        const parent = parsed(parentWire);
        fc.pre(unresolvableRankLabels(parent, options).length === 0);
        const result = constraintsSubsume(parent, parsed(childWire), options);
        expect(result.ok).toBe(false);
        if (!result.ok) expect(result.key).toBe(target.key);
      }),
      { numRuns: 300 },
    );
  });
});

describe('constraints of an unknown type', () => {
  const unknownArb = fc.tuple(keyArb, fc.constantFrom(...UNKNOWN_TYPES), jsonValueArb);

  it('are carried byte for byte, reported as unknown, and never authorize an exercise', () => {
    fc.assert(
      fc.property(unknownArb, wireListArb, probeArb, ([key, type, value], others, probe) => {
        const wire = own(key, type, value);
        const list = [wire, ...others.filter((o) => identity(o) !== identity(wire))];
        const constraints = parsed(list);
        expect(canonicalJson(constraints[0])).toBe(canonicalJson(wire));
        expect(unknownConstraints(constraints).map((c) => canonicalJson(c))).toContain(canonicalJson(wire));
        expect(typeof exerciseConstraintViolation(constraints[0]!, probe, options)).toBe('string');
        const detail = parseAgentDelegationDetail([{ type: 'agent_delegation', scopes: ['crm.read'], constraints: [wire] }]);
        expect(detail.ok).toBe(true);
        if (detail.ok) {
          expect(detail.constraints.map((c) => canonicalJson(c))).toEqual([canonicalJson(wire)]);
          expect(detail.unknownConstraints).toHaveLength(1);
        }
      }),
      { examples: [[['destination', 'regex', { z: [null, true, 1, 'x'], a: { b: 2 } }], [], 1]] },
    );
  });

  it('are covered only by an identical constraint: a child that omits or alters one is refused', () => {
    fc.assert(
      fc.property(unknownArb, jsonValueArb, ([key, type, value], other) => {
        const parent = parsed([own(key, type, value)]);
        expect(constraintsSubsume(parent, parsed([own(key, type, value)])).ok).toBe(true);
        expect(constraintsSubsume(parent, []).ok).toBe(false);
        const altered = parsed([own(key, type, other)]);
        expect(constraintsSubsume(parent, altered).ok).toBe(canonicalJson(altered[0]) === canonicalJson(parent[0]));
      }),
    );
  });

  it('bind a Delegation Chain: a child token that omits or alters its parent\'s is not narrower', () => {
    fc.assert(
      fc.property(unknownArb, fc.option(jsonValueArb, { nil: undefined }), ([key, type, value], other) => {
        const parentConstraint = own(key, type, value);
        const childConstraints = other === undefined ? [] : [own(key, type, other)];
        const same = childConstraints.length === 1 && canonicalJson(childConstraints[0]) === canonicalJson(parentConstraint);
        const result = verifyAgentDelegationChain(
          signRawChain([
            { exp: 4600, delMaxDepth: 3, constraints: [parentConstraint] },
            { exp: 4600, constraints: childConstraints },
          ]),
          { acceptedAlgs: ACCEPTED_ALGS, resolveKey, now: 2000 },
        );
        expect(result.ok).toBe(same);
        if (!result.ok) expect(result.reason).toBe('not_narrower');
      }),
      { numRuns: 50 },
    );
  });
});

describe('the exercise check is total', () => {
  it('answers a violation or null for any parsed constraint and any measured value, and never throws', () => {
    fc.assert(
      fc.property(wireListArb, probeArb, fc.boolean(), (wire, probe, withOrderings) => {
        for (const c of parsed(wire)) {
          const verdict = exerciseConstraintViolation(c, probe, withOrderings ? options : {});
          expect(verdict === null || typeof verdict === 'string').toBe(true);
        }
      }),
      {
        examples: [
          [[own('constructor', 'rank', 'internal')], 'internal', false],
          [[own('__proto__', 'rank', 'internal')], 'internal', true],
          [[own('toString', 'rank', 'any')], 'none', false],
        ],
      },
    );
  });

  it('a legacy rank label admits a value only through an ordering registered for exactly that key', () => {
    fc.assert(
      fc.property(keyArb, fc.constantFrom(...LEGACY_LABELS), fc.constantFrom(...LEGACY_LABELS), (key, label, value) => {
        const [constraint] = parsed([own(key, 'rank', label)]);
        const registered: Record<string, readonly string[]> = { egress: ['none', 'internal', 'any'], ...RANK_ORDERINGS };
        const order = Object.prototype.hasOwnProperty.call(registered, key) ? registered[key]! : undefined;
        const admitted = order !== undefined && order.includes(label) && order.includes(value) && order.indexOf(value) <= order.indexOf(label);
        expect(exerciseConstraintViolation(constraint!, value, options) === null).toBe(admitted);
      }),
    );
  });
});
