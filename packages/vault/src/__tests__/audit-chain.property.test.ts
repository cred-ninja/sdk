/**
 * The audit log is tamper-evident. A log nobody touched always verifies,
 * whatever its events hold and however single and batch writes were mixed
 * across connections. Any one change to it afterwards (an edited column, two
 * columns swapped, a row deleted, reordered, un-chained, forged or added
 * outside the chain) makes verification report the first entry affected,
 * and cutting entries off the end shows against a head recorded earlier.
 *
 * Fixed bugs this covers:
 * - 0f7b99b audit rows could be edited, deleted or reordered with nothing to
 *   show for it; the chain was added to detect that.
 * - e2febb1 an unchained row added after the chain started, or a chained row
 *   stripped of its chain columns, passed as a row from before the chain.
 * - e2febb1 a batch write read the chain head before it held the write lock.
 * - 51264b3 the hash named its columns by hand, so a column could be left
 *   out of it; it now covers every stored column.
 * - 9afac5e the pinned hash could not tell two columns swapped.
 * - CHANGELOG 2.0.0 "Added: tamper-evident audit log; receipts name their
 *   issuer": the contract the points above are held to.
 * - This change (found by the first property here): a lone UTF-16 surrogate in a
 *   text column was hashed as written but stored as U+FFFD, so an untouched
 *   log reported tampering at that entry.
 */
import { afterAll, describe, expect, it } from 'vitest';
import fc from 'fast-check';
import { createHmac } from 'node:crypto';
import Database from 'better-sqlite3';
import { SQLiteBackend } from '../storage/sqlite.js';
import { auditChainHash } from '../audit.js';
import type { AuditChainHead, AuditEvent, AuditRow } from '../audit.js';
import { anyText, connectionOf, memoryBackend, removeTempDirs, vaultDatabaseFile } from './vault-property-helpers.js';

afterAll(removeTempDirs);

/**
 * The hashed columns in hash order, written out here instead of imported so
 * a column dropped from or moved within the source list is caught.
 */
const HASHED_COLUMNS = [
  'id', 'timestamp', 'actor_type', 'actor_id', 'actor_fingerprint',
  'action', 'resource_type', 'resource_id', 'outcome',
  'delegation_chain', 'scopes_requested', 'scopes_granted',
  'correlation_id', 'sensitive_hmac', 'metadata_json', 'error_message', 'created_at',
] as const;
type HashedColumn = (typeof HASHED_COLUMNS)[number];

const NULLABLE_COLUMNS: readonly HashedColumn[] = [
  'actor_fingerprint', 'delegation_chain', 'scopes_requested', 'scopes_granted',
  'sensitive_hmac', 'metadata_json', 'error_message',
];

type ChainedRow = AuditRow & { chain_seq: number | null; chain_hash: string | null };

/** The documented chain hash, computed without the code under test. */
function referenceHash(key: Uint8Array, previous: string, seq: number, row: AuditRow): string {
  const fields = [seq, ...HASHED_COLUMNS.map((column) => row[column])];
  return createHmac('sha256', key).update(`${previous}\n${JSON.stringify(fields)}`, 'utf8').digest('base64url');
}

const referenceGenesis = (unchained: number): string => `cred-audit-chain-v1:${unchained}`;

function chainedRows(db: Database.Database): ChainedRow[] {
  return db.prepare('SELECT * FROM vault_audit_events WHERE chain_seq IS NOT NULL ORDER BY chain_seq').all() as ChainedRow[];
}

function snapshot(db: Database.Database): string {
  return JSON.stringify(db.prepare('SELECT * FROM vault_audit_events ORDER BY id').all());
}

function insertRaw(db: Database.Database, row: AuditRow, seq: number | null, hash: string | null): void {
  db.prepare(`
    INSERT INTO vault_audit_events (
      id, timestamp, actor_type, actor_id, actor_fingerprint, action, resource_type, resource_id, outcome,
      delegation_chain, scopes_requested, scopes_granted, correlation_id, sensitive_hmac, metadata_json,
      error_message, created_at, chain_seq, chain_hash
    ) VALUES (
      @id, @timestamp, @actor_type, @actor_id, @actor_fingerprint, @action, @resource_type, @resource_id, @outcome,
      @delegation_chain, @scopes_requested, @scopes_granted, @correlation_id, @sensitive_hmac, @metadata_json,
      @error_message, @created_at, @chain_seq, @chain_hash
    )
  `).run({ ...row, chain_seq: seq, chain_hash: hash });
}

const optional = <T>(arbitrary: fc.Arbitrary<T>): fc.Arbitrary<T | undefined> => fc.option(arbitrary, { nil: undefined });

const eventBody = fc.record({
  suffix: anyText,
  timestamp: fc.date({ min: new Date('2000-01-01T00:00:00.000Z'), max: new Date('2099-12-31T23:59:59.999Z'), noInvalidDate: true }),
  actor: fc.record({
    type: fc.constantFrom<AuditEvent['actor']['type']>('agent', 'user', 'system'),
    id: anyText,
    fingerprint: optional(anyText),
  }),
  action: fc.constantFrom<AuditEvent['action']>('delegate', 'access', 'rotate', 'revoke', 'create', 'update', 'delete', 'deny'),
  resource: fc.record({
    type: fc.constantFrom<AuditEvent['resource']['type']>('connection', 'token', 'agent', 'permission', 'rotation', 'grant'),
    id: anyText,
  }),
  outcome: fc.constantFrom<AuditEvent['outcome']>('pending', 'success', 'denied', 'error'),
  delegationChain: optional(fc.array(
    fc.record({ delegatorId: anyText, delegateeId: anyText, scopes: fc.array(anyText, { maxLength: 2 }) }),
    { maxLength: 2 },
  )),
  scopesRequested: optional(fc.array(anyText, { maxLength: 3 })),
  scopesGranted: optional(fc.array(anyText, { maxLength: 3 })),
  correlationId: anyText,
  sensitiveFieldsHmac: optional(fc.dictionary(fc.string({ maxLength: 5 }), anyText, { maxKeys: 2 })),
  metadata: optional(fc.dictionary(fc.string({ maxLength: 5 }), fc.jsonValue({ maxDepth: 1 }), { maxKeys: 2 })),
  errorMessage: optional(anyText),
});
type EventBody = typeof eventBody extends fc.Arbitrary<infer T> ? T : never;

/**
 * The event that broke an untouched log before the fix: a user id holding a
 * lone surrogate, as JSON.parse yields for the six characters \ud800.
 */
const PINNED_BODY: EventBody = {
  suffix: '',
  timestamp: new Date('2026-10-30T00:00:00.000Z'),
  actor: { type: 'agent', id: 'did:key:z6MkAgent', fingerprint: undefined },
  action: 'deny',
  resource: { type: 'token', id: 'google/\ud800' },
  outcome: 'denied',
  delegationChain: undefined,
  scopesRequested: undefined,
  scopesGranted: undefined,
  correlationId: 'corr',
  sensitiveFieldsHmac: undefined,
  metadata: undefined,
  errorMessage: undefined,
};

/** The n-th event of a log. Its id starts with its position, so ids stay unique whatever the suffix holds. */
function eventAt(position: number, body: EventBody): AuditEvent {
  const { suffix, ...rest } = body;
  return { id: `evt_${position}_${suffix}`, ...rest };
}

/** A row as an attacker with database access could write it: any text in any column. */
const rawRow = (id: string): fc.Arbitrary<AuditRow> => fc.record({
  id: fc.constant(id),
  timestamp: anyText,
  actor_type: anyText,
  actor_id: anyText,
  actor_fingerprint: fc.option(anyText, { nil: null }),
  action: anyText,
  resource_type: anyText,
  resource_id: anyText,
  outcome: anyText,
  delegation_chain: fc.option(anyText, { nil: null }),
  scopes_requested: fc.option(anyText, { nil: null }),
  scopes_granted: fc.option(anyText, { nil: null }),
  correlation_id: anyText,
  sensitive_hmac: fc.option(anyText, { nil: null }),
  metadata_json: fc.option(anyText, { nil: null }),
  error_message: fc.option(anyText, { nil: null }),
  created_at: anyText,
});

const chainKey = fc.uint8Array({ minLength: 32, maxLength: 32 });

const write = fc.oneof(
  fc.record({ batch: fc.constant(false), events: fc.tuple(eventBody), writer: fc.nat({ max: 1 }) }),
  fc.record({ batch: fc.constant(true), events: fc.array(eventBody, { maxLength: 4 }), writer: fc.nat({ max: 1 }) }),
);
type Write = typeof write extends fc.Arbitrary<infer T> ? T : never;

/** Apply the writes through the given backends and return how many events were written. */
function applyWrites(backends: readonly SQLiteBackend[], writes: readonly Write[]): number {
  let position = 0;
  for (const step of writes) {
    const backend = backends[step.writer % backends.length];
    const events = step.events.map((body) => eventAt(position++, body));
    if (step.batch) backend.writeAuditEvents(events);
    else backend.writeAuditEvent(events[0]);
  }
  return position;
}

const column = fc.constantFrom(...HASHED_COLUMNS);

const tamper = fc.oneof(
  fc.record({ kind: fc.constant('edit' as const), row: fc.nat(), column, value: fc.option(anyText, { nil: null }) }),
  fc.record({ kind: fc.constant('swapColumns' as const), row: fc.nat(), a: column, b: column }),
  fc.record({ kind: fc.constant('delete' as const), row: fc.nat() }),
  fc.record({ kind: fc.constant('reorder' as const), a: fc.nat(), b: fc.nat(), withHash: fc.boolean() }),
  fc.record({ kind: fc.constant('truncate' as const), count: fc.integer({ min: 1, max: 4 }) }),
  fc.record({ kind: fc.constant('insertUnchained' as const), forged: rawRow('forged_unchained') }),
  fc.record({ kind: fc.constant('unchain' as const), row: fc.nat() }),
  fc.record({ kind: fc.constant('removeUnchained' as const), row: fc.nat() }),
  fc.record({ kind: fc.constant('rechain' as const), row: fc.nat(), outcome: anyText, key: chainKey }),
  fc.record({ kind: fc.constant('editHash' as const), row: fc.nat(), hash: anyText }),
  fc.record({ kind: fc.constant('append' as const), forged: rawRow('forged_appended'), key: chainKey }),
);
type Tamper = typeof tamper extends fc.Arbitrary<infer T> ? T : never;

/**
 * What a tamper must lead to: verification breaking at a known entry, or,
 * for entries cut off the end, a head that no longer matches the recorded one.
 */
type Expectation = { brokenAt: number } | { entriesLeft: number };

/**
 * Apply one tamper to a log of `entries` chained rows and `unchained` rows
 * from before the chain. Returns what it must lead to, or null when it does
 * not apply to this log (a forger holding the real key is not a forger).
 */
function applyTamper(db: Database.Database, op: Tamper, key: Uint8Array, entries: number, unchained: number): Expectation | null {
  const rows = chainedRows(db);
  if ('key' in op && Buffer.from(op.key).equals(Buffer.from(key))) return null;
  const seqOf = (index: number): number => (index % entries) + 1;
  const bySeq = (seq: number): ChainedRow => rows[seq - 1];
  switch (op.kind) {
    case 'edit': {
      const seq = seqOf(op.row);
      if (op.value === null && !NULLABLE_COLUMNS.includes(op.column)) return null;
      db.prepare(`UPDATE vault_audit_events SET ${op.column} = ? WHERE chain_seq = ?`).run(op.value, seq);
      return { brokenAt: seq };
    }
    case 'swapColumns': {
      const seq = seqOf(op.row);
      const row = bySeq(seq);
      db.prepare(`UPDATE vault_audit_events SET ${op.a} = ?, ${op.b} = ? WHERE chain_seq = ?`).run(row[op.b], row[op.a], seq);
      return { brokenAt: seq };
    }
    case 'delete': {
      const seq = seqOf(op.row);
      db.prepare('DELETE FROM vault_audit_events WHERE chain_seq = ?').run(seq);
      return seq === entries ? { entriesLeft: entries - 1 } : { brokenAt: seq };
    }
    case 'reorder': {
      const [first, second] = [seqOf(op.a), seqOf(op.b)].sort((x, y) => x - y);
      if (first === second) return null;
      const move = db.prepare('UPDATE vault_audit_events SET chain_seq = ? WHERE chain_seq = ?');
      move.run(-1, first);
      move.run(first, second);
      move.run(second, -1);
      if (op.withHash) {
        const setHash = db.prepare('UPDATE vault_audit_events SET chain_hash = ? WHERE chain_seq = ?');
        setHash.run(bySeq(first).chain_hash, first);
        setHash.run(bySeq(second).chain_hash, second);
      }
      return { brokenAt: first };
    }
    case 'truncate': {
      const count = Math.min(op.count, entries);
      db.prepare('DELETE FROM vault_audit_events WHERE chain_seq > ?').run(entries - count);
      return { entriesLeft: entries - count };
    }
    case 'insertUnchained':
      insertRaw(db, op.forged, null, null);
      return { brokenAt: 1 };
    case 'unchain': {
      const seq = seqOf(op.row);
      db.prepare('UPDATE vault_audit_events SET chain_seq = NULL, chain_hash = NULL WHERE chain_seq = ?').run(seq);
      return entries === 1 ? { entriesLeft: 0 } : { brokenAt: 1 };
    }
    case 'removeUnchained': {
      if (unchained === 0) return null;
      const ids = db.prepare('SELECT id FROM vault_audit_events WHERE chain_seq IS NULL ORDER BY id').pluck().all() as string[];
      db.prepare('DELETE FROM vault_audit_events WHERE id = ?').run(ids[op.row % ids.length]);
      return { brokenAt: 1 };
    }
    case 'rechain': {
      const seq = seqOf(op.row);
      db.prepare('UPDATE vault_audit_events SET outcome = ? WHERE chain_seq = ?').run(op.outcome, seq);
      let previous = referenceGenesis(unchained);
      for (const row of chainedRows(db)) {
        previous = referenceHash(op.key, previous, row.chain_seq as number, row);
        db.prepare('UPDATE vault_audit_events SET chain_hash = ? WHERE chain_seq = ?').run(previous, row.chain_seq);
      }
      return { brokenAt: 1 };
    }
    case 'editHash': {
      const seq = seqOf(op.row);
      db.prepare('UPDATE vault_audit_events SET chain_hash = ? WHERE chain_seq = ?').run(op.hash, seq);
      return { brokenAt: seq };
    }
    case 'append': {
      const forgedHash = referenceHash(op.key, bySeq(entries).chain_hash as string, entries + 1, op.forged);
      insertRaw(db, op.forged, entries + 1, forgedHash);
      return { brokenAt: entries + 1 };
    }
  }
}

describe('audit chain properties', () => {
  it('an untouched log of any events verifies, entry by entry in write order, as the documented HMAC chain', () => {
    fc.assert(
      fc.property(chainKey, fc.array(rawRow('legacy'), { maxLength: 3 }), fc.array(write, { maxLength: 6 }), (key, legacy, writes) => {
        const path = vaultDatabaseFile('audit');
        const backends = [new SQLiteBackend(path), new SQLiteBackend(path)];
        try {
          for (const backend of backends) {
            backend.init();
            backend.setAuditChainKey(Buffer.from(key));
          }
          const db = connectionOf(backends[0]);
          db.pragma('synchronous = OFF');
          connectionOf(backends[1]).pragma('synchronous = OFF');
          legacy.forEach((row, index) => insertRaw(db, { ...row, id: `legacy_${index}` }, null, null));

          const written = applyWrites(backends, writes);

          for (const backend of backends) {
            const result = backend.verifyAuditChain();
            expect(result).toMatchObject({ ok: true, entries: written, unchained: legacy.length });
            expect(result.ok && result.head).toEqual(backend.auditChainHead());
          }
          const rows = chainedRows(db);
          expect(rows).toHaveLength(written);
          let previous = referenceGenesis(legacy.length);
          rows.forEach((row, index) => {
            expect(row.chain_seq).toBe(index + 1);
            expect(row.id.startsWith(`evt_${index}_`)).toBe(true);
            previous = referenceHash(key, previous, index + 1, row);
            expect(row.chain_hash).toBe(previous);
          });
          expect(backends[1].auditChainHead()).toEqual(written === 0 ? null : { seq: written, hash: previous });
        } finally {
          for (const backend of backends) connectionOf(backend).close();
        }
      }),
      {
        numRuns: 100,
        examples: [[
          new Uint8Array(32).fill(7),
          [],
          [{ batch: false, writer: 0, events: [PINNED_BODY] }],
        ]],
      },
    );
  });

  it('any single tamper breaks verification at the first entry it affects, or moves the head off the recorded one', () => {
    fc.assert(
      fc.property(
        chainKey,
        fc.array(rawRow('legacy'), { maxLength: 2 }),
        fc.array(write, { minLength: 1, maxLength: 5 }),
        tamper,
        (key, legacy, writes, op) => {
          const { backend, db } = memoryBackend();
          try {
            backend.setAuditChainKey(Buffer.from(key));
            legacy.forEach((row, index) => insertRaw(db, { ...row, id: `legacy_${index}` }, null, null));
            const entries = applyWrites([backend], writes);
            fc.pre(entries > 0);
            const recorded = backend.auditChainHead() as AuditChainHead;
            expect(backend.verifyAuditChain()).toMatchObject({ ok: true, entries, head: recorded });

            const before = snapshot(db);
            let expectation: Expectation | null;
            try {
              expectation = applyTamper(db, op, key, entries, legacy.length);
            } catch (error) {
              fc.pre(!(error instanceof Database.SqliteError));
              throw error;
            }
            fc.pre(expectation !== null && snapshot(db) !== before);

            const result = backend.verifyAuditChain();
            if ('brokenAt' in expectation) {
              expect(result).toMatchObject({ ok: false, brokenAt: expectation.brokenAt });
            } else {
              expect(result).toMatchObject({ ok: true, entries: expectation.entriesLeft });
              const head = result.ok ? result.head : recorded;
              expect(head).toEqual(backend.auditChainHead());
              expect(head?.seq ?? 0).toBe(expectation.entriesLeft);
              expect(head?.hash).not.toBe(recorded.hash);
            }
          } finally {
            db.close();
          }
        },
      ),
      { numRuns: 300 },
    );
  });

  it('a batch holds the write lock from before its first row is read until it commits', () => {
    fc.assert(
      fc.property(
        chainKey,
        fc.array(eventBody, { maxLength: 3 }),
        fc.array(eventBody, { minLength: 1, maxLength: 4 }),
        fc.nat(),
        (key, earlier, batch, probeAt) => {
          const path = vaultDatabaseFile('audit-lock');
          const backend = new SQLiteBackend(path);
          backend.init();
          backend.setAuditChainKey(Buffer.from(key));
          const db = connectionOf(backend);
          db.pragma('synchronous = OFF');
          const other = new Database(path, { timeout: 0 });
          try {
            const events = [...earlier, ...batch].map((body, index) => eventAt(index, body));
            for (const event of events.slice(0, earlier.length)) backend.writeAuditEvent(event);

            const outcomes: string[] = [];
            const probed = events[earlier.length + (probeAt % batch.length)];
            const timestamp = new Date(probed.timestamp.getTime());
            timestamp.toISOString = function toISOString(this: Date): string {
              try {
                other.exec('BEGIN IMMEDIATE');
                other.exec('ROLLBACK');
                outcomes.push('write lock was free');
              } catch (error) {
                outcomes.push(error instanceof Database.SqliteError ? error.code : String(error));
              }
              return Date.prototype.toISOString.call(this);
            };
            probed.timestamp = timestamp;

            backend.writeAuditEvents(events.slice(earlier.length));

            expect(outcomes).toEqual(['SQLITE_BUSY']);
            expect(backend.verifyAuditChain()).toMatchObject({ ok: true, entries: events.length });
          } finally {
            other.close();
            db.close();
          }
        },
      ),
      { numRuns: 50, examples: [[new Uint8Array(32).fill(7), [], [PINNED_BODY], 0]] },
    );
  });

  it('the chain hash is the documented HMAC over the previous hash, the sequence number and every column in order', () => {
    const pinned: AuditRow = {
      id: 'evt_pin', timestamp: '2026-10-30T00:00:00.000Z', actor_type: 'agent', actor_id: 'did:key:z6MkAgent',
      actor_fingerprint: null, action: 'delegate', resource_type: 'token', resource_id: 'google/alice', outcome: 'success',
      delegation_chain: '["a"]', scopes_requested: '["openid"]', scopes_granted: null, correlation_id: 'corr_pin',
      sensitive_hmac: null, metadata_json: '{"n":1}', error_message: null, created_at: '2026-10-30T00:00:01.000Z',
    };
    const distinct = Object.fromEntries(HASHED_COLUMNS.map((name, index) => [name, `v${String(index + 1).padStart(2, '0')}`])) as unknown as AuditRow;
    fc.assert(
      fc.property(chainKey, anyText, fc.nat(), rawRow('evt'), (key, previous, seq, row) => {
        expect(auditChainHash(Buffer.from(key), previous, seq, row)).toBe(referenceHash(key, previous, seq, row));
      }),
      {
        examples: [
          [new Uint8Array(32).fill(7), 'cred-audit-chain-v1:0', 1, pinned],
          [new Uint8Array(32).fill(7), 'cred-audit-chain-v1:0', 1, distinct],
        ],
      },
    );
    expect(referenceHash(new Uint8Array(32).fill(7), referenceGenesis(0), 1, pinned)).toBe('Yxg0YKGq69LOBIf1RfQTtKtEWihd3RbA97CUMvvYJSE');
    expect(referenceHash(new Uint8Array(32).fill(7), referenceGenesis(0), 1, distinct)).toBe('n-9eyumMc9s49AZPHGp9G0Uu8laY4pKtkItAPxbba2g');
  });
});
