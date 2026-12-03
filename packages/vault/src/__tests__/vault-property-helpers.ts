/**
 * Shared pieces for the vault property tests: generators for the text an
 * attacker or a provider can put into a stored column, temporary vault
 * directories, and access to a SQLite backend's own connection.
 */
import fc from 'fast-check';
import { copyFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type Database from 'better-sqlite3';
import { SQLiteBackend } from '../storage/sqlite.js';

/** One UTF-16 code unit, so a string built from these can hold a lone surrogate. */
const codeUnit = fc.integer({ min: 0, max: 0xffff }).map((unit) => String.fromCharCode(unit));

/**
 * Any JavaScript string a request body can carry after JSON.parse: ASCII,
 * full Unicode, NUL, lone surrogates, and the spellings that are easy to
 * confuse with an absent value.
 */
export const anyText: fc.Arbitrary<string> = fc.oneof(
  { weight: 4, arbitrary: fc.string({ maxLength: 12 }) },
  { weight: 2, arbitrary: fc.string({ unit: 'binary', maxLength: 8 }) },
  { weight: 1, arbitrary: fc.string({ unit: codeUnit, maxLength: 6 }) },
  { weight: 1, arbitrary: fc.constantFrom('', 'null', ' ', 'a\u0000b', '\ud800', 'x\udfffy', '[]', '{}') },
);

/** Short identifiers that collide often, so generated rows share agents, services and users. */
export const smallId = (prefix: string, count: number): fc.Arbitrary<string> =>
  fc.integer({ min: 0, max: count - 1 }).map((n) => `${prefix}${n}`);

const directories: string[] = [];
let template: string | null = null;

/** A fresh temporary directory, removed by removeTempDirs(). */
export function tempDir(label: string): string {
  const dir = mkdtempSync(join(tmpdir(), `cred-prop-${label}-`));
  directories.push(dir);
  return dir;
}

/** Remove every directory tempDir() handed out. Call it from afterAll. */
export function removeTempDirs(): void {
  for (const dir of directories.splice(0)) rmSync(dir, { recursive: true, force: true });
  template = null;
}

/**
 * The backend's own SQLite connection. Its accessor is private, so the cast
 * names the one method used; tests need the connection to tamper with stored
 * rows and to close in-memory databases between runs.
 */
export function connectionOf(backend: SQLiteBackend): Database.Database {
  return (backend as unknown as { ensureDb(): Database.Database }).ensureDb();
}

/** An initialized in-memory SQLite backend and its connection. */
export function memoryBackend(): { backend: SQLiteBackend; db: Database.Database } {
  const backend = new SQLiteBackend(':memory:');
  backend.init();
  return { backend, db: connectionOf(backend) };
}

/**
 * A new SQLite vault database file with every table already created. It is
 * copied from one template per test file, so a run does not pay for the
 * schema again.
 */
export function vaultDatabaseFile(label: string): string {
  if (template === null) {
    template = join(tempDir('template'), 'vault.db');
    const backend = new SQLiteBackend(template);
    backend.init();
    connectionOf(backend).close();
  }
  const path = join(tempDir(label), 'vault.db');
  copyFileSync(template, path);
  return path;
}
