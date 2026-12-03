/**
 * The leak guard's marker scanners read the file each tracked path names,
 * whatever the path looks like: a file that carries a marker is flagged and
 * a clean file passes, for any filename Git can track.
 *
 * Fixed bugs this covers:
 * - ed191f5 a tracked file named `-` was handed to grep as its operand, which
 *   reads standard input instead, so that file was never scanned.
 * - CHANGELOG 2.2.0 "CI security": the inventories were not NUL-delimited, so
 *   filenames holding Unicode, tabs, newlines or a leading dash were split or
 *   read as options.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import fc from 'fast-check';
import * as yaml from 'js-yaml';

const steps = yaml.load(readFileSync(new URL('../../.github/workflows/public-leak-guard.yml', import.meta.url), 'utf8')).jobs['leak-guard'].steps;
const stepRun = (name) => steps.find((s) => s.name === name).run;

const INTERNAL_STEP = 'Block internal markers in public files';
const PRIVATE_STEP = 'Block private correspondence markers in public files';
const MARKED = [['SESSION', 'PACKAGE'].join('_'), 'Stance:' + ' WATCH'].join('\n');
const CLEAN = 'ordinary fixture\n';

const NASTY = ['-', '-', '--', ' ', '\t', '\n', "'", '"', '$', '`', '*', '?', '[', ']', '\\', ';', '&', '|', '#', '~', '!', '%', ':', '=', '(', ')', '<', '>', '{', '}', ',', '@', 'é', '日', 'a', 'B', '0', '_'];

const nameArb = fc.array(fc.constantFrom(...NASTY), { minLength: 1, maxLength: 10 }).map((chars) => chars.join(''));

const filenameArb = fc.oneof(
  { weight: 2, arbitrary: fc.constantFrom('-', '--', '-e', '-f', '-r', '--file=x', '-- -', '- ', ' -') },
  { weight: 4, arbitrary: nameArb },
  { weight: 2, arbitrary: nameArb.map((name) => `${name}.md`) },
  { weight: 1, arbitrary: fc.tuple(nameArb, nameArb).map(([dir, name]) => `${dir}/${name}`) },
);

/** Paths the scanners skip on purpose, or that Git itself will not track. */
function outOfScope(filename) {
  if (filename.split('/').some((part) => part === '.' || part === '..' || part.toLowerCase() === '.git')) return true;
  return /\.(png|jpe?g|gif|svg|ico|pdf|woff2?)$/.test(filename) || /(^|\/)(__tests__|tests)\//.test(filename) || /\.(test|spec)\./.test(filename);
}

function scan(filename, content) {
  const dir = mkdtempSync(join(tmpdir(), 'cred leak guard property-'));
  try {
    mkdirSync(dirname(join(dir, filename)), { recursive: true });
    writeFileSync(join(dir, filename), content);
    const execute = (binary, args) => {
      const result = spawnSync(binary, args, { cwd: dir, env: { ...process.env, RUNNER_TEMP: dir }, encoding: 'utf8' });
      if (result.error) throw result.error;
      assert.equal(typeof result.status, 'number');
      return result;
    };
    assert.equal(execute('git', ['init', '-q']).status, 0);
    assert.equal(execute('git', ['--literal-pathspecs', 'add', '--', filename]).status, 0);
    assert.equal(execute('bash', ['-c', stepRun('Collect tracked files')]).status, 0);
    return {
      internal: execute('bash', ['-c', stepRun(INTERNAL_STEP)]).status,
      private: execute('bash', ['-c', stepRun(PRIVATE_STEP)]).status,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('both marker scanners flag a marked file and pass a clean one, whatever the file is called', () => {
  fc.assert(
    fc.property(filenameArb, (filename) => {
      fc.pre(!outOfScope(filename));
      const marked = scan(filename, MARKED);
      assert.notEqual(marked.internal, 0, `internal marker missed in ${JSON.stringify(filename)}`);
      assert.notEqual(marked.private, 0, `correspondence marker missed in ${JSON.stringify(filename)}`);
      const clean = scan(filename, CLEAN);
      assert.equal(clean.internal, 0, `clean file flagged: ${JSON.stringify(filename)}`);
      assert.equal(clean.private, 0, `clean file flagged: ${JSON.stringify(filename)}`);
    }),
    { numRuns: 30, examples: [['-'], ['--notes.md'], ['docs/line\n-notes.md'], ['docs/tab\t-notes.md'], ['docs/é-notes.md']] },
  );
});
