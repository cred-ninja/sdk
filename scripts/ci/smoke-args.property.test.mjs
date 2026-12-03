/**
 * The npm smoke script runs only with no arguments or with exactly
 * `--registry-version <semver>`. Any other argument list is refused with the
 * usage message before the script creates a directory or installs anything.
 *
 * Fixed bugs this covers:
 * - c9248c1 "fix(smoke): reject trailing registry verification arguments":
 *   arguments after the version were ignored, so a mistyped invocation ran
 *   the smoke against something other than what the caller named.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import fc from 'fast-check';

const script = fileURLToPath(new URL('../smoke-npm-packages.mjs', import.meta.url));
const VERSION = /^\d+\.\d+\.\d+(?:-[\w.-]+)?$/;

const versionArb = fc.oneof(
  fc.tuple(fc.nat({ max: 20 }), fc.nat({ max: 20 }), fc.nat({ max: 20 })).map((parts) => parts.join('.')),
  fc.constantFrom('2.2.0-rc.1', '1.0.0-beta_2'),
);

const badVersionArb = fc.constantFrom('', 'latest', '1.2', '1.2.3.4', 'v1.2.3', '1.2.3 ', ' 1.2.3', '1.2.3-', '1.2.3;id', '1.2.3-$(id)', '1.2.3\n4.5.6', '../1.2.3', '1.2.3+build', '--registry-version');

const strayArb = fc.oneof(fc.constantFrom('--registry-version', '--help', '-h', '--', '2.2.0', 'extra', ''), fc.string({ maxLength: 8 }));

const refusedArgsArb = fc.oneof(
  fc.tuple(versionArb, fc.array(strayArb, { minLength: 1, maxLength: 3 })).map(([version, rest]) => ['--registry-version', version, ...rest]),
  fc.constant(['--registry-version']),
  badVersionArb.map((version) => ['--registry-version', version]),
  versionArb.map((version) => [version, '--registry-version']),
  versionArb.map((version) => [`--registry-version=${version}`]),
  fc.array(strayArb, { minLength: 1, maxLength: 3 }),
);

function accepted(args) {
  return args.length === 0 || (args.length === 2 && args[0] === '--registry-version' && VERSION.test(args[1]));
}

test('any argument list other than the two accepted shapes is refused with usage before anything is created', () => {
  fc.assert(
    fc.property(refusedArgsArb, (args) => {
      fc.pre(!accepted(args) && !args.some((arg) => arg.includes('\0')));
      const scratch = mkdtempSync(join(tmpdir(), 'cred-smoke-args-'));
      try {
        const result = spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', timeout: 20_000, env: { ...process.env, TMPDIR: scratch } });
        assert.equal(result.signal, null, `the script kept running for ${JSON.stringify(args)}`);
        assert.notEqual(result.status, 0, `accepted ${JSON.stringify(args)}`);
        assert.match(result.stderr, /Usage: smoke-npm-packages\.mjs \[--registry-version VERSION\]/);
        assert.deepEqual(readdirSync(scratch), [], `work started before refusing ${JSON.stringify(args)}`);
      } finally {
        rmSync(scratch, { recursive: true, force: true });
      }
    }),
    { numRuns: 30, examples: [[['--registry-version', '2.2.0', 'extra']], [['--registry-version', '2.2.0', '--registry-version', '9.9.9']], [['--registry-version']]] },
  );
});
