import { ManagedAgentsError } from '@credninja/managed-agents';
import { runA1 } from './a1.mjs';
import { FixtureFailure } from './fixtures.mjs';
import { runPathB } from './path-b.mjs';

let flow = 'A1';
try {
  const a1 = await runA1();
  flow = 'Path B';
  const pathB = await runPathB();
  for (const result of [a1, ...pathB]) console.log(JSON.stringify(result));
  console.log('3 fixture flows passed over local HTTP. Secret disclosure checks passed.');
} catch (error) {
  const detail = error instanceof FixtureFailure ? error.message
    : error instanceof ManagedAgentsError ? `Cred reported ${error.code}.` : 'A Cred or HTTP operation failed.';
  console.error(`${flow} failed. ${detail}`);
  process.exitCode = 1;
}
