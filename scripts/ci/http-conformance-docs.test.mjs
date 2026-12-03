import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const matrix = new URL('../../docs/conformance/http-02-matrix.md', import.meta.url);
const markdown = readFileSync(matrix, 'utf8');
const baselineLink = /Source and test definitions inspected at SDK commit \[`[0-9a-f]+`\]\(https:\/\/github\.com\/cred-ninja\/sdk\/tree\/([0-9a-f]{40})\)/;
const sourceLinks = /\]\((?:https:\/\/github\.com\/cred-ninja\/sdk\/blob\/([^/]+)\/|\.\.\/\.\.\/)(packages\/[^#\s)]+)(?:#([^\s)]+))?(?: "([^"]*)")?\)/g;
const testDeclaration = /^\s*(?:it|test)(?:\.[\w]+)?\(\s*(['"`])((?:\\.|(?!\1).)+)\1\s*,/gm;

test('HTTP conformance source links point to the named evidence', () => {
  const baseline = baselineLink.exec(markdown)?.[1];
  assert.ok(baseline, 'Missing SDK evidence baseline');
  const links = [...markdown.matchAll(sourceLinks)];
  assert.ok(links.length > 0, 'Missing conformance source links');
  for (const [, revision, path, fragment, title] of links) {
    const source = readFileSync(new URL(`../../${path}`, matrix), 'utf8');
    if (!revision && !fragment) continue;
    const range = `${path}#${fragment}`;
    assert.equal(revision, baseline, `Pin ${range} to the evidence baseline`);
    const lines = /^L(\d+)(?:-L(\d+))?$/.exec(fragment ?? '');
    assert.ok(lines, `Invalid line range in ${range}`);
    const [, first, last = first] = lines;
    assert.ok(Number(first) > 0 && Number(last) >= Number(first), range);
    if (path.endsWith('.test.ts')) {
      assert.ok(title, `Missing test names for ${range}`);
      const names = new Set([...source.matchAll(testDeclaration)].map(([, , name]) =>
        name.replaceAll('&', '&amp;').replaceAll('"', '&quot;'),
      ));
      for (const name of title.split(' · ')) {
        assert.ok(names.has(name), `Update the named evidence for ${range}. Missing test: ${name}`);
      }
    }
  }
});

test('the matrix names the registered SDK exercise route', () => {
  const source = readFileSync(new URL('../../packages/server/src/server.ts', import.meta.url), 'utf8');
  const route = /SDK's brokered exercise route is `POST ([^\s`]+)`/.exec(markdown);
  assert.ok(route, 'Missing SDK exercise route in the matrix');
  assert.ok(source.includes(`app.post('${route[1]}',`), `The SDK does not register POST ${route[1]}`);
});
