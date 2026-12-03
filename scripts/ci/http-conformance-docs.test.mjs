import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const matrix = new URL('../../docs/conformance/http-02-matrix.md', import.meta.url);
const markdown = readFileSync(matrix, 'utf8');
const sourceLinks = /\]\((\.\.\/\.\.\/packages\/[^#\s)]+)(?:#([^\s)]+))?(?: "([^"]*)")?\)/g;
const testDeclaration = /^\s*(?:it|test)(?:\.[\w]+)?\(\s*(['"`])((?:\\.|(?!\1).)+)\1\s*,/gm;

test('HTTP conformance source links point to the named evidence', () => {
  const links = [...markdown.matchAll(sourceLinks)];
  assert.ok(links.length > 0, 'Missing conformance source links');
  for (const [, path, fragment, title] of links) {
    const source = readFileSync(new URL(path, matrix), 'utf8').split(/\r?\n/);
    if (!fragment) continue;
    const range = `${path}#${fragment}`;
    const lines = /^L(\d+)(?:-L(\d+))?$/.exec(fragment);
    assert.ok(lines, `Invalid line range in ${range}`);
    const [, first, last = first] = lines;
    assert.ok(Number(first) > 0 && Number(last) >= Number(first) && Number(last) <= source.length, range);
    if (path.endsWith('.test.ts')) {
      const snippet = source.slice(Number(first) - 1, Number(last)).join('\n');
      const names = [...snippet.matchAll(testDeclaration)].map(([, , name]) =>
        name.replaceAll('&', '&amp;').replaceAll('"', '&quot;'),
      );
      assert.ok(names.length > 0, `No named test in ${range}`);
      assert.equal(title, names.join(' · '), `Update the named evidence for ${range}`);
    }
  }
});

test('the matrix names the registered SDK exercise route', () => {
  const source = readFileSync(new URL('../../packages/server/src/server.ts', import.meta.url), 'utf8');
  const route = /SDK's brokered exercise route is `POST ([^\s`]+)`/.exec(markdown);
  assert.ok(route, 'Missing SDK exercise route in the matrix');
  assert.ok(source.includes(`app.post('${route[1]}',`), `The SDK does not register POST ${route[1]}`);
});
