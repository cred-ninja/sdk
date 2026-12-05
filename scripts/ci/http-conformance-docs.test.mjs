import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const matrixNames = ['http-02-matrix.md', 'http-03-matrix.md'];
const baselineLink = /Source and test definitions inspected at SDK commit \[`[0-9a-f]+`\]\(https:\/\/github\.com\/cred-ninja\/sdk\/tree\/([0-9a-f]{40})\)/;
const sourceLinks = /\[([^\]\n]+)\]\((?:https:\/\/github\.com\/cred-ninja\/sdk\/blob\/([^/]+)\/|\.\.\/\.\.\/)(packages\/[^#\s)]+)(?:#([^\s)]+))?(?: "([^"]*)")?\)/g;
const testDeclaration = /^\s*(?:it|test)(?:\.[\w]+)?\(\s*(['"`])((?:\\.|(?!\1).)+)\1\s*,/gm;

function checkSourceLinks(matrix, markdown) {
  const baseline = baselineLink.exec(markdown)?.[1];
  assert.ok(baseline, 'Missing SDK evidence baseline');
  const links = [...markdown.matchAll(sourceLinks)];
  assert.ok(links.length > 0, 'Missing conformance source links');
  for (const [, label, revision, path, fragment, title] of links) {
    const source = readFileSync(new URL(`../../${path}`, matrix), 'utf8');
    const namedTests = title ?? /^`([^`]+)`$/.exec(label)?.[1];
    if (!revision && !fragment && !namedTests) continue;
    const range = fragment ? `${path}#${fragment}` : path;
    if (revision || fragment) {
      assert.equal(revision, baseline, `Pin ${range} to the evidence baseline`);
      const lines = /^L(\d+)(?:-L(\d+))?$/.exec(fragment ?? '');
      assert.ok(lines, `Invalid line range in ${range}`);
      const [, first, last = first] = lines;
      assert.ok(Number(first) > 0 && Number(last) >= Number(first), range);
    }
    if (path.endsWith('.test.ts')) {
      assert.ok(namedTests, `Missing test names for ${range}`);
      const names = new Set([...source.matchAll(testDeclaration)].map(([, , name]) =>
        name.replaceAll('&', '&amp;').replaceAll('"', '&quot;'),
      ));
      for (const name of namedTests.split(' · ')) {
        assert.ok(names.has(name), `Update the named evidence for ${range}. Missing test: ${name}`);
      }
    }
  }
}

function checkRegisteredRoutes(markdown) {
  const source = readFileSync(new URL('../../packages/server/src/server.ts', import.meta.url), 'utf8');
  const registered = new Set();
  const registrations = /^\s*app\.(get|post|delete)\(\s*(\[[^\]]+\]|'[^']+'|\/\^(?:\\\/|[a-z0-9-])+\$\/)\s*,/gm;
  for (const [, method, paths] of source.matchAll(registrations)) {
    if (paths.startsWith('/^')) {
      registered.add(method.toUpperCase() + ' ' + paths.slice(2, -2).replaceAll('\\/', '/'));
      continue;
    }
    for (const [, path] of paths.matchAll(/'([^']+)'/g)) {
      registered.add(`${method.toUpperCase()} ${path}`);
    }
  }
  const routes = [...markdown.matchAll(/^\| `(\w+ \/[^`]+)` \|/gm)];
  assert.ok(routes.length > 0, 'Missing SDK route table in the matrix');
  for (const [, route] of routes) {
    assert.ok(registered.has(route), `The SDK does not register ${route}`);
  }
}

for (const name of matrixNames) {
  const matrix = new URL(`../../docs/conformance/${name}`, import.meta.url);
  const markdown = readFileSync(matrix, 'utf8');
  test(`${name} source links point to the named evidence`, () => {
    checkSourceLinks(matrix, markdown);
  });
  test(`${name} names registered SDK routes`, () => {
    checkRegisteredRoutes(markdown);
  });

  if (name === 'http-02-matrix.md') {
    test(`${name} links each incomplete HTTP requirement to an issue`, () => {
      const rows = [...markdown.matchAll(/^\| (.+?) \| (?:Partial|Gap|Optional) \| (.+) \|$/gm)];
      assert.ok(rows.length > 0, 'Missing incomplete HTTP requirements in the matrix');
      for (const [, requirement, evidence] of rows) {
        assert.match(evidence, /\]\(https:\/\/github\.com\/cred-ninja\/sdk\/issues\/\d+\)/, requirement);
      }
    });
  }
}
