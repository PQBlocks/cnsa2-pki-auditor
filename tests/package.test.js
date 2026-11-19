'use strict';

// S12 — [S8] Tree-shakeable package.json
//
// Contract under test:
//   - package.json "exports" declares an entry for each of the nine named
//     exports (plus the root ".") and they point at files that exist;
//   - "main", "module", and "browser" all point to the same lib/index.js;
//   - "sideEffects" is false;
//   - the lib/ tree is loadable (the CJS entry the published package resolves);
//   - `npm pack --json` produces a tarball whose file list covers the lib/
//     sources the entry needs, plus the golden vectors the shipped tests read.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const LANE = path.resolve(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(LANE, 'package.json'), 'utf8'));

const NINE = [
  'auditEstate', 'auditStream', 'verifyCertificate', 'loadRegistry',
  'buildReport', 'generateSARIF', 'generateCBOM', 'parsePEM', 'parseDER',
];

test('[S12] "sideEffects" is false so bundlers may tree-shake', () => {
  assert.equal(pkg.sideEffects, false);
});

test('[S12] "main", "module" and "browser" all point to lib/index.js', () => {
  assert.equal(pkg.main, './lib/index.js');
  assert.equal(pkg.module, './lib/index.js');
  assert.equal(pkg.browser, './lib/index.js');
  assert.ok(fs.existsSync(path.join(LANE, 'lib/index.js')));
});

test('[S12] "exports" maps each of the nine named exports to a subpath', () => {
  for (const name of NINE) {
    const target = pkg.exports[`./${name}`];
    assert.ok(target, `exports["./${name}"] exists`);
    assert.ok(fs.existsSync(path.join(LANE, target)), `exports["./${name}"] -> ${target} exists`);
  }
  assert.ok(fs.existsSync(path.join(LANE, pkg.exports['.'])), 'root "." target exists');
});

test('[S12] lib/index.js loads and exports exactly the nine functions', () => {
  const api = require(path.join(LANE, 'lib/index.js'));
  assert.deepEqual(Object.keys(api).sort(), [...NINE].sort());
  for (const name of NINE) assert.equal(typeof api[name], 'function');
});

test('[S12] npm pack --json tarball contains lib/index.js, registry.json and the golden corpus', () => {
  const out = execFileSync('npm', ['pack', '--json', '--pack-destination', LANE], {
    cwd: LANE,
    encoding: 'utf8',
  });
  const parsed = JSON.parse(out);
  const pkgEntry = Object.values(parsed)[0];
  const tarball = path.join(LANE, pkgEntry.filename);
  try {
    const listing = execFileSync('tar', ['-tzf', tarball], { encoding: 'utf8' });
    const files = listing.split('\n').filter(Boolean).map((f) => f.replace(/^package\//, ''));
    assert.ok(files.includes('lib/index.js'), 'tarball ships lib/index.js');
    assert.ok(files.includes('lib/registry.json'), 'tarball ships lib/registry.json');
    assert.ok(files.includes('src/der.js'), 'tarball ships src/der.js (an export target)');
    assert.ok(
      files.some((f) => f.includes('brief/golden-vectors/valid-corpus.pem')),
      'tarball ships the golden corpus the shipped test reads',
    );
  } finally {
    fs.rmSync(tarball, { force: true });
  }
});