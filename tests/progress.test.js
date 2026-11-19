'use strict';

// S8 — [S4] ProgressEvent & summary counters (spec §1 ProgressEvent/AuditOptions;
// §1 E2/E5 non-cert skipped, E12 duplicates; S8 slice row; §3 R1/R3)
//
// Contract under test:
//   - onProgress(ev) fires on every stage transition: walk -> parse -> verdict
//     -> emit -> done;
//   - index is the 0-based position within the stage; total is set for
//     'walk' and 'parse' (the stages that know their size);
//   - summary.skipped increments for non-certificate files (E2/E5);
//   - summary.duplicates increments for DER-deduped certs (E12);
//   - a throwing onProgress callback aborts with E_PROGRESS (spec §1);
//   - a non-function onProgress is rejected with E_TYPE;
//   - src/index.d.ts exports ProgressEvent as a type-only export (R3).

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const { auditEstate } = require('../src/audit-estate.js');

const LANE = path.resolve(__dirname, '..');
const CORPUS = path.join(LANE, 'brief', 'golden-vectors', 'valid-corpus.pem');

function tmpBase() {
  const base = process.env.TMPDIR || os.tmpdir();
  fs.mkdirSync(base, { recursive: true });
  return base;
}

function collect() {
  const events = [];
  return { events, onProgress: (ev) => events.push(ev) };
}

test('[S8] event sequence on the golden corpus: walk -> parse -> verdict -> emit -> done', async () => {
  const { events, onProgress } = collect();
  const result = await auditEstate({
    paths: [CORPUS], deadline: '2026-11-14', scanDate: '2026-11-14', onProgress,
  });

  assert.deepEqual(events.map((e) => e.stage), ['walk', 'parse', 'verdict', 'emit', 'done']);
  assert.deepEqual(events[0], { stage: 'walk', file: CORPUS, index: 0, total: 1 });
  assert.deepEqual(events[1], { stage: 'parse', file: CORPUS, index: 0, total: 1 });
  assert.deepEqual(events[2], { stage: 'verdict', file: CORPUS, index: 0 });
  assert.deepEqual(events[3], { stage: 'emit', index: 0 });
  assert.deepEqual(events[4], { stage: 'done', index: 0 });
  assert.equal(result.summary.total, 1);
});

test('[S8] non-cert files increment summary.skipped and get no verdict event (E2/E5)', async () => {
  const dir = fs.mkdtempSync(path.join(tmpBase(), 'cnsa2-s8-e2-'));
  try {
    fs.writeFileSync(path.join(dir, 'good.pem'), fs.readFileSync(CORPUS, 'utf8'));
    fs.writeFileSync(path.join(dir, 'junk.txt'), 'not a certificate');

    const { events, onProgress } = collect();
    const result = await auditEstate({ paths: [dir], deadline: '2026-11-14', scanDate: '2026-11-14', onProgress });

    assert.equal(result.summary.skipped, 1, 'the junk file is counted skipped');
    const parseEvents = events.filter((e) => e.stage === 'parse');
    const verdictEvents = events.filter((e) => e.stage === 'verdict');
    assert.equal(parseEvents.length, 2, 'both files reach the parse stage');
    assert.equal(verdictEvents.length, 1, 'only the valid cert reaches the verdict stage');
    assert.deepEqual(events.map((e) => e.stage).slice(0, 2), ['walk', 'walk']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('[S8] DER-identical duplicates increment summary.duplicates (E12) and still report the verdict stage', async () => {
  const dir = fs.mkdtempSync(path.join(tmpBase(), 'cnsa2-s8-e12-'));
  try {
    const pem = fs.readFileSync(CORPUS, 'utf8');
    fs.writeFileSync(path.join(dir, 'a.pem'), pem);
    fs.writeFileSync(path.join(dir, 'b.pem'), pem);

    const { events, onProgress } = collect();
    const result = await auditEstate({ paths: [dir], deadline: '2026-11-14', scanDate: '2026-11-14', onProgress });

    assert.equal(result.summary.duplicates, 1);
    const verdictEvents = events.filter((e) => e.stage === 'verdict');
    assert.equal(verdictEvents.length, 2, 'both DER-identical files report the verdict stage');
    assert.deepEqual(verdictEvents.map((e) => e.index), [0, 1], 'verdict indices are 0-based within the stage');
    assert.equal(result.verdicts.length, 1, 'the duplicate yields no verdict');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('[S8] empty estate emits only emit -> done (no walk/parse/verdict events)', async () => {
  const { events, onProgress } = collect();
  const result = await auditEstate({ paths: [], deadline: '2026-11-14', onProgress });
  assert.deepEqual(events, [{ stage: 'emit', index: 0 }, { stage: 'done', index: 0 }]);
  assert.equal(result.summary.total, 0);
});

test('[S8] index is the 0-based position within each stage and total matches the file count', async () => {
  const dir = fs.mkdtempSync(path.join(tmpBase(), 'cnsa2-s8-idx-'));
  try {
    const pem = fs.readFileSync(CORPUS, 'utf8');
    fs.writeFileSync(path.join(dir, 'a.pem'), pem);
    fs.writeFileSync(path.join(dir, 'b.pem'), pem);
    fs.writeFileSync(path.join(dir, 'c.pem'), pem); // identical -> duplicates

    const { events, onProgress } = collect();
    await auditEstate({ paths: [dir], deadline: '2026-11-14', scanDate: '2026-11-14', onProgress });

    const walk = events.filter((e) => e.stage === 'walk');
    assert.deepEqual(walk.map((e) => e.index), [0, 1, 2]);
    for (const e of walk) assert.equal(e.total, 3);
    const parse = events.filter((e) => e.stage === 'parse');
    assert.deepEqual(parse.map((e) => e.index), [0, 1, 2]);
    for (const e of parse) assert.equal(e.total, 3);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('[S8] a throwing onProgress callback aborts with E_PROGRESS', async () => {
  await assert.rejects(
    () => auditEstate({
      paths: [CORPUS],
      deadline: '2026-11-14',
      onProgress: () => { throw new Error('consumer exploded'); },
    }),
    (err) => err && err.code === 'E_PROGRESS' && /onProgress threw/.test(err.message)
  );
});

test('[S8] a non-function onProgress is rejected with E_TYPE', async () => {
  await assert.rejects(
    () => auditEstate({ paths: [], deadline: '2026-11-14', onProgress: 'yes' }),
    (err) => err && err.code === 'E_TYPE'
  );
});

test('[S8] src/index.d.ts exports ProgressEvent as a type-only export (R3)', async () => {
  const dts = fs.readFileSync(path.join(LANE, 'src', 'index.d.ts'), 'utf8');
  assert.match(dts, /export interface ProgressEvent\s*\{/, 'ProgressEvent is exported as a type');
  assert.match(dts, /stage:\s*'walk'\s*\|\s*'parse'\s*\|\s*'verdict'\s*\|\s*'emit'\s*\|\s*'done'/, 'the stage union matches the spec');
  assert.match(dts, /index:\s*number/, 'index is a number');
  assert.match(dts, /total\?:\s*number/, 'total is optional');
  assert.doesNotMatch(dts, /const ProgressEvent|let ProgressEvent|var ProgressEvent/, 'ProgressEvent is not a runtime binding');
});
