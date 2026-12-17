const test = require('node:test');
const assert = require('node:assert/strict');
const ScanReport = require('../models/ScanReport');
const { MAX_FILE_SIZE } = require('../models/ScanReport');

function makeReport(overrides = {}) {
  return new ScanReport({
    sha256: 'a'.repeat(64),
    fileName: 'sample.bin',
    fileSize: 1,
    verdict: 'Clean',
    engines: {
      clamav: { status: 'Unavailable', detected: false, result: 'ClamAV daemon offline' },
      heuristics: { detected: false, entropy: 0, flags: [] },
    },
    ...overrides,
  });
}

test('fileSize accepts zero and the configured maximum, but rejects one byte over', async () => {
  await makeReport({ fileSize: 0 }).validate();
  await makeReport({ fileSize: MAX_FILE_SIZE }).validate();

  await assert.rejects(
    makeReport({ fileSize: MAX_FILE_SIZE + 1 }).validate(),
    (err) => err.name === 'ValidationError' && Boolean(err.errors.fileSize)
  );
});

test('fileSize rejects negative and fractional values', async () => {
  for (const fileSize of [-1, 1.5]) {
    await assert.rejects(
      makeReport({ fileSize }).validate(),
      (err) => err.name === 'ValidationError' && Boolean(err.errors.fileSize)
    );
  }
});

test('heuristic flags must be unique after trimming', async () => {
  await assert.rejects(
    makeReport({
      verdict: 'Suspicious',
      engines: {
        clamav: { status: 'Scanned', detected: false, result: 'Clean' },
        heuristics: { detected: true, entropy: 0, flags: [' header mismatch ', 'header mismatch'] },
      },
    }).validate(),
    (err) => err.name === 'ValidationError' && Boolean(err.errors['engines.heuristics.flags'])
  );
});

test('verdict must agree with engine detections', async (t) => {
  await t.test('Clean is valid when neither engine flags the file', async () => {
    await makeReport({
      engines: {
        clamav: { status: 'Scanned', detected: false, result: 'Clean' },
        heuristics: { detected: false, entropy: 0, flags: [] },
      },
    }).validate();
  });

  await t.test('Suspicious requires heuristic flags without a ClamAV detection', async () => {
    await makeReport({
      verdict: 'Suspicious',
      engines: {
        clamav: { status: 'Scanned', detected: false, result: 'Clean' },
        heuristics: { detected: true, entropy: 1, flags: ['header mismatch'] },
      },
    }).validate();

    await assert.rejects(
      makeReport({ verdict: 'Suspicious' }).validate(),
      (err) => err.name === 'ValidationError' && Boolean(err.errors.verdict)
    );
  });

  await t.test('ClamAV detection requires Malicious verdict', async () => {
    await assert.rejects(
      makeReport({
        verdict: 'Clean',
        engines: {
          clamav: { status: 'Scanned', detected: true, result: 'Test.Threat' },
          heuristics: { detected: false, entropy: 0, flags: [] },
        },
      }).validate(),
      (err) => err.name === 'ValidationError' && Boolean(err.errors.verdict)
    );

    await makeReport({
      verdict: 'Malicious',
      engines: {
        clamav: { status: 'Scanned', detected: true, result: 'Test.Threat' },
        heuristics: { detected: false, entropy: 0, flags: [] },
      },
    }).validate();
  });
});

test('strict throw rejects unknown fields at the report and nested engine levels', () => {
  assert.throws(
    () => makeReport().set('unexpected', true),
    (err) => err.name === 'StrictModeError'
  );

  assert.throws(
    () => makeReport().set('engines.unexpected', true),
    (err) => err.name === 'StrictModeError'
  );
});
