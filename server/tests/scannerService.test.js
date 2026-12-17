const test = require('node:test');
const assert = require('node:assert/strict');

const clamav = require('../config/clamav');
clamav.ensureClamAV = async () => null;
clamav.resetClamAV = () => {};
clamav.markClamAVScanSuccess = () => {};

const {
  analyzeFile,
  calcEntropy,
  checkMagicMismatch,
  computeHash,
  HIGH_ENTROPY_THRESHOLD,
  runClamScan,
  sanitizeFileName,
} = require('../services/scannerService');

test('computeHash returns the lowercase SHA-256 digest of the bytes', () => {
  assert.equal(
    computeHash(Buffer.from('abc')),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
  );
  assert.match(computeHash(Buffer.alloc(0)), /^[a-f0-9]{64}$/);
});

test('sanitizeFileName strips path components, control characters, and excess length', () => {
  assert.equal(sanitizeFileName('C:\\uploads\\report.pdf'), 'report.pdf');
  assert.equal(sanitizeFileName('  bad\u0000name.pdf  '), 'badname.pdf');
  assert.equal(sanitizeFileName('   '), 'unnamed-file');
  assert.equal(sanitizeFileName(`a${'b'.repeat(300)}`).length, 255);
});

test('calcEntropy is bounded and returns expected values for empty, uniform, and balanced data', () => {
  assert.equal(calcEntropy(Buffer.alloc(0)), 0);
  assert.equal(calcEntropy(Buffer.alloc(32, 0x41)), 0);
  assert.equal(calcEntropy(Buffer.from([0, 0, 1, 1])), 1);
  assert.equal(calcEntropy(Buffer.from(Array.from({ length: 256 }, (_, i) => i))), 8);

  for (const data of [Buffer.alloc(0), Buffer.from([0, 0, 1, 1]), Buffer.from(Array.from({ length: 256 }, (_, i) => i))]) {
    const entropy = calcEntropy(data);
    assert.ok(entropy >= 0 && entropy <= 8);
  }
});

test('analyzeFile flags high entropy content but not ordinary text', async () => {
  const plainText = await analyzeFile(Buffer.from('This is ordinary readable text.'), 'note.txt');
  assert.ok(plainText.engines.heuristics.entropy < HIGH_ENTROPY_THRESHOLD);
  assert.equal(plainText.engines.heuristics.flags.some((flag) => flag.startsWith('High entropy')), false);

  const highEntropy = await analyzeFile(
    Buffer.from(Array.from({ length: 256 }, (_, i) => i)),
    'data.bin'
  );
  assert.equal(highEntropy.engines.heuristics.entropy, 8);
  assert.ok(highEntropy.engines.heuristics.flags.some((flag) => flag.startsWith('High entropy')));
});

test('runClamScan returns unavailable without contacting a ClamAV daemon', async () => {
  assert.deepEqual(await runClamScan(Buffer.from('sample')), {
    status: 'Unavailable',
    detected: false,
    result: 'ClamAV daemon offline',
  });
});

test('checkMagicMismatch recognizes PE, ELF, and Mach-O binaries but not Java class files', () => {
  const mismatch = (bytes, name) => checkMagicMismatch(Buffer.from(bytes), name);

  assert.match(mismatch([0x4d, 0x5a, 0, 0], 'image.jpg').executableMismatch, /PE/);
  assert.equal(mismatch([0x4d, 0x5a, 0, 0], 'program.exe').executableMismatch, null);
  assert.match(mismatch([0x7f, 0x45, 0x4c, 0x46], 'image.jpg').executableMismatch, /ELF/);
  assert.match(mismatch([0xcf, 0xfa, 0xed, 0xfe], 'image.jpg').executableMismatch, /Mach-O/);
  assert.equal(mismatch([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 61], 'Example.class').executableMismatch, null);
  assert.match(mismatch([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2], 'untrusted.txt').executableMismatch, /Mach-O/);
});

test('checkMagicMismatch detects shebang and PDF/ZIP extension mismatches', () => {
  const script = checkMagicMismatch(Buffer.from('#!/bin/sh\n'), 'document.pdf');
  assert.match(script.typeMismatch, /Script header/);

  const pdf = checkMagicMismatch(Buffer.from('%PDF-1.7\n'), 'document.zip');
  assert.match(pdf.typeMismatch, /PDF/);

  const zip = checkMagicMismatch(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0, 0]), 'archive.exe');
  assert.match(zip.typeMismatch, /ZIP\/Container/);
  assert.equal(checkMagicMismatch(Buffer.from('%PDF-1.7\n'), 'document.pdf').typeMismatch, null);
});
