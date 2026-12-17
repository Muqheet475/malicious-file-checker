const crypto = require('crypto');
const path = require('path');
const { Readable } = require('stream');
const { ensureClamAV, resetClamAV, markClamAVScanSuccess } = require('../config/clamav');

const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/g;
const HIGH_ENTROPY_THRESHOLD = 7.2;

const EXEC_ALLOWED_EXTS = {
  PE: ['exe', 'dll', 'sys', 'bin', 'scr', 'drv', 'ocx'],
  ELF: ['elf', 'bin', 'so', 'out', 'ko'],
  'Mach-O': ['bin', 'dylib', 'so', 'bundle', 'o', 'macho'],
};

const KNOWN_FILE_SIGNATURES = [
  { label: 'PDF', matches: (b, h) => h.startsWith('255044462d'), allowedExts: ['pdf'] },
  { label: 'PNG', matches: (b, h) => h.startsWith('89504e470d0a1a0a'), allowedExts: ['png'] },
  { label: 'JPEG', matches: (b, h) => h.startsWith('ffd8ff'), allowedExts: ['jpg', 'jpeg', 'jpe', 'jfif'] },
  { label: 'GIF', matches: (b, h) => h.startsWith('474946383761') || h.startsWith('474946383961'), allowedExts: ['gif'] },
  {
    label: 'ZIP/Container',
    matches: (b, h) => h.startsWith('504b0304') || h.startsWith('504b0506') || h.startsWith('504b0708'),
    allowedExts: [
      'zip', 'docx', 'xlsx', 'pptx', 'dotx', 'xltx', 'potx',
      'jar', 'apk', 'aab', 'odt', 'ods', 'odp', 'epub', 'xpi', 'vsix', 'whl', 'nupkg',
    ],
  },
];

const SCRIPT_SENSITIVE_EXTS = ['pdf', 'png', 'jpg', 'jpeg', 'gif', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx'];

function sanitizeFileName(rawName) {
  const base = path.basename(String(rawName || 'unnamed-file'));
  const cleaned = base.replace(CONTROL_CHAR_REGEX, '').trim();
  if (!cleaned) return 'unnamed-file';
  return cleaned.slice(0, 255);
}

function sanitizeText(value, fallback, maxLen = 256) {
  const cleaned = String(value || '')
    .replace(CONTROL_CHAR_REGEX, ' ')
    .trim();
  return (cleaned || fallback).slice(0, maxLen);
}

function getExtension(fileName) {
  const base = path.basename(String(fileName || ''));
  const dotIdx = base.lastIndexOf('.');
  if (dotIdx <= 0 || dotIdx === base.length - 1) return '';
  return base.slice(dotIdx + 1).toLowerCase().replace(/[^a-z0-9]/g, '');
}

function computeHash(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function calcEntropy(buffer) {
  if (!buffer || buffer.length === 0) return 0;

  const counts = new Array(256).fill(0);
  for (const byte of buffer) {
    counts[byte] += 1;
  }

  let entropy = 0;
  for (const count of counts) {
    if (count === 0) continue;
    const p = count / buffer.length;
    entropy -= p * Math.log2(p);
  }

  return Math.min(8, Math.max(0, entropy));
}

function detectExecutableType(buffer, hex) {
  if (hex.startsWith('4d5a')) return 'PE';
  if (buffer.length >= 4 && hex.startsWith('7f454c46')) return 'ELF';

  if (buffer.length >= 4) {
    const first4 = hex.slice(0, 8);
    if (['feedface', 'feedfacf', 'cefaedfe', 'cffaedfe'].includes(first4)) {
      return 'Mach-O';
    }
    // Disambiguate Mach-O fat binary from Java .class file (both begin with 0xCAFEBABE)
    if (first4 === 'cafebabe' && buffer.length >= 8) {
      const nFatArch = buffer.readUInt32BE(4);
      if (nFatArch >= 1 && nFatArch <= 20) return 'Mach-O';
    }
  }

  return null;
}

function checkMagicMismatch(buffer, fileName) {
  if (!buffer || buffer.length < 2) {
    return { executableMismatch: null, typeMismatch: null };
  }

  const header = buffer.subarray(0, 8);
  const hex = header.toString('hex');
  const ext = getExtension(fileName);

  // 1. High-confidence check: native executable disguised as another type
  const execType = detectExecutableType(buffer, hex);
  if (execType && !EXEC_ALLOWED_EXTS[execType].includes(ext)) {
    const extLabel = ext ? `disguised as .${ext}` : 'with no file extension';
    return {
      executableMismatch: sanitizeText(`Executable header (${execType}) ${extLabel}`, 'Suspicious executable header'),
      typeMismatch: null,
    };
  }

  // 2. Medium-confidence check: script shebang inside a document/image extension
  if (hex.startsWith('2321') && SCRIPT_SENSITIVE_EXTS.includes(ext)) {
    return {
      executableMismatch: null,
      typeMismatch: sanitizeText(`Script header (#!) disguised as .${ext}`, 'Script header mismatch'),
    };
  }

  // 3. Medium-confidence check: known document/image/archive signature under a different extension
  for (const sig of KNOWN_FILE_SIGNATURES) {
    if (sig.matches(header, hex) && ext && !sig.allowedExts.includes(ext)) {
      return {
        executableMismatch: null,
        typeMismatch: sanitizeText(`File signature (${sig.label}) does not match .${ext} extension`, 'File signature mismatch'),
      };
    }
  }

  return { executableMismatch: null, typeMismatch: null };
}

async function runClamScan(buffer) {
  if (!buffer || buffer.length === 0) {
    return { status: 'Scanned', detected: false, result: 'Clean' };
  }

  // Attempt once with current/lazy client; if stream fails, reset, force-reinit, and retry once
  for (let attempt = 1; attempt <= 2; attempt += 1) {
    const clam = await ensureClamAV({ force: attempt === 2 });
    if (!clam) {
      return { status: 'Unavailable', detected: false, result: 'ClamAV daemon offline' };
    }

    try {
      const { isInfected, viruses } = await clam.scanStream(Readable.from(buffer));
      markClamAVScanSuccess();

      const detected = Boolean(isInfected);
      if (!detected) {
        return { status: 'Scanned', detected: false, result: 'Clean' };
      }

      const threatName = Array.isArray(viruses) && viruses.length > 0 ? viruses.join(', ') : 'Unknown threat';
      const result = sanitizeText(threatName, 'Unknown threat');
      return {
        status: 'Scanned',
        detected: true,
        result: result === 'Clean' ? 'Unknown threat' : result,
      };
    } catch (err) {
      console.warn(`ClamAV stream scan attempt ${attempt} failed:`, err.message);
      resetClamAV(err.code || 'SCAN_ERROR');
    }
  }

  return { status: 'Unavailable', detected: false, result: 'ClamAV scan error' };
}

async function analyzeFile(buffer, fileName) {
  const safeName = sanitizeFileName(fileName);

  const [clamav, rawEntropy, mismatch] = await Promise.all([
    runClamScan(buffer),
    Promise.resolve(calcEntropy(buffer)),
    Promise.resolve(checkMagicMismatch(buffer, safeName)),
  ]);

  const entropy = Number(rawEntropy.toFixed(2));
  const flags = [];

  if (mismatch.executableMismatch) {
    flags.push(mismatch.executableMismatch);
  }
  if (mismatch.typeMismatch) {
    flags.push(mismatch.typeMismatch);
  }
  if (rawEntropy > HIGH_ENTROPY_THRESHOLD) {
    flags.push(`High entropy (${entropy.toFixed(2)}) — possibly packed or encrypted`);
  }

  const uniqueFlags = [...new Set(flags)];

  let verdict = 'Clean';
  if (clamav.detected || mismatch.executableMismatch) {
    verdict = 'Malicious';
  } else if (uniqueFlags.length > 0) {
    verdict = 'Suspicious';
  }

  return {
    fileName: safeName,
    verdict,
    engines: {
      clamav,
      heuristics: {
        detected: uniqueFlags.length > 0,
        entropy,
        flags: uniqueFlags,
      },
    },
  };
}

module.exports = {
  sanitizeFileName,
  computeHash,
  calcEntropy,
  checkMagicMismatch,
  runClamScan,
  analyzeFile,
  HIGH_ENTROPY_THRESHOLD,
};
