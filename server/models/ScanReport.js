const mongoose = require('mongoose');

const MAX_FILE_SIZE = 25 * 1024 * 1024; // 25 MB (matches Multer limit)
const SHA256_REGEX = /^[a-f0-9]{64}$/;
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;
const MAX_CLOCK_SKEW_MS = 5000;

const ClamAVSchema = new mongoose.Schema(
  {
    status: {
      type: String,
      enum: ['Scanned', 'Unavailable'],
      required: true,
    },
    detected: {
      type: Boolean,
      required: true,
      default: false,
    },
    result: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 256,
    },
  },
  { _id: false, strict: 'throw' }
);

const HeuristicsSchema = new mongoose.Schema(
  {
    detected: {
      type: Boolean,
      required: true,
      default: false,
    },
    entropy: {
      type: Number,
      required: true,
      min: 0,
      max: 8,
      validate: {
        validator: Number.isFinite,
        message: 'Entropy must be a finite number between 0 and 8.',
      },
    },
    flags: {
      type: [String],
      required: true,
      default: [],
      set: (arr) => (Array.isArray(arr) ? arr.map((f) => (typeof f === 'string' ? f.trim() : f)) : arr),
      validate: [
        {
          validator: (arr) => Array.isArray(arr) && arr.length <= 20,
          message: 'Flags cannot exceed 20 entries.',
        },
        {
          validator: (arr) =>
            arr.every((f) => typeof f === 'string' && f.length >= 1 && f.length <= 256 && !CONTROL_CHAR_REGEX.test(f)),
          message: 'Each flag must be a non-empty string up to 256 chars with no control characters.',
        },
        {
          validator: (arr) => new Set(arr).size === arr.length,
          message: 'Heuristic flags must not contain duplicates.',
        },
      ],
    },
  },
  { _id: false, strict: 'throw' }
);

const EnginesSchema = new mongoose.Schema(
  {
    clamav: { type: ClamAVSchema, required: true, default: undefined },
    heuristics: { type: HeuristicsSchema, required: true, default: undefined },
  },
  { _id: false, strict: 'throw' }
);

const ScanReportSchema = new mongoose.Schema(
  {
    sha256: {
      type: String,
      required: true,
      unique: true, // Already creates a unique index; no separate index: true needed
      trim: true,
      lowercase: true,
      immutable: true,
      match: [SHA256_REGEX, 'sha256 must be a 64-character hexadecimal string.'],
    },
    fileName: {
      type: String,
      required: true,
      trim: true,
      minlength: 1,
      maxlength: 255,
      validate: {
        validator: (v) => !CONTROL_CHAR_REGEX.test(v),
        message: 'fileName must not contain control characters.',
      },
    },
    fileSize: {
      type: Number,
      required: true,
      min: 0,
      max: MAX_FILE_SIZE,
      validate: {
        validator: Number.isSafeInteger,
        message: 'fileSize must be a non-negative safe integer.',
      },
    },
    verdict: {
      type: String,
      enum: ['Clean', 'Suspicious', 'Malicious'],
      required: true,
    },
    engines: {
      type: EnginesSchema,
      required: true,
      default: undefined,
    },
    scannedAt: {
      type: Date,
      required: true,
      default: Date.now,
      immutable: true,
      validate: {
        validator: (v) => v instanceof Date && !Number.isNaN(v.getTime()) && v.getTime() <= Date.now() + MAX_CLOCK_SKEW_MS,
        message: 'scannedAt must be a valid timestamp not in the future.',
      },
    },
  },
  {
    strict: 'throw',
    timestamps: true,
    versionKey: false,
  }
);

// Cross-field consistency validation (runs on create/save)
ScanReportSchema.pre('validate', function validateConsistency() {
  if (!this.engines || !this.engines.clamav || !this.engines.heuristics) return;

  const { clamav, heuristics } = this.engines;

  if (clamav.status === 'Unavailable' && clamav.detected) {
    this.invalidate('engines.clamav.detected', 'ClamAV cannot report a detection when status is Unavailable.');
  }
  if (clamav.status === 'Scanned' && !clamav.detected && clamav.result !== 'Clean') {
    this.invalidate('engines.clamav.result', 'Result must be "Clean" when ClamAV scans with no detection.');
  }
  if (clamav.status === 'Scanned' && clamav.detected && clamav.result === 'Clean') {
    this.invalidate('engines.clamav.result', 'Result must identify the threat when ClamAV reports a detection.');
  }

  const hasFlags = Array.isArray(heuristics.flags) && heuristics.flags.length > 0;
  if (heuristics.detected !== hasFlags) {
    this.invalidate('engines.heuristics.detected', 'heuristics.detected must match whether flags is non-empty.');
  }

  if (clamav.detected && this.verdict !== 'Malicious') {
    this.invalidate('verdict', 'Verdict must be "Malicious" when ClamAV detects malware.');
  } else if (this.verdict === 'Clean' && (clamav.detected || heuristics.detected)) {
    this.invalidate('verdict', 'Verdict cannot be "Clean" when an engine flags the file.');
  } else if (this.verdict === 'Suspicious' && (clamav.detected || !heuristics.detected)) {
    this.invalidate('verdict', 'Verdict "Suspicious" requires heuristic flags without a ClamAV detection.');
  } else if (this.verdict === 'Malicious' && !clamav.detected && !heuristics.detected) {
    this.invalidate('verdict', 'Verdict "Malicious" requires at least one engine detection.');
  }
});

const ScanReport = mongoose.model('ScanReport', ScanReportSchema);

module.exports = ScanReport;
module.exports.MAX_FILE_SIZE = MAX_FILE_SIZE;
