const mongoose = require('mongoose');
const ScanReport = require('../models/ScanReport');
const { ensureClamAV } = require('../config/clamav');
const { computeHash, analyzeFile } = require('../services/scannerService');

const SHA256_REGEX = /^[a-f0-9]{64}$/i;

function parseLimit(raw) {
  const num = Number(raw);
  if (!Number.isInteger(num) || num < 1) return 25;
  return Math.min(num, 100);
}

exports.scanFile = async (req, res, next) => {
  try {
    if (!req.file || !Buffer.isBuffer(req.file.buffer)) {
      return res.status(400).json({ error: 'No file uploaded. Attach a file under field name "file".' });
    }

    const actualSize = req.file.buffer.length;
    if (actualSize === 0) {
      return res.status(400).json({ error: 'Empty files (0 bytes) cannot be scanned.' });
    }
    if (req.file.size !== undefined && req.file.size !== actualSize) {
      return res.status(400).json({ error: 'Uploaded file size does not match received payload.' });
    }

    const sha256 = computeHash(req.file.buffer);
    const cached = await ScanReport.findOne({ sha256 });

    if (cached) {
      const clamWasUnavailable = cached.engines?.clamav?.status === 'Unavailable';

      if (!clamWasUnavailable) {
        return res.status(200).json({ cached: true, revalidated: false, report: cached });
      }

      // Never lock in a permanent cache hit from a degraded (ClamAV-offline) scan
      const clam = await ensureClamAV();
      if (!clam) {
        return res.status(200).json({ cached: true, revalidated: false, report: cached });
      }

      const analysis = await analyzeFile(req.file.buffer, req.file.originalname);
      // Leave immutable fields (sha256, scannedAt) untouched; timestamps updates updatedAt
      cached.fileName = analysis.fileName;
      cached.fileSize = actualSize;
      cached.verdict = analysis.verdict;
      cached.engines = analysis.engines;
      await cached.save();

      return res.status(200).json({ cached: false, revalidated: true, report: cached });
    }

    const analysis = await analyzeFile(req.file.buffer, req.file.originalname);

    try {
      const report = await ScanReport.create({
        sha256,
        fileName: analysis.fileName,
        fileSize: actualSize,
        verdict: analysis.verdict,
        engines: analysis.engines,
      });
      return res.status(201).json({ cached: false, revalidated: false, report });
    } catch (createErr) {
      if (createErr.code === 11000) {
        const existing = await ScanReport.findOne({ sha256 }).lean();
        if (existing) {
          return res.status(200).json({ cached: true, revalidated: false, report: existing });
        }
      }
      throw createErr;
    }
  } catch (err) {
    return next(err);
  }
};

exports.getRecentScans = async (req, res, next) => {
  try {
    const limit = parseLimit(req.query.limit);
    const reports = await ScanReport.find()
      .sort({ scannedAt: -1 })
      .limit(limit)
      .lean();
    return res.status(200).json(reports);
  } catch (err) {
    return next(err);
  }
};

exports.getScanByHash = async (req, res, next) => {
  try {
    const hash = String(req.params.hash || '').trim().toLowerCase();
    if (!SHA256_REGEX.test(hash)) {
      return res.status(400).json({ error: 'Invalid SHA-256 hash. Expected 64 hexadecimal characters.' });
    }

    const report = await ScanReport.findOne({ sha256: hash }).lean();
    if (!report) {
      return res.status(404).json({ error: 'No scan report found for this SHA-256 hash.' });
    }
    return res.status(200).json(report);
  } catch (err) {
    return next(err);
  }
};

exports.deleteScan = async (req, res, next) => {
  try {
    const { id } = req.params;
    if (!mongoose.isValidObjectId(id)) {
      return res.status(400).json({ error: 'Invalid report ID format.' });
    }

    const deleted = await ScanReport.findByIdAndDelete(id).lean();
    if (!deleted) {
      return res.status(404).json({ error: 'Scan report not found.' });
    }
    return res.status(200).json({ message: 'Report deleted.', id });
  } catch (err) {
    return next(err);
  }
};
