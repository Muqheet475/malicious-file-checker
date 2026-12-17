const multer = require('multer');

const MULTER_MESSAGES = {
  LIMIT_FILE_SIZE: { status: 413, message: 'File exceeds the 25 MB upload limit.' },
  LIMIT_FILE_COUNT: { status: 400, message: 'Upload a single file using the field name "file".' },
  LIMIT_UNEXPECTED_FILE: { status: 400, message: 'Upload a single file using the field name "file".' },
  LIMIT_PART_COUNT: { status: 400, message: 'Too many form parts in the upload request.' },
  LIMIT_FIELD_COUNT: { status: 400, message: 'Too many form fields in the upload request.' },
  LIMIT_FIELD_KEY: { status: 400, message: 'Form field name exceeds the allowed length.' },
  LIMIT_FIELD_VALUE: { status: 400, message: 'Form field value exceeds the allowed length.' },
};

const DB_UNAVAILABLE_ERRORS = new Set([
  'MongoNetworkError',
  'MongoServerSelectionError',
  'MongooseServerSelectionError',
  'MongoNetworkTimeoutError',
]);

function errorHandler(err, req, res, next) {
  if (res.headersSent) {
    return next(err);
  }

  if (err instanceof multer.MulterError) {
    const mapped = MULTER_MESSAGES[err.code];
    if (mapped) {
      return res.status(mapped.status).json({ error: mapped.message });
    }
    return res.status(400).json({ error: `Upload error: ${err.message}` });
  }

  if (err instanceof SyntaxError && (err.status === 400 || err.statusCode === 400) && 'body' in err) {
    return res.status(400).json({ error: 'Malformed JSON request body.' });
  }

  if (err.name === 'ValidationError') {
    const details = Object.values(err.errors).map((e) => e.message);
    return res.status(400).json({ error: 'Validation failed.', details });
  }

  if (err.name === 'CastError') {
    return res.status(400).json({ error: 'Invalid identifier format.' });
  }

  if (err.code === 11000) {
    return res.status(409).json({ error: 'A scan report for this resource already exists.' });
  }

  if (DB_UNAVAILABLE_ERRORS.has(err.name)) {
    return res.status(503).json({ error: 'Database is temporarily unavailable.' });
  }

  console.error('Unhandled API error:', err);
  const rawStatus = Number.isInteger(err.status) ? err.status : err.statusCode;
  const status = Number.isInteger(rawStatus) && rawStatus >= 400 && rawStatus < 600 ? rawStatus : 500;
  return res.status(status).json({
    error: status === 500 ? 'Internal server error.' : err.message,
  });
}

module.exports = errorHandler;
