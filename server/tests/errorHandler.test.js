const test = require('node:test');
const assert = require('node:assert/strict');
const multer = require('multer');
const errorHandler = require('../middleware/errorHandler');

function makeResponse(headersSent = false) {
  return {
    headersSent,
    statusCode: null,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(body) {
      this.body = body;
      return this;
    },
  };
}

function invoke(err, headersSent = false) {
  const req = {};
  const res = makeResponse(headersSent);
  let nextError;
  const next = (error) => {
    nextError = error;
  };
  errorHandler(err, req, res, next);
  return { res, nextError };
}

test('Multer file-size errors map to 413 and other Multer errors map to 400', () => {
  const tooLarge = invoke(new multer.MulterError('LIMIT_FILE_SIZE')).res;
  assert.equal(tooLarge.statusCode, 413);
  assert.match(tooLarge.body.error, /25 MB/);

  const unexpected = invoke(new multer.MulterError('LIMIT_UNEXPECTED_FILE')).res;
  assert.equal(unexpected.statusCode, 400);
  assert.match(unexpected.body.error, /single file/);
});

test('malformed JSON, validation, and cast errors map to client errors', () => {
  const jsonError = new SyntaxError('invalid JSON');
  jsonError.status = 400;
  jsonError.body = '{';
  assert.deepEqual(invoke(jsonError).res.body, { error: 'Malformed JSON request body.' });
  assert.equal(invoke(jsonError).res.statusCode, 400);

  const validation = invoke({
    name: 'ValidationError',
    errors: { fileName: { message: 'fileName is required' } },
  }).res;
  assert.equal(validation.statusCode, 400);
  assert.deepEqual(validation.body, {
    error: 'Validation failed.',
    details: ['fileName is required'],
  });

  const cast = invoke({ name: 'CastError' }).res;
  assert.equal(cast.statusCode, 400);
  assert.deepEqual(cast.body, { error: 'Invalid identifier format.' });
});

test('duplicate key and database availability errors map to 409 and 503', () => {
  const duplicate = invoke({ code: 11000 }).res;
  assert.equal(duplicate.statusCode, 409);

  const unavailable = invoke({ name: 'MongoServerSelectionError' }).res;
  assert.equal(unavailable.statusCode, 503);
  assert.deepEqual(unavailable.body, { error: 'Database is temporarily unavailable.' });
});

test('statusCode is honored for otherwise unhandled errors', () => {
  const originalError = console.error;
  console.error = () => {};
  let result;
  try {
    result = invoke({ statusCode: 429, message: 'Too many requests' }).res;
  } finally {
    console.error = originalError;
  }
  assert.equal(result.statusCode, 429);
  assert.deepEqual(result.body, { error: 'Too many requests' });
});

test('headersSent forwards the error without writing another response', () => {
  const err = new Error('response already started');
  const { res, nextError } = invoke(err, true);
  assert.equal(nextError, err);
  assert.equal(res.statusCode, null);
  assert.equal(res.body, null);
});
