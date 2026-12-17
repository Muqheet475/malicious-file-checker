const multer = require('multer');
const { MAX_FILE_SIZE } = require('../models/ScanReport');

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_FILE_SIZE, 
    files: 1,
  },
});

module.exports = upload;
