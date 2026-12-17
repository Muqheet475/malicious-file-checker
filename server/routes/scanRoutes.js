const router = require('express').Router();
const upload = require('../middleware/upload');
const ctrl = require('../controllers/scanController');

router.post('/scan', upload.single('file'), ctrl.scanFile);
router.get('/scans', ctrl.getRecentScans);
router.get('/scans/:hash', ctrl.getScanByHash);
router.delete('/scans/:id', ctrl.deleteScan);

module.exports = router;
