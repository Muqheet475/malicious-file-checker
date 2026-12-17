const NodeClam = require('clamscan');

let clamInstance = null;

async function initClamAV() {
  try {
    clamInstance = await new NodeClam().init({
      clamdscan: {
        host: process.env.CLAMAV_HOST || '127.0.0.1',
        port: Number(process.env.CLAMAV_PORT) || 3310,
        timeout: 60000,
        localFallback: false,
      },
      preference: 'clamdscan',
    });
    console.log('ClamAV daemon connected');
  } catch (err) {
    console.warn('ClamAV unavailable (heuristics-only mode):', err.message);
    clamInstance = null;
  }
}

const getClamAV = () => clamInstance;

module.exports = { initClamAV, getClamAV };
