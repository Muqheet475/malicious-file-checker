const net = require('net');
const NodeClam = require('clamscan');

let clamInstance = null;
let lastCheckedAt = null;
let lastError = null;
let lastSuccessfulScanAt = null;

function getClamConfig() {
  return {
    host: process.env.CLAMAV_HOST?.trim() || '127.0.0.1',
    port: Number(process.env.CLAMAV_PORT) || 3310,
  };
}

// Active TCP zPING check against clamd (avoids stale startup state)
function pingClamAV(timeoutMs = 2000) {
  const { host, port } = getClamConfig();

  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let buffer = '';
    let settled = false;

    const finish = (ok, errCode = null) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ ok, errCode });
    };

    socket.setTimeout(timeoutMs);
    socket.on('connect', () => socket.write('zPING\0'));
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      if (buffer.includes('PONG')) finish(true);
    });
    socket.on('timeout', () => finish(false, 'TIMEOUT'));
    socket.on('error', (err) => finish(false, err.code || 'CONNECTION_ERROR'));
    socket.on('end', () => finish(buffer.includes('PONG'), buffer.includes('PONG') ? null : 'UNEXPECTED_RESPONSE'));
  });
}

async function initClamAV() {
  const { host, port } = getClamConfig();
  const requireClamAV = process.env.REQUIRE_CLAMAV === 'true';

  try {
    clamInstance = await new NodeClam().init({
      clamdscan: {
        host,
        port,
        timeout: 60000,
        localFallback: false,
      },
      preference: 'clamdscan',
    });
    lastError = null;
    lastCheckedAt = new Date().toISOString();
    console.log(`ClamAV daemon connected (${host}:${port})`);
    return { state: 'connected' };
  } catch (err) {
    clamInstance = null;
    lastError = err.code || 'INIT_FAILED';
    lastCheckedAt = new Date().toISOString();

    if (requireClamAV) {
      throw new Error(`ClamAV required but unavailable (${lastError}): ${err.message}`);
    }

    console.warn(`ClamAV unavailable (${lastError}) — running in explicit degraded heuristics-only mode.`);
    return { state: 'unavailable', reason: lastError };
  }
}

async function getClamAVHealth() {
  const ping = await pingClamAV();
  lastCheckedAt = new Date().toISOString();

  if (ping.ok) {
    lastError = null;
    return {
      state: 'connected',
      healthy: true,
      clientInitialized: Boolean(clamInstance),
      lastCheckedAt,
      lastSuccessfulScanAt,
    };
  }

  lastError = ping.errCode || 'UNAVAILABLE';
  return {
    state: 'unavailable',
    healthy: false,
    clientInitialized: Boolean(clamInstance),
    reason: lastError,
    lastCheckedAt,
    lastSuccessfulScanAt,
  };
}

const getClamAV = () => clamInstance;
const markClamAVScanSuccess = () => {
  lastSuccessfulScanAt = new Date().toISOString();
};

module.exports = {
  initClamAV,
  getClamAV,
  getClamAVHealth,
  pingClamAV,
  markClamAVScanSuccess,
};
