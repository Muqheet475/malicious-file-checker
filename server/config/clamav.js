const net = require('net');
const NodeClam = require('clamscan');

const RECONNECT_COOLDOWN_MS = 10000;

let clamInstance = null;
let initPromise = null;
let lastInitAttemptAt = 0;
let lastCheckedAt = null;
let lastError = null;
let lastSuccessfulScanAt = null;

function getClamConfig() {
  return {
    host: process.env.CLAMAV_HOST?.trim() || '127.0.0.1',
    port: Number(process.env.CLAMAV_PORT) || 3310,
  };
}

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

function resetClamAV(reason = 'CONNECTION_LOST') {
  clamInstance = null;
  lastError = reason;
  lastCheckedAt = new Date().toISOString();
}

async function initClamAV({ throwOnFailure = process.env.REQUIRE_CLAMAV === 'true' } = {}) {
  const { host, port } = getClamConfig();
  lastInitAttemptAt = Date.now();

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
    return { state: 'connected', client: clamInstance };
  } catch (err) {
    clamInstance = null;
    lastError = err.code || 'INIT_FAILED';
    lastCheckedAt = new Date().toISOString();

    if (throwOnFailure) {
      throw new Error(`ClamAV required but unavailable (${lastError}): ${err.message}`);
    }

    console.warn(`ClamAV unavailable (${lastError}) — running in explicit degraded heuristics-only mode.`);
    return { state: 'unavailable', reason: lastError, client: null };
  }
}

// Lazy, mutex-guarded reconnect for runtime requests and health checks
async function ensureClamAV({ force = false } = {}) {
  if (clamInstance && !force) return clamInstance;
  if (initPromise) {
    const result = await initPromise;
    return result.client;
  }
  if (!force && Date.now() - lastInitAttemptAt < RECONNECT_COOLDOWN_MS) {
    return null;
  }

  initPromise = initClamAV({ throwOnFailure: false }).finally(() => {
    initPromise = null;
  });

  const result = await initPromise;
  return result.client;
}

async function getClamAVHealth() {
  const ping = await pingClamAV();
  lastCheckedAt = new Date().toISOString();

  if (!ping.ok) {
    resetClamAV(ping.errCode || 'UNAVAILABLE');
    return {
      state: 'unavailable',
      healthy: false,
      clientInitialized: false,
      reason: lastError,
      lastCheckedAt,
      lastSuccessfulScanAt,
    };
  }

  // Ping succeeded; make sure the NodeClam client is initialized before claiming healthy
  if (!clamInstance) {
    await ensureClamAV({ force: true });
  }

  if (!clamInstance) {
    return {
      state: 'unavailable',
      healthy: false,
      clientInitialized: false,
      reason: lastError || 'INIT_FAILED',
      lastCheckedAt,
      lastSuccessfulScanAt,
    };
  }

  lastError = null;
  return {
    state: 'connected',
    healthy: true,
    clientInitialized: true,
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
  ensureClamAV,
  resetClamAV,
  getClamAV,
  getClamAVHealth,
  pingClamAV,
  markClamAVScanSuccess,
};
