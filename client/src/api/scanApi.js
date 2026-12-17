import axios from 'axios';

const API_BASE_URL = import.meta.env.VITE_API_URL || 'http://localhost:5000/api';
const VALID_VERDICTS = new Set(['Clean', 'Suspicious', 'Malicious']);

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 65000, // Slightly higher than ClamAV's 60s daemon timeout
});

export function isCanceledError(err) {
  return axios.isCancel(err) || err?.code === 'ERR_CANCELED' || err?.name === 'AbortError';
}

export function getApiErrorMessage(err, fallback = 'Request failed.') {
  if (isCanceledError(err)) return null;

  // Preserve explicit client-side Error messages (e.g., malformed payload checks)
  if (!axios.isAxiosError(err)) {
    return err?.message || fallback;
  }

  if (err.code === 'ECONNABORTED') {
    return 'Request timed out. The server or ClamAV took too long to respond.';
  }
  if (!err.response) {
    return 'Network error: cannot reach the backend server.';
  }

  const backendMsg = err.response.data?.error;
  if (typeof backendMsg === 'string' && backendMsg.trim()) {
    return backendMsg.trim();
  }

  if (err.response.status === 503) {
    return 'Service temporarily unavailable (503). Check MongoDB and ClamAV.';
  }
  if (err.response.status >= 500) {
    return `Server error (${err.response.status}). Check backend logs for details.`;
  }

  return fallback;
}

export function normalizeReport(raw) {
  if (!raw || typeof raw !== 'object') return null;

  const sha256 =
    typeof raw.sha256 === 'string' && raw.sha256.trim()
      ? raw.sha256.trim().toLowerCase()
      : null;
  if (!sha256 || !VALID_VERDICTS.has(raw.verdict)) {
    return null;
  }

  const id =
    typeof raw._id === 'string' && raw._id.trim() ? raw._id.trim() : null;
  const fileName =
    typeof raw.fileName === 'string' && raw.fileName.trim()
      ? raw.fileName.trim()
      : 'Unnamed file';
  const fileSize =
    typeof raw.fileSize === 'number' && Number.isFinite(raw.fileSize) && raw.fileSize >= 0
      ? raw.fileSize
      : null;
  const scannedAt =
    raw.scannedAt && !Number.isNaN(new Date(raw.scannedAt).getTime())
      ? raw.scannedAt
      : null;

  const rawClam = raw.engines?.clamav;
  const clamStatus = rawClam?.status === 'Scanned' ? 'Scanned' : 'Unavailable';
  const clamDetected = clamStatus === 'Scanned' && Boolean(rawClam?.detected);
  const clamResult =
    typeof rawClam?.result === 'string' && rawClam.result.trim()
      ? rawClam.result.trim()
      : clamStatus === 'Scanned'
        ? clamDetected
          ? 'Unknown threat'
          : 'Clean'
        : 'Unavailable';

  const rawHeur = raw.engines?.heuristics;
  const rawEntropy =
    typeof rawHeur?.entropy === 'number' && Number.isFinite(rawHeur.entropy)
      ? rawHeur.entropy
      : 0;
  const entropy = Math.min(8, Math.max(0, rawEntropy));
  const flags = Array.isArray(rawHeur?.flags)
    ? rawHeur.flags.filter((f) => typeof f === 'string' && f.trim())
    : [];
  const heurDetected = Boolean(rawHeur?.detected) || flags.length > 0;

  return {
    _id: id,
    sha256,
    fileName,
    fileSize,
    verdict: raw.verdict,
    scannedAt,
    engines: {
      clamav: { status: clamStatus, detected: clamDetected, result: clamResult },
      heuristics: { detected: heurDetected, entropy, flags },
    },
  };
}

export async function uploadFileForScan(file, { signal } = {}) {
  const formData = new FormData();
  formData.append('file', file);
  const { data } = await api.post('/scan', formData, { signal });
  const report = normalizeReport(data?.report);
  if (!report) {
    throw new Error('Server returned an invalid scan report payload.');
  }
  return {
    cached: Boolean(data?.cached),
    revalidated: Boolean(data?.revalidated),
    report,
  };
}

export async function fetchRecentScans(limit = 25, { signal } = {}) {
  const { data } = await api.get('/scans', { params: { limit }, signal });
  if (!Array.isArray(data)) {
    throw new Error('Server returned an invalid scan history payload.');
  }

  const reports = [];
  let malformedCount = 0;
  for (const item of data) {
    const normalized = normalizeReport(item);
    if (normalized) reports.push(normalized);
    else malformedCount += 1;
  }
  return { reports, malformedCount };
}

export async function lookupByHash(hash, { signal } = {}) {
  const cleanHash = encodeURIComponent(hash.trim().toLowerCase());
  const { data } = await api.get(`/scans/${cleanHash}`, { signal });
  const report = normalizeReport(data);
  if (!report) {
    throw new Error('Server returned an invalid scan report payload.');
  }
  return report;
}

export async function deleteScanReport(id, { signal } = {}) {
  const { data } = await api.delete(`/scans/${encodeURIComponent(id)}`, { signal });
  return data;
}

export async function fetchHealth({ signal } = {}) {
  const res = await api.get('/health', {
    signal,
    validateStatus: (status) => status === 200 || status === 503,
  });
  return { httpStatus: res.status, data: res.data };
}
