import { useCallback, useEffect, useRef, useState } from 'react';
import {
  uploadFileForScan,
  fetchRecentScans,
  lookupByHash,
  deleteScanReport,
  fetchHealth,
  getApiErrorMessage,
  isCanceledError,
} from './api/scanApi';
import EngineStatus from './components/EngineStatus';
import UploadZone from './components/UploadZone';
import VerdictCard from './components/VerdictCard';
import ScanHistory from './components/ScanHistory';
import './App.css';

const SHA256_REGEX = /^[a-f0-9]{64}$/i;
const POLL_INTERVAL_MS = 15000;

export default function App() {
  const [selectedFile, setSelectedFile] = useState(null);
  const [hashInput, setHashInput] = useState('');
  const [result, setResult] = useState(null);
  const [scanMeta, setScanMeta] = useState({ cached: false, revalidated: false });

  const [history, setHistory] = useState([]);
  const [historyLimit, setHistoryLimit] = useState(25);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [historyError, setHistoryError] = useState('');
  const [malformedCount, setMalformedCount] = useState(0);

  const [scanning, setScanning] = useState(false);
  const [lookingUp, setLookingUp] = useState(false);
  const [deletingIds, setDeletingIds] = useState(() => new Set());
  const [actionError, setActionError] = useState('');
  const [announcement, setAnnouncement] = useState('');

  const [health, setHealth] = useState(null);
  const [healthHttpStatus, setHealthHttpStatus] = useState(null);
  const [backendOffline, setBackendOffline] = useState(false);
  const [healthError, setHealthError] = useState('');
  const [healthLoading, setHealthLoading] = useState(false);

  // Lifecycle & concurrency refs
  const mountedRef = useRef(true);
  const scanningRef = useRef(false);
  const pendingDeleteIdsRef = useRef(new Set());

  const healthReqIdRef = useRef(0);
  const healthAbortRef = useRef(null);

  const historyReqIdRef = useRef(0);
  const historyAbortRef = useRef(null);

  const resultReqIdRef = useRef(0);
  const scanAbortRef = useRef(null);
  const lookupAbortRef = useRef(null);
  const deleteAbortsRef = useRef(new Map());

  const announce = useCallback((message) => {
    if (mountedRef.current) setAnnouncement(message);
  }, []);

  const loadHealth = useCallback(async ({ announceResult = false } = {}) => {
    healthAbortRef.current?.abort();
    const controller = new AbortController();
    healthAbortRef.current = controller;
    const reqId = ++healthReqIdRef.current;

    setHealthLoading(true);
    try {
      const { httpStatus, data } = await fetchHealth({ signal: controller.signal });
      if (!mountedRef.current || reqId !== healthReqIdRef.current) return;

      setHealth(data);
      setHealthHttpStatus(httpStatus);
      setBackendOffline(false);
      setHealthError('');
      if (announceResult) {
        announce(`Health refreshed: ${data?.mode || 'status updated'}.`);
      }
    } catch (err) {
      if (isCanceledError(err) || !mountedRef.current || reqId !== healthReqIdRef.current) return;
      const message = getApiErrorMessage(err, 'Health check failed.');
      setHealth(null);
      setHealthHttpStatus(err?.response?.status || null);
      setBackendOffline(true);
      setHealthError(message || 'Cannot reach backend health endpoint.');
      if (announceResult) {
        announce(`Health check failed: ${message}`);
      }
    } finally {
      if (mountedRef.current && reqId === healthReqIdRef.current) {
        setHealthLoading(false);
      }
    }
  }, [announce]);

  const loadHistory = useCallback(async ({ limit = historyLimit, announceResult = false } = {}) => {
    historyAbortRef.current?.abort();
    const controller = new AbortController();
    historyAbortRef.current = controller;
    const reqId = ++historyReqIdRef.current;

    setHistoryLoading(true);
    try {
      const { reports, malformedCount: skipped } = await fetchRecentScans(limit, {
        signal: controller.signal,
      });
      if (!mountedRef.current || reqId !== historyReqIdRef.current) return;

      // Hide rows whose delete request is still completing in flight
      const visibleReports = reports.filter(
        (item) => !item._id || !pendingDeleteIdsRef.current.has(item._id)
      );
      setHistory(visibleReports);
      setMalformedCount(skipped);
      setHistoryError('');
      if (announceResult) {
        announce(`Scan history refreshed (${visibleReports.length} items).`);
      }
    } catch (err) {
      if (isCanceledError(err) || !mountedRef.current || reqId !== historyReqIdRef.current) return;
      const message = getApiErrorMessage(err, 'Could not load scan history.');
      setHistoryError(message || 'Could not load scan history.');
      if (announceResult) {
        announce(`History refresh failed: ${message}`);
      }
    } finally {
      if (mountedRef.current && reqId === historyReqIdRef.current) {
        setHistoryLoading(false);
      }
    }
  }, [historyLimit, announce]);

  // Initial load + background polling (paused while tab is hidden)
  useEffect(() => {
    mountedRef.current = true;
    loadHealth();
    loadHistory({ limit: historyLimit });

    const timer = setInterval(() => {
      if (document.hidden) return;
      loadHealth();
      loadHistory({ limit: historyLimit });
    }, POLL_INTERVAL_MS);

    return () => {
      mountedRef.current = false;
      clearInterval(timer);
      healthAbortRef.current?.abort();
      historyAbortRef.current?.abort();
      scanAbortRef.current?.abort();
      lookupAbortRef.current?.abort();
      for (const ctrl of deleteAbortsRef.current.values()) {
        ctrl.abort();
      }
      deleteAbortsRef.current.clear();
    };
  }, [loadHealth, loadHistory, historyLimit]);

  const handleFileSelected = useCallback((file) => {
    // Synchronous guard prevents swapping selectedFile before React re-renders scanning=true
    if (scanningRef.current) return;
    setSelectedFile(file);
  }, []);

  const handleScan = async () => {
    if (scanningRef.current) return;
    if (!selectedFile) {
      setActionError('Please select a file first.');
      return;
    }

    const fileToScan = selectedFile;
    scanningRef.current = true;
    setScanning(true);
    setActionError('');
    announce(`Scanning ${fileToScan.name}...`);

    lookupAbortRef.current?.abort();
    scanAbortRef.current?.abort();
    const controller = new AbortController();
    scanAbortRef.current = controller;
    const reqId = ++resultReqIdRef.current;

    try {
      const data = await uploadFileForScan(fileToScan, { signal: controller.signal });
      if (!mountedRef.current) return;

      if (reqId === resultReqIdRef.current) {
        setResult(data.report);
        setScanMeta({ cached: data.cached, revalidated: data.revalidated });
      }
      setSelectedFile((prev) => (prev === fileToScan ? null : prev));
      announce(`Scan complete for ${data.report.fileName}: ${data.report.verdict}.`);
      await Promise.all([loadHistory({ limit: historyLimit }), loadHealth()]);
    } catch (err) {
      if (isCanceledError(err) || !mountedRef.current) return;
      const message = getApiErrorMessage(err, 'Scan failed. Check that the backend server is running.');
      setActionError(message || 'Scan failed.');
      announce(`Scan failed: ${message}`);
    } finally {
      scanningRef.current = false;
      if (mountedRef.current) setScanning(false);
    }
  };

  const handleHashSearch = async (e) => {
    e.preventDefault();
    const trimmed = hashInput.trim();
    if (!trimmed) {
      setActionError('Enter a 64-character SHA-256 hash to look up.');
      return;
    }
    if (!SHA256_REGEX.test(trimmed)) {
      setActionError('Invalid SHA-256 hash. Enter exactly 64 hexadecimal characters.');
      return;
    }

    setActionError('');
    setLookingUp(true);
    announce('Looking up SHA-256 hash...');

    lookupAbortRef.current?.abort();
    const controller = new AbortController();
    lookupAbortRef.current = controller;
    const reqId = ++resultReqIdRef.current;

    try {
      const report = await lookupByHash(trimmed, { signal: controller.signal });
      if (!mountedRef.current || reqId !== resultReqIdRef.current) return;

      setResult(report);
      setScanMeta({ cached: true, revalidated: false });
      announce(`Found report for ${report.fileName}: ${report.verdict}.`);
    } catch (err) {
      if (isCanceledError(err) || !mountedRef.current || reqId !== resultReqIdRef.current) return;
      const message = getApiErrorMessage(err, 'Hash lookup failed.');
      setActionError(message || 'Hash lookup failed.');
      announce(`Hash lookup failed: ${message}`);
    } finally {
      if (mountedRef.current && reqId === resultReqIdRef.current) {
        setLookingUp(false);
      }
    }
  };

  const handleDelete = async (report) => {
    const id = report?._id;
    if (!id || pendingDeleteIdsRef.current.has(id)) return;

    pendingDeleteIdsRef.current.add(id);
    setDeletingIds(new Set(pendingDeleteIdsRef.current));
    setActionError('');
    announce(`Deleting report for ${report.fileName}...`);

    const controller = new AbortController();
    deleteAbortsRef.current.set(id, controller);

    try {
      await deleteScanReport(id, { signal: controller.signal });
      if (!mountedRef.current) return;

      // Invalidate any history fetch that began before deletion finished so deleted rows cannot resurrect
      historyReqIdRef.current += 1;
      historyAbortRef.current?.abort();
      setHistoryLoading(false);

      setHistory((prev) => prev.filter((item) => item._id !== id));
      setResult((prev) => (prev?._id === id ? null : prev));
      announce(`Deleted report for ${report.fileName}.`);
    } catch (err) {
      if (isCanceledError(err) || !mountedRef.current) return;
      const message = getApiErrorMessage(err, 'Failed to delete scan report.');
      setActionError(message || 'Failed to delete scan report.');
      announce(`Delete failed: ${message}`);
    } finally {
      deleteAbortsRef.current.delete(id);
      pendingDeleteIdsRef.current.delete(id);
      if (mountedRef.current) {
        setDeletingIds(new Set(pendingDeleteIdsRef.current));
      }
    }
  };

  const handleViewReport = (report) => {
    lookupAbortRef.current?.abort();
    resultReqIdRef.current += 1;
    setLookingUp(false);
    setActionError('');
    setResult(report);
    setScanMeta({ cached: true, revalidated: false });
    announce(`Viewing report for ${report.fileName}.`);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="app-shell">
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {announcement}
      </div>

      <header className="app-header">
        <div>
          <h1>Malicious File Checker</h1>
          <p className="subtitle">
            Local, privacy-first static analysis with ClamAV signatures, SHA-256 caching, and file heuristics
          </p>
        </div>
        <EngineStatus
          health={health}
          httpStatus={healthHttpStatus}
          offline={backendOffline}
          error={healthError}
          loading={healthLoading}
          onRefresh={() => loadHealth({ announceResult: true })}
        />
      </header>

      <main className="main-stack">
        {actionError && (
          <div className="error-banner" role="alert">
            <span>{actionError}</span>
            <button
              type="button"
              className="btn-dismiss"
              onClick={() => setActionError('')}
              aria-label="Dismiss error"
            >
              ×
            </button>
          </div>
        )}

        <UploadZone
          selectedFile={selectedFile}
          onFileSelected={handleFileSelected}
          onScan={handleScan}
          disabled={scanning}
          scanning={scanning}
          onValidationError={setActionError}
        />

        <form className="card lookup-form" onSubmit={handleHashSearch} noValidate>
          <input
            type="text"
            className="lookup-input"
            placeholder="Lookup previously scanned file by 64-character SHA-256 hash..."
            value={hashInput}
            onChange={(e) => setHashInput(e.target.value)}
            aria-label="SHA-256 hash lookup"
          />
          <button type="submit" className="btn btn-primary" disabled={lookingUp}>
            {lookingUp ? 'Searching...' : 'Lookup Hash'}
          </button>
        </form>

        <VerdictCard
          report={result}
          cached={scanMeta.cached}
          revalidated={scanMeta.revalidated}
          onAnnounce={announce}
        />

        <ScanHistory
          reports={history}
          loading={historyLoading}
          error={historyError}
          limit={historyLimit}
          onLimitChange={setHistoryLimit}
          onRefresh={() => loadHistory({ limit: historyLimit, announceResult: true })}
          activeId={result?._id}
          deletingIds={deletingIds}
          onView={handleViewReport}
          onDelete={handleDelete}
          malformedCount={malformedCount}
        />
      </main>
    </div>
  );
}
