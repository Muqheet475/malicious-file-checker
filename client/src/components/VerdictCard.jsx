import { useEffect, useRef, useState } from 'react';
import { formatBytes } from './UploadZone';

function fallbackCopyText(text) {
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  const ok = document.execCommand('copy');
  document.body.removeChild(textarea);
  return ok;
}

export default function VerdictCard({ report, cached, revalidated, onAnnounce }) {
  const [copyState, setCopyState] = useState('idle'); // 'idle' | 'copied' | 'error'
  const copyTimerRef = useRef(null);

  const reportKey = report ? `${report._id || ''}:${report.sha256}` : '';

  useEffect(() => {
    setCopyState('idle');
    if (copyTimerRef.current) {
      clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    return () => {
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, [reportKey]);

  if (!report) return null;

  const clamav = report.engines?.clamav || { status: 'Unavailable', detected: false, result: 'Unavailable' };
  const heuristics = report.engines?.heuristics || { detected: false, entropy: 0, flags: [] };

  const clamScanned = clamav.status === 'Scanned';
  const totalEngines = clamScanned ? 2 : 1;
  const flaggedEngines = (clamScanned && clamav.detected ? 1 : 0) + (heuristics.detected ? 1 : 0);

  const entropyPercent = Math.min(100, Math.max(0, (heuristics.entropy / 8) * 100));
  const highEntropy = heuristics.entropy > 7.2;
  const verdictKey = report.verdict.toLowerCase();
  const scannedLabel = report.scannedAt
    ? new Date(report.scannedAt).toLocaleString()
    : 'Unknown time';

  const scheduleReset = () => {
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => {
      setCopyState('idle');
      copyTimerRef.current = null;
    }, 2200);
  };

  const handleCopyHash = async () => {
    let copied = false;
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(report.sha256);
        copied = true;
      } else {
        copied = fallbackCopyText(report.sha256);
      }
    } catch {
      try {
        copied = fallbackCopyText(report.sha256);
      } catch {
        copied = false;
      }
    }

    if (copied) {
      setCopyState('copied');
      onAnnounce?.('SHA-256 hash copied to clipboard.');
    } else {
      setCopyState('error');
      onAnnounce?.('Copy failed. Select and copy the SHA-256 hash manually.');
    }
    scheduleReset();
  };

  return (
    <section className={`card verdict-card verdict-${verdictKey}`} aria-label="Scan verdict report">
      <div className="verdict-header">
        <div>
          <div className="verdict-badges">
            <span className={`verdict-pill pill-${verdictKey}`}>{report.verdict}</span>
            {revalidated ? (
              <span className="meta-pill meta-revalidated">Revalidated</span>
            ) : cached ? (
              <span className="meta-pill meta-cached">Cached Result</span>
            ) : (
              <span className="meta-pill meta-fresh">Fresh Scan</span>
            )}
          </div>
          <h2 className="verdict-filename">{report.fileName}</h2>
          <p className="muted">
            {formatBytes(report.fileSize)} • {flaggedEngines} / {totalEngines} engines flagged •{' '}
            Scanned {scannedLabel}
          </p>
        </div>
      </div>

      {!clamScanned && (
        <div className="notice-banner" role="status">
          ClamAV was offline during this scan (heuristics-only). Re-upload this file once ClamAV is connected to revalidate it automatically.
        </div>
      )}

      <div className="hash-row">
        <span className="hash-label">SHA-256</span>
        <code className="hash-value">{report.sha256}</code>
        <button type="button" className="btn btn-ghost btn-sm" onClick={handleCopyHash}>
          {copyState === 'copied' ? 'Copied' : copyState === 'error' ? 'Unavailable' : 'Copy'}
        </button>
      </div>
      {copyState === 'error' && (
        <p className="copy-error" role="status">
          Clipboard access is unavailable in this browser context. Select the hash above and press Ctrl+C.
        </p>
      )}

      <div className="engine-grid">
        <div className="engine-box">
          <div className="engine-box-head">
            <h3>ClamAV Signatures</h3>
            <span className={`engine-state ${!clamScanned ? 'state-warn' : clamav.detected ? 'state-bad' : 'state-ok'}`}>
              {!clamScanned ? 'Unavailable' : clamav.detected ? 'Detected' : 'Clean'}
            </span>
          </div>
          <p className="engine-detail">{clamav.result}</p>
        </div>

        <div className="engine-box">
          <div className="engine-box-head">
            <h3>Static Heuristics</h3>
            <span className={`engine-state ${heuristics.detected ? 'state-warn' : 'state-ok'}`}>
              {heuristics.detected ? `${heuristics.flags.length} flag(s)` : 'Clean'}
            </span>
          </div>

          <div className="entropy-wrap">
            <div className="entropy-labels">
              <span>Shannon Entropy</span>
              <strong className={highEntropy ? 'text-warn' : ''}>{heuristics.entropy.toFixed(2)} / 8.00</strong>
            </div>
            <div className="entropy-track" title="Values above 7.2 may indicate packed or encrypted content">
              <div
                className={`entropy-fill ${highEntropy ? 'fill-warn' : 'fill-ok'}`}
                style={{ width: `${entropyPercent}%` }}
              />
              <div className="entropy-threshold" style={{ left: '90%' }} />
            </div>
          </div>

          {heuristics.flags.length > 0 ? (
            <ul className="flag-list">
              {heuristics.flags.map((flag, i) => (
                <li key={i}>{flag}</li>
              ))}
            </ul>
          ) : (
            <p className="engine-detail">No header mismatches or suspicious entropy detected.</p>
          )}
        </div>
      </div>
    </section>
  );
}
