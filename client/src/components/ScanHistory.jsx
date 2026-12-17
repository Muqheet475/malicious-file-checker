import { useEffect, useState } from 'react';
import { formatBytes } from './UploadZone';

export default function ScanHistory({
  reports,
  loading,
  error,
  limit,
  onLimitChange,
  onRefresh,
  activeId,
  deletingIds,
  onView,
  onDelete,
  malformedCount,
}) {
  const [confirmDeleteId, setConfirmDeleteId] = useState(null);

  useEffect(() => {
    if (confirmDeleteId && !reports.some((r) => r._id === confirmDeleteId)) {
      setConfirmDeleteId(null);
    }
  }, [reports, confirmDeleteId]);

  const handleConfirmDelete = (report) => {
    setConfirmDeleteId(null);
    onDelete(report);
  };

  return (
    <section className="card" aria-busy={loading}>
      <div className="section-head">
        <div>
          <h2>Recent Scans</h2>
          <span className="muted">{reports.length} shown</span>
        </div>
        <div className="history-controls">
          <label htmlFor="history-limit" className="muted">Show</label>
          <select
            id="history-limit"
            className="limit-select"
            value={limit}
            onChange={(e) => onLimitChange(Number(e.target.value))}
          >
            <option value={25}>25</option>
            <option value={50}>50</option>
            <option value={100}>100</option>
          </select>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={onRefresh}
            disabled={loading}
          >
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>
        </div>
      </div>

      {error && (
        <div className="section-error" role="alert">
          <span>
            {error}
            {reports.length > 0 ? ' Showing last loaded results.' : ''}
          </span>
          <button type="button" className="btn btn-ghost btn-sm" onClick={onRefresh} disabled={loading}>
            Retry
          </button>
        </div>
      )}

      {malformedCount > 0 && (
        <div className="notice-banner" role="status">
          Skipped {malformedCount} malformed scan record{malformedCount === 1 ? '' : 's'} returned by the server.
        </div>
      )}

      {loading && reports.length === 0 ? (
        <p className="muted">Loading scan history...</p>
      ) : !error && reports.length === 0 ? (
        <p className="muted">No scans yet. Upload a file above to create your first report.</p>
      ) : reports.length > 0 ? (
        <div className="table-wrap">
          <table className="scan-table">
            <thead>
              <tr>
                <th>File</th>
                <th>Size</th>
                <th>Verdict</th>
                <th>ClamAV</th>
                <th>Entropy</th>
                <th>SHA-256</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {reports.map((item) => {
                const rowKey = item._id || item.sha256;
                const isSelected = Boolean(item._id && item._id === activeId);
                const isDeleting = Boolean(item._id && deletingIds.has(item._id));
                const isConfirming = Boolean(item._id && confirmDeleteId === item._id && !isDeleting);
                const verdictKey = item.verdict.toLowerCase();
                const clamStatus = item.engines?.clamav?.status || 'Unavailable';

                return (
                  <tr key={rowKey} className={isSelected ? 'row-active' : ''}>
                    <td className="cell-file" title={item.fileName}>{item.fileName}</td>
                    <td>{formatBytes(item.fileSize)}</td>
                    <td>
                      <span className={`verdict-pill pill-sm pill-${verdictKey}`}>
                        {item.verdict}
                      </span>
                    </td>
                    <td>
                      <span className={clamStatus === 'Scanned' ? 'text-ok' : 'text-warn'}>
                        {clamStatus}
                      </span>
                    </td>
                    <td>{item.engines.heuristics.entropy.toFixed(2)}</td>
                    <td>
                      <code title={item.sha256}>{item.sha256.slice(0, 14)}…</code>
                    </td>
                    <td className="cell-actions">
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => onView(item)}
                        disabled={isDeleting}
                      >
                        View
                      </button>
                      {isConfirming ? (
                        <>
                          <button
                            type="button"
                            className="btn btn-confirm btn-sm"
                            onClick={() => handleConfirmDelete(item)}
                            aria-label={`Confirm deleting ${item.fileName}`}
                          >
                            Confirm
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => setConfirmDeleteId(null)}
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => setConfirmDeleteId(item._id)}
                          disabled={!item._id || isDeleting}
                          aria-label={`Delete report for ${item.fileName}`}
                        >
                          {isDeleting ? 'Deleting...' : 'Delete'}
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : null}
    </section>
  );
}
