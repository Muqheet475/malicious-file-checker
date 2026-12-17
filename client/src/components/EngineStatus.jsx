export default function EngineStatus({
  health,
  httpStatus,
  offline,
  error,
  loading,
  onRefresh,
}) {
  const mongoState = offline ? 'offline' : health?.dependencies?.mongodb?.state || 'unknown';
  const clamState = offline ? 'offline' : health?.dependencies?.clamav?.state || 'unknown';
  const clamReason = health?.dependencies?.clamav?.reason;
  const mode = offline ? 'server offline' : health?.mode || 'checking';

  const dotClass = (state) => {
    if (state === 'connected') return 'dot dot-ok';
    if (state === 'connecting') return 'dot dot-warn';
    return 'dot dot-bad';
  };

  return (
    <div className="status-wrap">
      <div className="status-bar" aria-label="Service health status" aria-busy={loading}>
        <div className="status-pill">
          <span className={dotClass(mongoState)} aria-hidden="true" />
          <span>MongoDB: <strong>{mongoState}</strong></span>
        </div>
        <div className="status-pill" title={clamReason ? `Reason: ${clamReason}` : undefined}>
          <span className={dotClass(clamState)} aria-hidden="true" />
          <span>ClamAV: <strong>{clamState}</strong></span>
        </div>
        <span
          className={`mode-badge mode-${offline ? 'offline' : health?.status || 'degraded'}`}
          title={httpStatus ? `Health HTTP ${httpStatus}` : undefined}
        >
          {mode}{httpStatus === 503 ? ' (503)' : ''}
        </span>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          onClick={onRefresh}
          disabled={loading}
          title="Re-check backend dependencies"
        >
          {loading ? 'Checking...' : 'Refresh'}
        </button>
      </div>
      {error && (
        <p className="health-error" role="status">
          {error}
        </p>
      )}
    </div>
  );
}
