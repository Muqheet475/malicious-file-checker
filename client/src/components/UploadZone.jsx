import { useId, useRef, useState } from 'react';

const MAX_FILE_SIZE = 25 * 1024 * 1024; // 25 MB (matches backend limit)

export function formatBytes(bytes) {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function UploadZone({
  selectedFile,
  onFileSelected,
  onScan,
  disabled,
  scanning,
  onValidationError,
}) {
  const inputRef = useRef(null);
  const inputId = useId();
  const descId = useId();
  const [dragging, setDragging] = useState(false);

  const handleCandidate = (file) => {
    if (disabled || !file) return;
    if (file.size === 0) {
      onFileSelected(null);
      onValidationError('Empty files (0 bytes) cannot be scanned.');
      return;
    }
    if (file.size > MAX_FILE_SIZE) {
      onFileSelected(null);
      onValidationError(`File "${file.name}" (${formatBytes(file.size)}) exceeds the 25 MB limit.`);
      return;
    }
    onValidationError('');
    onFileSelected(file);
  };

  const handleDragOver = (e) => {
    e.preventDefault();
    if (disabled) return;
    if (!dragging) setDragging(true);
  };

  const handleDragLeave = (e) => {
    // Ignore dragleave firing when cursor crosses into child text nodes
    if (!e.currentTarget.contains(e.relatedTarget)) {
      setDragging(false);
    }
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragging(false);
    if (disabled) return;
    const file = e.dataTransfer.files?.[0];
    handleCandidate(file);
  };

  const handleInputChange = (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (disabled) return;
    handleCandidate(file);
  };

  const openPicker = () => {
    if (!disabled) inputRef.current?.click();
  };

  const handleKeyDown = (e) => {
    if (disabled) return;
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      openPicker();
    }
  };

  return (
    <section className="card" aria-busy={scanning}>
      <div
        className={`dropzone ${dragging ? 'dropzone-active' : ''} ${disabled ? 'dropzone-disabled' : ''}`}
        role="button"
        tabIndex={disabled ? -1 : 0}
        aria-disabled={disabled}
        aria-label="Upload file drop zone"
        aria-describedby={descId}
        onClick={openPicker}
        onKeyDown={handleKeyDown}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
      >
        <label htmlFor={inputId} className="sr-only">
          Choose a file to scan (up to 25 MB)
        </label>
        <input
          id={inputId}
          ref={inputRef}
          type="file"
          hidden
          disabled={disabled}
          onChange={handleInputChange}
        />
        <p className="dropzone-title">
          {scanning
            ? 'Scan in progress...'
            : selectedFile
              ? selectedFile.name
              : 'Drop a file here, or click to browse'}
        </p>
        <p id={descId} className="dropzone-sub">
          {selectedFile
            ? `${formatBytes(selectedFile.size)} • Ready to scan locally`
            : 'Analyzed strictly in memory (up to 25 MB) — files stay on your machine'}
        </p>
        <span className="sr-only" role="status" aria-live="polite">
          {dragging ? 'File drop zone active. Release to select file.' : ''}
        </span>
      </div>

      <div className="upload-actions">
        <button
          type="button"
          className="btn btn-primary"
          onClick={onScan}
          disabled={!selectedFile || disabled}
        >
          {scanning ? 'Scanning...' : 'Scan File'}
        </button>
        {selectedFile && !disabled && (
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => onFileSelected(null)}
          >
            Clear
          </button>
        )}
      </div>
    </section>
  );
}
