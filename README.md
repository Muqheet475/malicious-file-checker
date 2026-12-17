# Malicious File Checker

A local, privacy-first web application inspired by VirusTotal's file-checking workflow, built with the **MERN stack** and **ClamAV**. It lets users scan untrusted or confidential files directly on their own machine—without uploading sensitive documents or internal builds to third-party cloud services.

## Problem Statement

Public malware-scanning platforms often share uploaded samples with external security vendors, making them unsuitable for confidential PDFs, private source archives, or internal software builds. **Malicious File Checker** solves this by running signature scanning, cryptographic hash caching, and static heuristics locally while keeping uploaded file bytes strictly in memory.

## Features & Functionality

- **In-Memory File Scanning (`POST /api/scan`):** Parses uploads up to 25 MB via `multer.memoryStorage()` so untrusted bytes stay in RAM rather than being written to disk.
- **SHA-256 Caching & Degraded Revalidation:** Computes a lowercase `SHA-256` fingerprint before scanning so duplicate files return cached MongoDB reports rapidly. Reports originally recorded while ClamAV was offline (`status: "Unavailable"`) are automatically revalidated once ClamAV reconnects.
- **ClamAV Daemon Integration (Docker):** Streams file buffers directly over TCP (`INSTREAM` on port `3310`) to `clamd` with lazy, mutex-guarded auto-reconnection and single retry on stream failures.
- **Static Heuristics Engine:**
  - **Shannon Entropy (`0–8`):** Flags values above `7.2` as potentially packed or encrypted.
  - **Magic-Byte Inspection:** Flags disguised native executables (`PE`, `ELF`, `Mach-O` with Java `.class` disambiguation on `0xCAFEBABE`) as `Malicious`, and flags script shebangs (`#!`) or mismatched `PDF`, `PNG`, `JPEG`, `GIF`, and `ZIP/Office` container headers as `Suspicious`.
- **SHA-256 Hash Lookup (`GET /api/scans/:hash`):** Lets users query previously scanned files directly using a validated 64-character hexadecimal hash.
- **Scan History & Management (`GET /api/scans`, `DELETE /api/scans/:id`):** Displays recent scans with a configurable `25 / 50 / 100` limit selector, 15-second background polling (paused when the tab is hidden), and inline two-step `Delete → Confirm / Cancel` controls.
- **Live Health & Readiness Monitoring (`GET /api/health`, `GET /api/live`):** Uses an active TCP `zPING` check against ClamAV and tracks Mongoose connection states, returning HTTP `200` when healthy and `503` when degraded (`heuristics-only`) or unhealthy.
- **Resilient Frontend UX:** Drag-and-drop uploader with client-side size validation, `AbortController` cancellation, request sequencing, `deletingIds` `Set` tracking, payload normalization (`normalizeReport`), keyboard accessibility, polite live-region announcements, copy-hash fallback, and isolated error banners.

## Technologies Used

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Frontend** | React, Vite, Axios | Single-page dashboard, drag-and-drop upload, polling, HTTP client with `AbortSignal` |
| **Backend** | Node.js, Express.js | REST API, middleware pipeline, graceful shutdown (`SIGINT`/`SIGTERM`) |
| **Upload & Hashing** | Multer, Node `crypto`, `net` | In-memory `multipart/form-data` parsing, `SHA-256` hashing, raw TCP `zPING` |
| **Antivirus Engine** | ClamAV (`clamd`) via Docker, `clamscan` | Signature-based malware scanning with persistent `clam_db` volume |
| **Database** | MongoDB, Mongoose | Persistent indexed scan reports (`unique` index on `sha256`, `strict: 'throw'`, cross-field validation) |
| **Testing** | Node `node:test`, `node:assert/strict` | Zero-dependency offline unit tests for scanner logic, schema validation, and error handling |

## Application Architecture

### Project Structure

```text
malicious-file-checker/
├── client/
│   ├── index.html
│   └── src/
│       ├── api/
│       │   └── scanApi.js            # Axios instance, AbortSignal, error mapping, normalizeReport
│       ├── components/
│       │   ├── EngineStatus.jsx      # Live MongoDB / ClamAV status & 503 mode badge
│       │   ├── UploadZone.jsx        # Accessible drag-and-drop uploader (25 MB limit)
│       │   ├── VerdictCard.jsx       # Verdict, copyable SHA-256, ClamAV & entropy breakdown
│       │   └── ScanHistory.jsx       # Recent scans table, 25/50/100 limit, Confirm/Cancel delete
│       ├── App.jsx                   # State orchestration, polling, race & abort guards
│       ├── App.css
│       └── index.css
├── server/
│   ├── config/
│   │   ├── db.js                     # MongoDB lifecycle & readyState reporting
│   │   └── clamav.js                 # TCP zPING check, lazy mutex reconnect, health state
│   ├── controllers/
│   │   └── scanController.js         # Cache-first scan, revalidation, hash lookup, history, delete
│   ├── middleware/
│   │   ├── upload.js                 # Multer memoryStorage (25 MB, single file)
│   │   └── errorHandler.js           # Consistent 400/409/413/503/500 JSON responses
│   ├── models/
│   │   └── ScanReport.js             # Mongoose schema + pre('validate') cross-field rules
│   ├── routes/
│   │   └── scanRoutes.js             # /api/scan, /api/scans, /api/scans/:hash, /api/scans/:id
│   ├── services/
│   │   └── scannerService.js         # SHA-256, sanitizeFileName, entropy, magic bytes, ClamAV stream
│   ├── tests/
│   │   ├── scannerService.test.js
│   │   ├── scanReport.test.js
│   │   └── errorHandler.test.js
│   └── server.js                     # Express entry, /api/live, /api/health, graceful shutdown
├── docs/
│   └── screenshots/
└── .gitignore
```

### Scan Request Flow

1. **Client Upload:** React packs the selected file into `FormData` and sends `POST /api/scan`.
2. **Multer & Validation:** Verifies the single file is non-empty, up to 25 MB, and matches the received buffer length.
3. **Cache Check:** Computes `SHA-256` and queries MongoDB's unique `sha256` index. Valid cached reports return `200 OK` immediately (`cached: true`). Reports saved while ClamAV was offline are re-analyzed once ClamAV recovers (`revalidated: true`).
4. **Parallel Analysis:** On a miss or revalidation, `scannerService.js` runs ClamAV streaming (`INSTREAM`), Shannon entropy, and magic-byte checks concurrently with `Promise.all`.
5. **Persistence & Response:** Aggregates the verdict (`Clean`, `Suspicious`, or `Malicious`), validates cross-field consistency via Mongoose, stores the report in MongoDB, and returns the structured JSON report to React.

### API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `POST` | `/api/scan` | Upload a single file (`file` field) for scanning (`201` new, `200` cached/revalidated, `400` empty/invalid, `413` >25 MB) |
| `GET` | `/api/scans?limit=25` | List recent scan reports (`limit` clamped between `1` and `100`) |
| `GET` | `/api/scans/:hash` | Retrieve a report by 64-character `SHA-256` hash (`400` malformed, `404` missing) |
| `DELETE` | `/api/scans/:id` | Delete a scan report by MongoDB `ObjectId` (`400` invalid ID, `404` missing) |
| `GET` | `/api/health` | Dependency readiness (`200` when MongoDB and ClamAV are connected; `503` if degraded/unhealthy) |
| `GET` | `/api/live` | Process liveness probe (`200` when the Express event loop responds) |

## Setup & Installation

### Prerequisites

- **Node.js** `v18+` and **npm**
- **Docker Desktop** (for running the ClamAV daemon container)
- **MongoDB** (local Community Server or MongoDB Atlas URI)

### 1. Clone & Install Dependencies

```powershell
git clone [https://github.com/](https://github.com/)<your-username>/malicious-file-checker.git
cd malicious-file-checker

# Install backend dependencies
cd server
npm install

# Install frontend dependencies
cd ..\client
npm install
```

### 2. Configure Environment Variables

Create `server/.env`:

```env
PORT=5000
MONGO_URI=mongodb://127.0.0.1:27017/malicious_file_checker
CLAMAV_HOST=127.0.0.1
CLAMAV_PORT=3310
# Optional: set true to refuse startup when ClamAV is offline
# REQUIRE_CLAMAV=false
```

*(Optional)* If running the backend on a different origin, create `client/.env` with `VITE_API_URL=http://localhost:5000/api`.

### 3. Start ClamAV in Docker

Create a persistent volume so virus signatures stay cached across container restarts:

```powershell
docker volume create clam_db
docker run -d --name clamav -p 3310:3310 --mount source=clam_db,target=/var/lib/clamav clamav/clamav:latest
```

Monitor first-boot signature download (~1–2 minutes) until `socket found, clamd started.` appears:

```powershell
docker logs -f clamav
```

## Running the Application

Start MongoDB and ensure the `clamav` container is running, then launch the backend and frontend in separate terminals:

```powershell
# Terminal 1 — Backend API (http://localhost:5000)
cd server
npm run dev
```

```powershell
# Terminal 2 — React Frontend (http://localhost:5173)
cd client
npm run dev
```

Open **`http://localhost:5173`** in your browser. Confirm the top-right status bar shows **MongoDB: connected**, **ClamAV: connected**, and **FULL**.

### Safe Testing & Automated Unit Tests

- **Offline unit tests (no MongoDB or ClamAV required):**
  ```powershell
  cd server
  npm test
  ```
  Current suite status: **20 passed, 0 failed** (`scannerService.test.js`, `scanReport.test.js`, `errorHandler.test.js`).
- **Frontend production build check:**
  ```powershell
  cd client
  npm run build
  ```
- **Safe malware signature test:** Do **not** use real malware. Create a temporary text file containing the harmless 68-byte **EICAR standard antivirus test string** (stored outside the repo, and in a temporarily excluded folder if Windows Security quarantines it):
  ```text
  X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
  ```

## Screenshots

| Dashboard | Malicious File Detection (ClamAV) |
| :---: | :---: |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Malicious File Verdict](docs/screenshots/malicious_file.png) |

| Suspicious File (High Entropy / Heuristics) | Offline Unit Tests (`npm test`) |
| :---: | :---: |
| ![Suspicious File Verdict](docs/screenshots/suspicious_file.png) | ![Unit Tests Passing](docs/screenshots/tests.png) |


### Offline Unit Tests (`npm test`)

![Unit Tests Passing](docs/screenshots/unit-tests.png)

## Known Limitations

- **Static analysis only:** No dynamic sandboxing or runtime behavioral monitoring (unlike full cloud VirusTotal).
- **Signature freshness:** Detection accuracy depends on ClamAV's signature database updates via FreshClam inside Docker.
- **Memory ceiling:** `multer.memoryStorage()` buffers uploads in RAM, capping safe uploads at `25 MB`.
- **Entropy false positives:** Legitimate compressed or encrypted formats (`.zip`, `.jpg`, `.mp4`, `.pdf`) often have Shannon entropy above `7.2`, so high entropy alone produces a `Suspicious` warning rather than a definitive `Malicious` verdict.
- **No polyglot / macro inspection:** Embedded Office macros, script obfuscation, and polyglot files are not parsed; previously `Scanned` clean cache entries are not automatically invalidated when heuristic logic changes.
- **No upload extension whitelist (intentional):** Multer accepts arbitrary extensions and MIME types so spoofed executables are analyzed rather than silently rejected before scanning.
- **Lightweight history browsing:** Scan history exposes a `25 / 50 / 100` limit selector with two-step delete confirmation, without cursor-based pagination or soft-delete undo.
- **Cross-platform basename quirk:** `sanitizeFileName()` relies on Node's `path.basename`, so the test input `'C:\\uploads\\report.pdf'` strips directory segments on Windows but behaves differently on POSIX systems unless backslashes are normalized first.

## AI Development Experience (Code0)

The **Code0 VS Code Extension** (`frigga.code0`) was used throughout development for code reviews, edge-case identification, frontend concurrency auditing, and offline unit test generation. Rather than applying suggestions blindly, each recommendation was triaged against the project's scope and verified locally.

### 1. Schema, Startup & Health Check Review
- **How Code0 helped:** Reviewed `server/models/ScanReport.js` and `server/server.js`, flagging unbounded `entropy`/`fileSize` fields, redundant `unique` + `index` declarations, missing cross-field consistency checks, unvalidated `PORT`/`MONGO_URI`, missing graceful shutdown hooks, and stale `/api/health` responses that always returned HTTP `200`.
- **Independent verification:** Rejected locking dynamic heuristic flag messages to a fixed enum (kept trimmed, bounded, duplicate-free strings instead), added a live TCP `zPING` check, and tested `200`/`503` transitions via `curl.exe -i`, bad-schema validation via `node -e`, and `SIGINT` graceful shutdown.
- **Final outcome:** Hardened schema validation with `strict: 'throw'` and `pre('validate')` rules, explicit degraded/unhealthy `503` health reporting without secret exposure, and safe startup/shutdown handling.

### 2. Scanning Pipeline & API Edge-Case Review
- **How Code0 helped:** Reviewed `scannerService.js`, `scanController.js`, and `errorHandler.js`, uncovering stale cache hits for reports created while ClamAV was offline, missing runtime ClamAV reconnection, unrejected 0-byte uploads, narrow magic-byte signatures, and incomplete `err.statusCode`/Multer/DB error mapping.
- **Independent verification:** Implemented single-flight mutex-guarded ClamAV reconnection, automatic revalidation of `Unavailable` cached reports (preserving immutable `sha256` and `scannedAt`), 0-byte and buffer-length checks, expanded signatures (`Mach-O`, `PDF`, `PNG`, `JPEG`, `GIF`, `ZIP/Office`, `#!`), and `409`/`503` mapping—while intentionally keeping Multer extension-agnostic. Verified live recovery (`docker stop clamav` → `docker start clamav` without restarting Node) and magic-byte verdicts with `curl.exe -i`.
- **Final outcome:** Backend automatically recovers when ClamAV restarts, refreshes previously degraded scan reports instead of locking in stale cache hits, and separates `Malicious` executable spoofs from `Suspicious` container mismatches.

### 3. React Frontend Concurrency, Error & Accessibility Review
- **How Code0 helped:** Audited `scanApi.js`, `App.jsx`, and all four React components, identifying stale-response races in polling/history refreshes, shared `deletingId` collisions during concurrent deletes, missing `AbortController` cleanup, unguarded API payload shapes, clipboard timeout leaks, silent empty hash submissions, and dropzone/live-region accessibility gaps.
- **Independent verification:** Implemented `AbortController` cancellation, request sequence IDs, synchronous ref guards, a `deletingIds` `Set`, inline two-step `Delete → Confirm / Cancel`, `normalizeReport()`, clipboard feature detection with fallback, and isolated health/history/action error states. Kept cursor pagination and soft-delete undo lightweight (`25 / 50 / 100` limit selector) and documented them under Known Limitations. Verified via `npm run build`, Chrome DevTools **Slow 3G** throttling, keyboard focus checks, and `docker stop clamav` (`503` badge).
- **Final outcome:** Frontend handles slow networks, concurrent deletes, malformed payloads, and backend outages cleanly with consistent keyboard and screen-reader feedback.

### 4. Offline Unit Test Suite Generation
- **How Code0 helped:** Generated zero-dependency unit tests in `server/tests/` (`scannerService.test.js`, `scanReport.test.js`, and `errorHandler.test.js`) using Node's built-in `node:test` and `node:assert/strict` modules, and added an explicit, Windows-compatible `"test"` script in `server/package.json`.
- **Independent verification:** Audited assertions against actual module contracts (`{ executableMismatch, typeMismatch }`, offline `validate()` checks, mock Express responses, `console.error` restoration), verified no extra dependencies or skipped tests were added, ran `npm test` offline (**20 passed, 0 failed**), and separately verified live E2E uploads (`eicar.txt`, spoofed PE header, high-entropy file) and MongoDB's unique `sha256_1` index via Mongoose. Caught a cross-platform `path.basename` assumption on `'C:\\uploads\\report.pdf'` and minor uncovered branches (`500` message masking and `runClamScan` retry path) for future improvement.
- **Final outcome:** Retained the fast, offline 20-test suite alongside live E2E verification and database index inspection.
