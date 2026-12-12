# KAVACH Shield v3.0 — Cybersecurity & Deepfake Defense Prototype

**Track:** Cybersecurity & Deepfakes — Detect scams, phishing, fake media and UPI/online fraud before users get hurt.  
**Submission Readiness:** Privacy-first architecture separating temporary guest scanning from authenticated Family Guardian pairing & capped history, with zero fabricated verdicts or guarantees.

## Quick Start (Windows / macOS / Linux)

1. Install **Node.js 22+** (uses built-in `node:sqlite` relational storage with `FOREIGN KEY` cascades; falls back cleanly to in-memory storage on Node 20 or `KAVACH_DB_PATH=:memory:`).
2. Extract `KAVACH-Shield-v3.0.zip` and open a terminal inside `kavach-shield`.
3. Optional keys (`GEMINI_API_KEY`, `SAFE_BROWSING_API_KEY`, `PORT`, `KAVACH_DB_PATH`): copy `.env.example` to `.env`. Loaded automatically via `config/loadEnv.js` without overriding host environment variables.
4. *(Recommended for `jsqr` QR decoding, `tesseract.js` fallback OCR, and CPU Wav2Vec2 deepfake inference — uses `package-lock.json`)*:
   ```bash
   npm install --ignore-scripts
   npm run setup:models
   ```
   > Core scanning, SQLite storage, and Windows 10/11 built-in WinRT OCR (`Windows.Media.Ocr`) still run with zero `npm install`.
5. Start the server:
   ```bash
   npm start
   ```
   Open [http://localhost:3456](http://localhost:3456) (Account / Guest Portal at `/auth.html`).

## Deploy to Railway (Recommended Production Host)

This package includes `Dockerfile`, `railway.toml`, `.dockerignore`, reverse-proxy `X-Forwarded-For` / `X-Forwarded-Host` support, `0.0.0.0` host binding, and automatic Railway Volume detection:

1. Push this extracted `kavach-shield` folder to a GitHub repo (or deploy directly via Railway CLI: `railway up`).
2. In Railway, create a **New Project → Deploy from GitHub repo**. Railway auto-detects `railway.toml` + `Dockerfile` (Node 22 + native `tesseract-ocr` + `jsqr`).
3. *(Recommended for persistent accounts & radar data)* Open your Railway service → **Volumes → Add Volume** with Mount Path **`/data`**. `server.js` automatically detects `/data` (or `RAILWAY_VOLUME_MOUNT_PATH`) and stores `kavach.db` there.
4. *(Optional)* Add `GEMINI_API_KEY` or `SAFE_BROWSING_API_KEY` in Railway **Variables**. Leave `KAVACH_ENABLE_LOCAL_MODEL=false` on 512 MB plans (or set `true` on 2 GB+ plans).
5. Click **Settings → Networking → Generate Domain** and open your live `https://*.up.railway.app` URL!
6. Run verification suites:
   ```bash
   npm test
   npm run test:browser
   ```

## What Changed in v3.0

### Security, Authentication & Privacy (P0)
- **Authentication & Guest Separation (`public/auth.html`, `public/js/auth.js`, `db/sqliteStore.js`, `server.js`):** Added Sign In, Create Account, Continue as Guest, Logout, and Account Deletion (`POST /api/auth/*`) using Node `crypto.scrypt` per-user salts + `crypto.timingSafeEqual`. Session cookies (`HttpOnly; SameSite=Strict`) rotate cleanly on auth changes and enforce strict expiration (`expires_at`) and revocation (`revoked`).
- **Session ID & Secret Removal:** Removed internal `sid`, `ownerKey`, `userId`, `recipients`, `notifySids`, and `guardianToken` fields from API responses and live SSE events.
- **Authorization Boundaries:** Basic threat scanning, UPI checks, OCR, voice risk checks, Fraud Gym, and 1930 preparation dossiers stay open without login. Persistent history (capped at 20 redacted items) and real cross-account Family Guardian pairing require authentication (`401` for guests) with `X-Guardian-Token` checks and instant revocation.
- **Rate, Concurrency & Upload Hardening:** Added combined session + IP rate limiting, global concurrency capping (`maxHeavyConcurrency`) on OCR/ONNX endpoints, bounded image/waveform validation, and `.gitignore`.
- **Privacy & Redacted Defaults (`db/privacy.js`, `engine/pdfReport.js`):** Masks URLs (including paths/query params), UPI handles, cards, PAN, IFSC, Aadhaar/UTRs, phones, emails, and OTP/PIN/API secrets across history, Guardian alerts, community reports, Gemini prompts, and default 1930 PDF exports (`includeRawIdentifiers` disabled by default). Updated Safe Browsing disclosure noting complete URLs may be sent externally when enabled, added clear browser/server/external boundaries, and ensured `Wipe Session Data` clears all DOM inputs, previews, and pending operations.

### Functional & Reliability Fixes (P1)
- **Reputation-Aware Alert Recalculation (`server.js`):** Recalculates Guardian threshold eligibility after optional Safe Browsing matches raise risk scores.
- **Server-Measured Waveform Validation (`engine/audioDeepfakeModel.js`):** Computes duration, RMS dBFS, and clipping ratio directly from 16 kHz PCM samples (`measurePcmMetrics`), enforces 15s ONNX timeouts, and distinguishes `weightsCached`, `loadedInMemory`, and `verifiedInSession`.
- **Reliable Screenshot OCR (`engine/ocrInspector.js`, `public/js/app.js`):** Enforces 15s OCR timeouts, validates PNG dimensions, ignores stale OCR responses after workspace wipes/tab switches, and flags high-value UPI caps alongside consistency checks.
- **Multilingual & Multi-Page PDFs (`engine/pdfReport.js`):** Paginates long evidence across multiple PDF pages and transliterates Hindi/Marathi Devanagari text and `₹` into readable PDF Type1 text (preserving full UTF-8 in JSON export).

## Remaining Limitations & Known Boundaries
- Image and video deepfake detection remain deferred rather than simulated.
- Third-party `GEMINI_API_KEY` and `SAFE_BROWSING_API_KEY` network paths require user-supplied keys and remain unverified live.
- ASVspoof-trained `ai8shiro/deepfake-audio-wav2vec2-ONNX` can misclassify synthetic TTS or noisy telephony recordings; model scores never certify identity or human authenticity.
- Family Guardian holds and UPI checks remain local hackathon demonstrations without bank/NPCI production APIs.
