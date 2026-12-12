# KAVACH Shield v4.0 — Hardened Cybersecurity & Deepfake Defense

**Track:** Cybersecurity & Deepfakes — Detect scams, phishing, fake media and UPI/online fraud before users get hurt.  
**Security Posture:** Hardened toward OWASP ASVS guidance with AES-256-GCM field encryption, transactional key rotation & blind-index migration, digest-only session/invitation/recovery storage, session-bound RFC 6238 TOTP MFA enrollment & verified replacement, atomic auth throttling, cleanup-awaiting `ConcurrencyPool` (`AbortSignal`), saturation-safe rate limiting, centralized CSRF protection, strict `Host`/`Origin`/reverse-proxy trust, safe DOM rendering without `innerHTML`, `script-src 'self'` CSP with self-hosted vendor assets, and structured security audit logging.

## Quick Start (Windows / macOS / Linux)

1. Install **Node.js 22.13+** (uses built-in `node:sqlite` with `FOREIGN KEY` cascades, `PRAGMA secure_delete = ON`, WAL checkpointing, and automated schema v3 migrations; falls back to memory storage when `KAVACH_DB_PATH=:memory:`).
2. Copy `.env.example` to `.env` (loaded automatically via `config/loadEnv.js` without overriding host environment variables).
3. Generate and set a 32-byte encryption key for persistent SQLite storage (`KAVACH_ENCRYPTION_KEY`):
   ```bash
   node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
   ```
   *(Or set `KAVACH_DB_PATH=:memory:` for ephemeral non-persistent demo mode. Local development binds `127.0.0.1` by default.)*
4. *(Recommended for `jsqr` QR decoding, `tesseract.js` fallback OCR, and isolated-worker CPU Wav2Vec2 deepfake inference)*:
   ```bash
   npm install --ignore-scripts
   npm run setup:models
   ```
5. Start the server:
   ```bash
   npm start
   ```
   Open [http://127.0.0.1:3456](http://127.0.0.1:3456) (Account, TOTP MFA Enrollment & Replacement, Password Change & Active Sessions Portal at `/auth.html`).

## Architecture & Core Capabilities

- **Unified Multilingual Scam & URL Analysis (`engine/scamAnalyzer.js`, `engine/urlInspector.js`, `engine/riskPipeline.js`):** Evaluates English, Hindi, Marathi, and Hinglish messages across explainable weighted rules (`LOW RISK — No Known Threat Signals Detected`, `CAUTION`, `CRITICAL`) without visiting suspicious links, detecting Unicode homoglyphs, punycode, `@` userinfo spoofs, and obfuscated decimal/hex/octal IPs.
- **Zero-Transmission Browser-Local Screening (`public/js/localGuard.js`):** Screens SMS, URLs, and UPI payloads strictly inside the browser tab with zero `/api/*` calls when **Browser-local pre-screen only** is checked. Explicitly displays capability boundaries vs. hosted/external modes.
- **UPI Pre-Payment Guard & QR Scanner (`engine/upiGuard.js`):** Validates NPCI `upi://` URI structure, `collect` pull requests, abnormal amounts, `url=` parameters, and cashback lures using offline-bundled `jsQR`. Makes no claim of live NPCI bank/KYC verification.
- **Receipt OCR & Voice Deepfake Screening (`engine/ocrInspector.js`, `engine/audioDeepfakeModel.js`, `engine/audioInferenceWorker.js`):** Bounded PNG/JPEG dimension checks (`<= 24 MP`), manual 90° rotation recovery, WinRT/Tesseract CLI/`tesseract.js` OCR extraction with strict cleanup on timeout/abort, and isolated `worker_threads` Wav2Vec2 ONNX audio classification (`INCONCLUSIVE` whenever unpinned or unavailable; never fabricates probabilities).
- **Family Guardian & Isolated SSE (`db/sqliteStore.js`, `server.js`):** Authenticated recipient-specific SSE stream (`EventSource`) paired via single-use SHA-256-hashed 10-minute invitations and explicit consent. Clearly separates scam alert forwarding from demo payment holds.
- **Unicode Hindi & Marathi Cybercrime 1930 PDFs (`engine/pdfReport.js`, `assets/fonts/NotoSansDevanagari-Regular.ttf`):** Pure-Node Type0 `Identity-H` TrueType embedding with `/ToUnicode` CMap and default PII/secret redaction (`1930` / `cybercrime.gov.in` / `sancharsaathi.gov.in`).
- **Compact Security Center (`public/index.html`, `public/js/app.js`):** Displays genuine account/session MFA posture, privacy boundary, active session count, audit log counts, and active KID via authenticated `GET /api/diagnostics`.
- **Automated DevSecOps (`.github/workflows/devsecops.yml`):** Minimal-permission CI running syntax & static SAST/SRI checks (`npm run check:syntax`), unit/security tests, synthetic benchmark, headless browser E2E, `npm audit`, Gitleaks secret scanning, Trivy container/filesystem scans, and CycloneDX SBOM generation.

## Documentation Index

- [SECURITY.md](SECURITY.md) — Security controls, cryptography, MFA lifecycle, concurrency/rate-limit guarantees, and safe coding rules
- [THREAT_MODEL.md](THREAT_MODEL.md) — Assets, trust boundaries, mitigated threats, and out-of-scope vectors
- [DEPLOYMENT.md](DEPLOYMENT.md) — Lightweight Cloud vs Full AI profiles, pinned Docker build, Railway proxy/volume configuration, key rotation & backup runbook
- [PRIVACY.md](PRIVACY.md) — Browser-local vs hosted vs opt-in external boundaries, redaction, retention & account erasure
- [TEST_REPORT.md](TEST_REPORT.md) — Reproducible test, static SAST, synthetic benchmark, and headless browser E2E results

## Verification

```bash
npm run check:syntax
npm test
npm run benchmark
npm run test:browser
```
