# Verification & Test Report — KAVACH Shield v4.0

Executed against [kavach-shield-v4](file:///C:/Users/kapse/.gemini/antigravity/scratch/kavach-shield-v4) on Windows (Node.js `v26.15.0`).

## 1. Automated Command Summary

| Check | Command | Result | Scope & Observations |
| :--- | :--- | :--- | :--- |
| **Syntax & Static SAST / SRI** | `npm run check:syntax` | **PASSED** | `node --check` passed on all **40** JS/MJS files; zero `innerHTML`, `eval`, `new Function`, `document.write`, or key patterns; all **3** pinned `/vendor/*.js` SHA-384 SRI hashes verified against `public/index.html`. |
| **Unit, Integration & Security Regression Suite** | `npm test` | **71 passed, 0 failed, 1 skipped** (`72` items across `tests/*.test.js`) | Covers `tests/engine.test.js`, `tests/v2.test.js`, `tests/v3_0.test.js`, `tests/v4_0_security.test.js`, `tests/v4_1_phase2.test.js`, and `tests/v4_2_final_security.test.js`. **1 skipped test:** `"Real OCR extracts labeled reference from synthetic test image"` in `tests/engine.test.js` skipped automatically because external `tesseract` CLI binary is absent on Windows (`WinRT` OCR runs instead). |
| **Synthetic Multilingual Benchmark** | `npm run benchmark` | **42/42 matched** (`tp: 27, fp: 0, tn: 15, fn: 0, precision: 1, recall: 1, f1: 1`) | Curated synthetic dataset in `scripts/benchmark.mjs` across EN/HI/MR/Hinglish scams, URLs, UPI flows, and benign messages. **Not real-world accuracy certification.** |
| **Headless Chromium Browser E2E (CDP)** | `npm run test:browser` | **PASSED** | Isolated Chromium (`1440x900` desktop & `390x844` mobile) verifying `/`, `/auth.html`, `/pitch.html`, zero runtime/console/HTTP errors, self-hosted GSAP + Lenis + `jsQR` (`hasJsQr: true`), QR decode (`upi://pay?pa=refund-support99@okicici&am=4999` -> `CRITICAL`), **zero `/api/*` requests** during browser-local pre-screening, EN↔HI language switch, WinRT OCR (`123456789012` Failed & `434689104728` after 270° rotation), audio `INCONCLUSIVE`, cross-session Guardian SSE + reload + revocation, and workspace wipe. |
| **Production Lockfile & Healthcheck Verification** | `npm ci --omit=optional --ignore-scripts --dry-run` & live production server check | **PASSED** | Verified `package-lock.json` sync cleanly and confirmed `createAppServer({ isProduction: true, enforceHttps: true, allowedHosts: 'kavach.example.com', allowedOrigins: 'https://kavach.example.com' })` returns `200 { status: "ok" }` on `http://127.0.0.1:<port>/healthz` while returning `403 Host not permitted` on `/api/status`. |

## 2. Targeted Regression Coverage (`tests/v4_2_final_security.test.js`)

- **Post-grace concurrency hold:** `ConcurrencyPool.run` keeps `pool.active === 1` after `cleanupGraceMs` expires while slow underlying cleanup still executes (`Service busy` returned to new callers) until termination completes.
- **Unexpired rate-limit counter preservation:** Under `maxEntries` storage pressure, `BoundedRateLimiter` keeps existing unexpired buckets counting cleanly without resetting partial failure tallies and fails closed (`saturated: true`) for overflow keys.
- **Pinned audio-model manifest integrity:** `verifyAudioModelIntegrity` enforces `KAVACH_AUDIO_MODEL_MANIFEST` covering `config.json`, `preprocessor_config.json`, and ONNX weights, rejects modified or unmanifested artifacts, and keeps production inference disabled (`INCONCLUSIVE`) unless complete verification succeeds.
- **Docker internal loopback healthcheck vs production hosts:** Permits unforwarded loopback probes on `/healthz` and `/api/health` while blocking `127.0.0.1` on `/api/status`, external peers, and forwarded healthcheck headers (`403`).
- **HarfBuzz Devanagari shaping in PDFs:** Verifies OpenType `ि` reordering (`डिजिटल`), conjunct ligatures (`क्षत्रिय`), distinct Marathi `locl` variant glyph for `ल`, PDF `/ActualText` UTF-16BE spans alongside `/Type0` / `/Identity-H` / `/FontFile2` / `/ToUnicode`, and PII redaction.

## 3. Unresolved Limitations & Host Environment Gaps

- **Docker Engine / CI Execution:** `docker` CLI is not installed on this local Windows host, so image build, Trivy scans, Gitleaks, and CycloneDX SBOM generation defined in `Dockerfile` and `.github/workflows/devsecops.yml` remain verified statically / by dry-run rather than executed locally inside a Docker daemon.
- **Optional Audio Weights & Live External APIs:** `@huggingface/transformers` audio weights require running `npm run setup:models` and pinning `KAVACH_AUDIO_MODEL_MANIFEST`; without pinned weights, audio authenticity remains `INCONCLUSIVE`. Gemini and Safe Browsing integrations were verified via injected mocks rather than live external API credentials.
- **Detection Scope:** Heuristic rules and UPI URI validation do not connect to live NPCI/bank systems and cannot guarantee message or payee legitimacy.
