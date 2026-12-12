# Changelog

## v3.0.0 — Authentication, Privacy Boundaries, Leakage Hardening & P1 Functional Fixes
- Added optional authentication & guest portal (`/auth.html`, `/js/auth.js`, `/api/auth/*`) using `crypto.scrypt` + `timingSafeEqual`, session rotation, expiry, and cascading deletion.
- Removed internal session IDs, user IDs, and routing lists from all REST JSON and SSE payloads; restricted persistent history (max 20) and cross-account Family Guardian pairing to authenticated accounts (`401` for guests).
- Added combined session + IP rate limiting, heavy OCR/ONNX concurrency cap, OCR/audio 15s timeouts, PNG header bounds checks, `.gitignore`, and `measurePcmMetrics()` server-side PCM audio verification.
- Recalculated Guardian alert thresholds after optional Safe Browsing lookups; updated Safe Browsing & boundary disclosures; implemented full DOM/preview/pending-operation wipe; made 1930 PDF exports redacted by default with multi-page pagination and Devanagari/INR transliteration.
- Retained all 40 existing tests and added `tests/v3_0.test.js` plus full auth/wipe verification in `tests/browser.e2e.mjs`.

## v2.1.0 — Stabilization, Cross-Session Guardian, Audio Inference & Multi-Fixture Verification
- Added `config/loadEnv.js`, `package-lock.json`, extended `db/privacy.js`, `jsqr` QR decoding, multi-fixture watermarked/rotated/blurry receipt tests, and `tests/browser.e2e.mjs`.

## v2.0.0 — Security Hardening, Pretrained Audio Model, Receipt OCR Pipeline & SQLite Upgrade
- Added strict CSP, CSRF checks, URL analyzer, opt-in Gemini fallback, 44+ threat examples, receipt canvas preprocessing + OCR, Wav2Vec2 audio integration, SQLite storage, 8-scenario Fraud Gym, and PDF 1930 dossiers.
