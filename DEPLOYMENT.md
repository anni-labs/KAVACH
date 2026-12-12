# Deployment & Operations Guide

## 1. Deployment Profiles

| Feature | Lightweight Cloud / Railway (Default Container) | Full Local AI Node |
| :--- | :--- | :--- |
| **Base Runtime** | Node.js 22 (`node:22-bookworm-slim` pinned digest in `Dockerfile`) | Node.js 22.13+ + optional `@huggingface/transformers`, `jsqr`, `tesseract.js` |
| **OCR Support** | Tesseract CLI (`tesseract-ocr-eng`) pre-installed in Docker | WinRT OCR (Windows) / Tesseract CLI / `tesseract.js` |
| **QR Decoding** | Offline `jsqr@1.4.0` served via `/vendor/jsqr.js` | `jsqr@1.4.0` or browser `BarcodeDetector` |
| **Voice Deepfake ML** | Disabled (`KAVACH_ENABLE_LOCAL_MODEL=false`); returns `INCONCLUSIVE` | Pre-cached `ai8shiro/deepfake-audio-wav2vec2-ONNX` verified by `KAVACH_AUDIO_MODEL_SHA256` |
| **Unicode PDF Fonts** | Bundled SIL OFL 1.1 `assets/fonts/NotoSansDevanagari-Regular.ttf` | Bundled `assets/fonts/NotoSansDevanagari-Regular.ttf` |

## 2. Required Production Environment Variables

Configure via Railway Secrets / Docker env injection (never commit `.env` files):

- `NODE_ENV=production`
- `KAVACH_ENCRYPTION_KEY`: 32-byte key (64 hex chars or `base64:...`). **Required** for persistent SQLite storage in production.
- `ALLOWED_HOSTS` & `ALLOWED_ORIGINS`: Explicitly list exact public hostnames and `https://...` origins (automatically derived from `RAILWAY_PUBLIC_DOMAIN` when running on Railway).
- `TRUST_PROXY`: Defaults to `private` on Railway (covering RFC 1918 + RFC 6598 `100.64.0.0/10` reverse proxies). Override with explicit proxy CIDRs for custom load balancers.
- `ENFORCE_HTTPS=true`: Keeps HTTPS redirection (`308` on pages, `403` on non-HTTPS API calls), HSTS, and `Secure` cookies active.
- `HOST=0.0.0.0` / `PORT=3456` (local dev defaults `HOST=127.0.0.1`).

Optional integrations and limits:

- `GEMINI_API_KEY`, `GEMINI_MODEL`, `GEMINI_DAILY_MAX_CALLS`, `GEMINI_SESSION_MAX_CALLS`, `GEMINI_TIMEOUT_MS`
- `SAFE_BROWSING_API_KEY`
- `KAVACH_ENABLE_LOCAL_MODEL` (`false` in default cloud container), `KAVACH_ALLOW_RUNTIME_MODEL_DOWNLOAD` (always disabled in production), `KAVACH_AUDIO_MODEL_MANIFEST` (file path or inline JSON manifest pinning exact `modelId`, `dtype`, and SHA-256 digests of every model artifact, required when `NODE_ENV=production` & `KAVACH_ENABLE_LOCAL_MODEL=true`), `KAVACH_AUDIO_MODEL_SHA256` (optional extra ONNX digest pin)
- **Docker Loopback Healthcheck:** `Dockerfile` probes `http://127.0.0.1:${PORT:-3456}/healthz`; `security/proxy.js` permits loopback `Host: 127.0.0.1`/`localhost` strictly when peer IP is loopback, zero forwarding headers exist, and the route is `/healthz` or `/api/health` (keeping external hosts locked to `ALLOWED_HOSTS`).
- `MAX_CONNECTIONS`, `MAX_CONCURRENT_REQUESTS`, `MAX_HEAVY_CONCURRENCY`, `MAX_TOTAL_SSE_CLIENTS`

## 3. Railway Verification & Volume Permissions

- **Health Checks:** `railway.toml` points `healthcheckPath = "/api/health"` (also exposed at `/healthz` for Docker `HEALTHCHECK`). Both return strictly `{ "status": "ok" }` with no cookies/sessions, and `security/proxy.js` permits `Host: healthcheck.railway.app` strictly on those routes. Authenticated operational metrics live at `GET /api/diagnostics`.
- **Non-Root Container & Attached Volumes:** `Dockerfile` runs as `USER node` with `chmod 700 /data /app/data`. Per official Railway documentation, if an attached persistent volume mounted at `/data` rejects writes from non-root UID `1000`, either configure volume ownership appropriately or set `RAILWAY_RUN_UID=0` on the service only if volume permissions require root access (while preserving `chmod 700` DB permissions).

## 4. Key Rotation & Backup / Rollback Runbook

- **Zero-Downtime Encryption Key Rotation:**
  1. Generate a fresh 32-byte key (`KAVACH_NEW_KEY`).
  2. Set `KAVACH_ENCRYPTION_PREVIOUS_KEYS=<old_key>` and `KAVACH_ENCRYPTION_KEY=<new_key>`.
  3. Restart service: `db/sqliteStore.js` transactionally decrypts all sensitive columns under the previous KID, re-encrypts under the new KID with bound AAD, updates HMAC blind indexes (`users`, `login_throttles`, `sessions`), and truncates the WAL (`PRAGMA wal_checkpoint(TRUNCATE)`).
  4. Once startup succeeds cleanly, remove the old key from `KAVACH_ENCRYPTION_PREVIOUS_KEYS`.
- **Backups & Rollback:** Always stop writes or take a consistent SQLite backup before schema upgrades; store backups encrypted outside version control (`.bak`, `*.db*`, `backups/` are git-ignored). Keep legacy `KAVACH_ENCRYPTION_KEY` securely escrowed until any pre-rotation backup snapshots are retired.
