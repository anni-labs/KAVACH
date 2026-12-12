# Security Architecture & Policy

## Security Controls Implemented

1. **Reverse Proxy, Host & Origin Validation (`security/proxy.js`, `security/middleware.js`):**
   - `parseProxyConfig` rejects `TRUST_PROXY=any` and requires non-empty `ALLOWED_HOSTS` and `ALLOWED_ORIGINS` (or `RAILWAY_PUBLIC_DOMAIN`) whenever `NODE_ENV=production`.
   - `X-Forwarded-Host`, `X-Forwarded-Proto`, right-to-left `X-Forwarded-For`, and `X-Real-IP` are honored only when the immediate TCP peer belongs to a configured trusted proxy CIDR (including RFC 1918 and RFC 6598 `100.64.0.0/10`).
   - `Host: healthcheck.railway.app` is permitted solely on `/api/health` and `/healthz` when `RAILWAY_ENVIRONMENT` / `RAILWAY_PROJECT_ID` / `RAILWAY_PUBLIC_DOMAIN` is set.
   - Mutating routes validate `Origin` (or `Referer` fallback) and `Sec-Fetch-Site`.

2. **Authentication, Password Storage & MFA (`db/sqliteStore.js`, `security/crypto.js`):**
   - Exact passwords (1–128 chars without trimming, no null bytes) are hashed with per-user salts using `crypto.scrypt` (`N=32768, r=8, p=1`) inside a bounded `authPool` (`MAX_HEAVY_CONCURRENCY`).
   - Login throttling uses atomic SQLite upsert counters on HMAC blind indexes (`login_throttles`) to resist concurrency races and username enumeration.
   - TOTP (RFC 6238, SHA-1, 6 digits, 30s period, anti-replay `last_used_step`) secrets are encrypted with session- or user-bound AES-256-GCM AAD (`user_mfa:pending:<userId>:<sessionId>` during enrollment; `user_mfa:secret:<userId>` after verification).
   - Pending enrollment challenges bind to `pending_session_id`. Replacing an already-enabled authenticator requires valid current password plus an active TOTP or single-use SHA-256-hashed recovery code. Enabling, replacing, or disabling MFA rotates the active session and terminates other user sessions and SSE streams.

3. **Sessions, CSRF & Rate Limiting (`db/sqliteStore.js`, `security/middleware.js`, `security/rateLimit.js`):**
   - Raw session IDs are never stored in SQLite (`sid_hash = sha256(sid)`). Idle timeout (`2h`) and absolute lifetime (`24h`) are enforced in SQLite and reflected in cookie `Max-Age` (`HttpOnly; SameSite=Strict`, plus `Secure` over HTTPS or production).
   - Every POST route validates an HMAC-SHA256 `X-CSRF-Token` derived from the active session cookie (`keyRing.deriveCsrfToken`).
   - `BoundedRateLimiter` keeps active lockouts isolated in `restrictions`; under capacity saturation (`maxRestrictions`), new untracked keys fail closed rather than evicting active lockouts.

4. **Cryptography & Key Management (`security/crypto.js`, `db/sqliteStore.js`):**
   - Sensitive fields (`display_name`, pairing targets, audit/scan redactions, MFA secrets) are encrypted via AES-256-GCM with per-purpose HKDF subkeys and authenticated AAD (`table:column:rowId`).
   - Startup with `KAVACH_ENCRYPTION_KEY` + `KAVACH_ENCRYPTION_PREVIOUS_KEYS` performs transactional re-encryption and blind-index (`HMAC-SHA256`) migration cleanly.

5. **Concurrency, Resource Isolation & External Integrations (`security/concurrency.js`, `engine/*`):**
   - `ConcurrencyPool` holds active capacity slots across `timeoutMs` / `AbortSignal` cancellations until subprocesses (`tesseract`, WinRT PowerShell) exit cleanly or `worker_threads` ONNX workers complete `worker.terminate()`.
   - Gemini integration uses `x-goog-api-key` headers (never URL query parameters), strips/escapes untrusted input tags, limits streams to `32 KB`, enforces `responseSchema` + allowlisted JSON field types, and falls back to local deterministic analysis.
   - Audio ONNX inference disables runtime downloads by default (`KAVACH_ALLOW_RUNTIME_MODEL_DOWNLOAD=false`) and requires a verified `KAVACH_AUDIO_MODEL_MANIFEST` (covering `config.json`, `preprocessor_config.json`, and all ONNX weights) when `NODE_ENV=production`.
   - Frontend CSP enforces `script-src 'self'`, zero `innerHTML`, and verified SHA-384 SRI hashes on self-hosted `/vendor/*.js`.

## Reporting Security Issues

Do not disclose live credentials, database files, or private session tokens in public issues. Verify security regressions cleanly via `npm run check:syntax` and `npm test`.
