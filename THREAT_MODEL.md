# KAVACH v4.0 Threat Model

## Critical Assets

1. **User Credentials & MFA Material:** Passwords (`scrypt`), TOTP secrets (`user_mfa`), single-use recovery code hashes, active session digests (`sessions.sid_hash`), and CSRF signing subkeys.
2. **Encryption Keys:** Master `KAVACH_ENCRYPTION_KEY` (and rotation keys) protecting at-rest SQLite PII and HMAC blind indexes.
3. **Protected/Guardian Relationships & Real-Time Events:** Consent state, pairing invitations (`guardian_invitations`), remote payment-hold state, and recipient-scoped SSE event streams.
4. **Compute & Budget Resources:** CPU/memory capacity for scrypt, OCR (`tesseract`), Wav2Vec2 ONNX workers, SQLite locks, and metered external Gemini / Safe Browsing API quotas.
5. **User Privacy & Untrusted Evidence Payloads:** Suspicious SMS/WhatsApp transcripts, UPI QR links, payment receipt screenshots, and voice clips.

## Trust Boundaries

| Boundary | Crossing Data | Enforcement Controls |
| :--- | :--- | :--- |
| **Internet / Reverse Proxy -> `server.js`** | HTTP requests, `Host`, `Origin`, `X-Forwarded-*`, cookies | `parseProxyConfig` allowlists, CIDR-validated `X-Real-IP`/`X-Forwarded-For`, strict `Host`/`Origin`/`Sec-Fetch-Site`, HSTS/HTTPS redirect |
| **Browser Client -> Backend API** | JSON requests, uploaded receipt/audio images | `X-CSRF-Token` synchronizer, strict schema (`assertAllowedKeys`), per-route byte caps, Reactless `textContent`/`dom()` XSS elimination, `script-src 'self'` CSP + SRI |
| **Browser-Local Guard -> Server** | Local message/UPI pre-screening text | When local pre-screen toggle is enabled, `public/js/localGuard.js` runs strictly in browser RAM and transmits zero `/api/*` payloads |
| **Node Main Thread -> Subprocess / Worker / ML** | Receipt images, decoded 16 kHz PCM samples, cached `.onnx` files | Pixel/dimension caps (`<= 24 MP`), `ConcurrencyPool` timeout/abort slot holding, `worker.terminate()` / child kill, `env.allowRemoteModels = false`, `KAVACH_AUDIO_MODEL_SHA256` in production |
| **Server -> External APIs (Opt-In)** | Redacted scam text / extracted URLs | Session privacy opt-in verified before AND between sequential calls, `redactSensitiveData` scrubbing, prompt-injection fencing, `x-goog-api-key` header, `32 KB` response bound, strict JSON schema validation |
| **Application -> SQLite Disk / Backups** | Encrypted user/history/Guardian records | AES-256-GCM + AAD, `PRAGMA secure_delete = ON`, WAL truncation, `0600` POSIX permissions, `.gitignore` exclusions |

## Key Threat Scenarios & Mitigations

- **Cross-Site / Origin Spoofing & Proxy Bypass:** Mitigated via trusted proxy CIDR matching (`PRIVATE_MATCHERS` + custom CIDRs), multi-value header rejection, and strict production allowlists.
- **MFA Enrollment Hijacking / Forced Replacement:** Mitigated by binding pending secrets to `pending_session_id` + session AAD, requiring password + current TOTP/recovery code before replacing an active MFA device, and rotating/revoking sessions on state changes.
- **Resource Exhaustion / Zombie Workers / Lockout Eviction:** Mitigated by `MAX_CONNECTIONS`, `MAX_CONCURRENT_REQUESTS`, bounded SSE queue/client limits, cleanup-awaiting `ConcurrencyPool`, and saturation-safe `BoundedRateLimiter` keeping `restrictions` isolated from normal buckets.
- **Prompt Injection & Fabricated ML Confidence:** Mitigated by treating `<untrusted_text>` strictly as data under `responseSchema` without allowing AI output to invoke server actions or alter privileged Guardian holds, and by returning honest `INCONCLUSIVE` states whenever real audio model inference cannot execute.
- **Residual Risks & Out-of-Scope Threats:**
  - Client-side compromise (malicious browser extensions or OS malware on the user's device) falls outside web server isolation.
  - Heuristic rule engines and uncalibrated screening signals cannot detect novel social engineering variants or guarantee payment legitimacy (real NPCI/bank name lookups are intentionally excluded without licensed bank APIs).
  - Unencrypted memory backups of a running container or root host access on shared cloud storage bypass application-level AES-256-GCM field encryption if the runtime environment holds `KAVACH_ENCRYPTION_KEY`.
