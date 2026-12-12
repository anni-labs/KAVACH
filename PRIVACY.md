# Privacy & Data Handling Policy

## 1. Processing Modes & Explicit Boundaries

KAVACH distinguishes three strictly separated processing paths in both UI and API execution:

1. **Browser-Local Pre-Screen (`public/js/localGuard.js`):**
   - Enabled via the **Browser-local pre-screen only** toggle.
   - Evaluates SMS/message text, URL structure, and `upi://` payloads completely in browser memory with zero network transmission (`/api/*` requests = 0).
   - Limitations are surfaced alongside verdicts: no server Community Radar correlation, no receipt OCR / Wav2Vec2 inference, and no external API checks.
2. **Hosted Server Local Engines (`server.js`, `engine/*`):**
   - Runs deterministic multilingual heuristics, local URL lexical inspection, UPI validation, receipt OCR (`WinRT`/`Tesseract`), and isolated audio worker inference on your KAVACH server instance.
   - Guest sessions operate ephemerally in memory (`saveHistory = false`, zero database persistence of scan history).
3. **Opt-In External Integrations (`GEMINI_API_KEY`, `SAFE_BROWSING_API_KEY`):**
   - **Disabled by default** for every session (`consentExternalAi = false`, `consentSafeBrowsing = false`).
   - Can only be enabled explicitly via the **Privacy Control Center**.
   - Server code revalidates live session authentication and active privacy consent **before and between** sequential external calls (`Gemini` -> `Safe Browsing`). Revoking consent mid-flight prevents downstream external transmission or persistent history writes.

## 2. Sensitive Data Redaction & Minimization

- **Pre-Transmission & Storage Scrubbing (`db/privacy.js`):** Phone numbers, email addresses, Aadhaar/PAN-style numbers, card/account strings, UPI handles, and OTP/PIN tokens are masked via `redactSensitiveData` before sending prompts to Gemini, storing scan history summaries, forwarding Family Guardian alerts, populating Radar reports, or generating 1930 evidence PDFs (redacted by default unless the user toggles unredacted export intentionally).
- **No Raw Media Storage:** Uploaded receipt images and audio clips are processed in transient buffers/temp files cleanly removed after extraction, without storing raw audio recordings or receipt images in SQLite.
- **No Sensitive Browser `localStorage`:** Session IDs live strictly in `HttpOnly; SameSite=Strict` cookies; Family Guardian capability tokens reside in session-scoped backend permissions rather than `localStorage`.

## 3. User Controls, Retention & Erasure

Authenticated users manage their own privacy data directly inside the **Privacy Control Center** (`POST /api/privacy`, `GET /api/privacy/export`, `POST /api/history/clear`, `POST /api/auth/delete`):
- Toggle persistent scan history (`saveHistory`) and configure retention window (`7`, `30`, or `90` days). Scheduled cleanup purges expired history rows, expired/revoked sessions, consumed/expired pairing invitations, old throttles, and aged audit records.
- Export personal encrypted records cleanly as JSON (`GET /api/privacy/export`).
- Clear session workspace state (`clearSession`) or permanently delete the user account and cascading Guardian/history/MFA records inside a single SQLite transaction followed by WAL truncation (`POST /api/auth/delete`).
