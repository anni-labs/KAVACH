# KAVACH v2.0 — SnowCode Hackathon Presentation Outline

> **Track:** Cybersecurity & Deepfakes — Detect scams, phishing, fake media and UPI/online fraud before users get hurt.  
> **Tagline:** *"Stop the scam before money leaves — local-first fraud, UPI, receipt & voice screening."*

---

## Slide 1: Title Slide
- **Title:** **KAVACH Shield v2.0**
- **Subtitle:** Privacy-First Pre-Payment UPI Guard, Multilingual Scam Screening, Receipt OCR Inspection & CPU Voice Deepfake Analysis
- **Honest Scope:** Local heuristic + pretrained CPU model prototype; no bank/NPCI production hooks or fabricated claims.

## Slide 2: Why Basic Checkers Fail Real Victims
- Scammers exploit panic during **Digital Arrest** calls, flip mental models via **UPI Collect / Cashback traps**, and show forged payment screenshots or synthetic relatives' voice urgency.
- Black-box cloud wrappers leak victim OTPs, phone numbers, and bank references externally without user consent.

## Slide 3: Four-Layer Defense Pipeline
1. **Multilingual Threat & Phishing Guard (`scamAnalyzer.js`, `urlInspector.js`):** Screens English, Hindi, Marathi & Hinglish text plus structural URL anomalies without visiting malicious links. Opt-in redacted Gemini context check.
2. **UPI Pre-Payment Guard (`upiGuard.js`):** Strict NPCI URI checks, Collect/refund PIN warnings, handle/brand mismatch detection, and local safety countdown.
3. **Flagship Screenshot Inspection (`ocrInspector.js`, `deepfakeInspector.js`):** Client EXIF/rotation/blur/contrast preprocessing, local Tesseract/WinRT OCR extraction (UTR, amount, date, status, payee), manual review, and consistency checks — clearly reminding merchants only bank passbooks confirm settlement.
4. **CPU Audio Deepfake & Quality Shield (`audioDeepfakeModel.js`):** MIT-licensed `ai8shiro/deepfake-audio-wav2vec2-ONNX` (`q4`) CPU model separated from transcript coercion scoring, returning `INCONCLUSIVE` on poor audio or unavailable weights.

## Slide 4: Security, Privacy & Persistence
- **Privacy Control Center (`db/privacy.js`):** Opt-in external checks, automatic PII redaction before telemetry/external calls, one-click history/session wipe.
- **Hardened Server & SQLite (`server.js`, `db/sqliteStore.js`):** Strict CSP, SameSite cookies, CSRF Origin checks, rate limiting, prototype-pollution protection, isolated sessions, Radar moderation, and consent-paired SSE Family Guardian alerts.

## Slide 5: 3-Minute Live Walkthrough
1. **Unified Engine + 44+ Threat Examples:** Run Digital Arrest, Student, Courier, and Legitimate Bank alerts across EN/HI/MR; watch live SSE Guardian console update.
2. **UPI Pre-Payment Guard:** Inspect Cashback Collect QR trap, verify flags, trigger safety countdown, and toggle consent-paired Demo Hold.
3. **Screenshot OCR & Voice Audit:** Upload synthetic payment screenshot -> view blur variance, preview, extracted UTR/amount/status & consistency flags; inspect audio quality gating & `INCONCLUSIVE` / CPU model result.
4. **Privacy Center, Redacted History, 8-Scenario Fraud Gym & 1930 PDF:** Demonstrate PII redaction, prevention training, and downloadable PDF incident dossier.
