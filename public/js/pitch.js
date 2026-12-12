const SLIDES = [
  {
    kicker: 'SNOWCODE HACKATHON  •  TRACK #3 CYBERSECURITY & DEEPFAKES',
    title: 'KAVACH v4.0 — PRE-PAYMENT & DEEPFAKE DEFENSE',
    subtitle: 'Multilingual Scam Detection, Genuine Receipt OCR, Pretrained CPU Voice Deepfake Model & Hardened Family Shield',
    bullets: [
      'Protects elderly & first-time digital users across English, Hindi, Marathi & Hinglish.',
      'Screens UPI Collect traps, phishing URLs, Digital Arrest transcripts, payment receipts & voice clips honestly.',
      'Privacy-first local processing with explicit consent gates for optional external AI & reputation lookups.'
    ],
    highlight: 'HONEST SECURITY DESIGN: Never fabricates authenticity probabilities or guarantees safety on unverified inputs.'
  },
  {
    kicker: '01 / THE PROBLEM',
    title: 'WHY BASIC CHECKERS FAIL REAL VICTIMS',
    subtitle: 'Digital Arrest, UPI Collect Traps, Courier/Student Scams & Tampered Screenshots',
    bullets: [
      'Victims panic mid-call or scan QR codes believing they will RECEIVE money after entering their UPI PIN.',
      'Scammers show fake payment screenshots with forged status, future dates, or synthetic 12-digit UTRs.',
      'Black-box AI wrappers leak sensitive phone numbers/OTPs to external APIs without redaction or consent.'
    ],
    highlight: 'CORE SHIFT: Screen risks pre-payment locally, redact PII, and escalate transparently to Family Guardians.'
  },
  {
    kicker: '02 / FOUR-LAYER DEFENSE',
    title: 'MULTIMODAL THREAT SCREENING PIPELINE',
    subtitle: 'Offline NLP, NPCI URI Parsing, Receipt OCR Consistency & CPU Audio Deepfake Inference',
    bullets: [
      'Layer 1 — Multilingual NLP + URL Structure: Detects 10+ scam vectors without ever fetching submitted links.',
      'Layer 2 — UPI Pre-Payment Guard: Strict URI validation, Collect/Cashback trap detection, and Demo Safety Countdown.',
      'Layer 3 — Screenshot OCR & Consistency: Orientation/blur assessment + Tesseract/WinRT extraction of UTR, amount, date & status.',
      'Layer 4 — CPU Voice Deepfake Model: Optional MIT-licensed Wav2Vec2 ONNX classifier with strict quality gating & inconclusive states.'
    ],
    highlight: 'TARGET: Practical, Windows-compatible protection usable without paid API keys.'
  },
  {
    kicker: '03 / SECURITY & PRIVACY ARCHITECTURE',
    title: 'BUILT TO WITHSTAND CYBERSECURITY REVIEW',
    subtitle: 'SQLite AEAD Field Encryption, Digest-Only Sessions, Centralized CSRF & Audit Telemetry',
    bullets: [
      'SQLite (node:sqlite): AES-256-GCM field encryption, SHA-256 token/code digests, idle + absolute session TTLs, and active-session revocation.',
      'HTTP Hardening: Strict script-src CSP, SameSite=Strict HttpOnly cookies, synchronizer CSRF tokens, bounded rate limits & safe DOM rendering.',
      'Privacy Control Center: Local-only default; explicit consent + PII redaction before Gemini or Safe Browsing queries.'
    ],
    highlight: 'INCIDENT RESPONSE: Generates downloadable JSON & printable PDF 1930 preparation dossiers.'
  },
  {
    kicker: '04 / SYSTEM STACK',
    title: 'MODULAR ZERO-BLOAT ARCHITECTURE',
    subtitle: 'Node.js 22+ REST API + SQLite Store + Electric Yellow & Black Cyber HUD',
    bullets: [
      'Frontend HUD (public/): Electric Yellow #FFE100 + Black 3D Acrylic Shield, 12-card 3D Threat Ring, live system status indicators.',
      'Security Engines (engine/): scamAnalyzer, urlInspector, upiGuard, ocrInspector, audioDeepfakeModel, deepfakeInspector, fraudGym, pdfReport.',
      'Persistence (db/) & Hardening (security/): AES-256-GCM AEAD, proxy validation, bounded rate limits & structured audit logs.',
      'Verified Quality: Full security regression, unit, migration, and headless browser E2E verification.'
    ],
    highlight: 'PRODUCTION PATH: Integrates cleanly as a pre-payment SDK for UPI apps and telecom screening.'
  },
  {
    kicker: '05 / LIVE STAGE DEMO',
    title: '3-MINUTE WALKTHROUGH',
    subtitle: 'Every control runs locally with real engines and clear demo boundaries',
    bullets: [
      '0:00–0:50  Unified Engine + 44+ Threat Examples: Screen Digital Arrest, Courier, Student & Legit alerts; inspect SSE Guardian alert.',
      '0:50–1:40  UPI Guard: Test Amazon ₹4,999 Collect trap + Demo Safety Countdown & Consent-Paired Guardian Console.',
      '1:40–2:20  Flagship Receipt OCR & Audio Deepfake: Preview screenshot, blur check, OCR fields & honest model/inconclusive output.',
      '2:20–3:00  Privacy Control Center, Redacted History, 8-Scenario Fraud Gym & 1-Click PDF 1930 Dossier.'
    ],
    highlight: 'TRANSPARENCY: Clear labels distinguish illustrative demo records & demo holds from live banking controls.'
  },
  {
    kicker: '06 / TEAM SPLIT & MAINTAINABILITY',
    title: 'CLEAR OWNERSHIP ACROSS ALL 4 TEAMMATES',
    subtitle: 'Clean separation of UI, engines, security/SQLite backend, and QA/demo',
    bullets: [
      'Member 1 — Frontend & Cyber HUD: 3D hardware shield, Receipt canvas preprocessing, Privacy Center & safe DOM Guardian UI.',
      'Member 2 — AI, OCR & NLP Engines: Multilingual rules, Tesseract/WinRT OCR pipeline & Wav2Vec2 ONNX classifier.',
      'Member 3 — Backend AppSec & SQLite: Node server, CSRF/CSP/AEAD/rate limits, SQLite schema migrations & security regression tests.',
      'Member 4 — Pitch, Fraud Gym & QA: 44+ synthetic threat dataset, 8 Fraud Gym scenarios, PDF dossier & stage demo.'
    ],
    highlight: 'READY TO SUBMIT: Interactive web deck (/pitch.html) + pure-Node .pptx builder included.'
  },
  {
    kicker: '07 / IMPACT & ROADMAP',
    title: 'PROTECTING INDIA’S NEXT 500M DIGITAL USERS',
    subtitle: 'Offline-first core + B2C family shield + B2B FinTech SDK path',
    bullets: [
      'Offline-First Core: Runs without external API keys on any Windows/Linux/macOS laptop.',
      'Optional Enhancements: User-consented Gemini explanations, Safe Browsing v4 lookup & cached Wav2Vec2 CPU weights.',
      'Next Milestones: Multilingual Hindi/Marathi fine-tuned voice anti-spoofing dataset & native Android accessibility service.'
    ],
    highlight: 'KAVACH v4.0 — Genuine Cybersecurity Defense Before Money Leaves.'
  }
];

let idx = 0;
const stage = document.getElementById('slide-stage');
const dots = document.getElementById('progress-dots');
const counter = document.getElementById('slide-counter');

function render() {
  const s = SLIDES[idx];
  stage.replaceChildren();

  const topWrap = document.createElement('div');
  const kicker = document.createElement('div');
  kicker.className = 'section-kicker';
  kicker.textContent = s.kicker;

  const title = document.createElement('h1');
  title.className = 'slide-title';
  title.textContent = s.title;

  const sub = document.createElement('p');
  sub.className = 'slide-sub';
  sub.textContent = s.subtitle;

  const ul = document.createElement('ul');
  ul.className = 'slide-bullets';
  for (const b of s.bullets) {
    const li = document.createElement('li');
    li.textContent = `▸ ${b}`;
    ul.appendChild(li);
  }

  topWrap.append(kicker, title, sub, ul);

  const highlight = document.createElement('div');
  highlight.className = 'slide-highlight';
  highlight.textContent = s.highlight;

  stage.append(topWrap, highlight);
  counter.textContent = `${idx + 1} / ${SLIDES.length}`;

  dots.replaceChildren();
  SLIDES.forEach((_, i) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = `progress-dot ${i === idx ? 'active' : ''}`;
    btn.dataset.slide = String(i);
    btn.setAttribute('aria-label', `Slide ${i + 1}`);
    btn.addEventListener('click', () => {
      idx = i;
      render();
    });
    dots.appendChild(btn);
  });
}

document.getElementById('btn-prev').addEventListener('click', () => {
  idx = (idx - 1 + SLIDES.length) % SLIDES.length;
  render();
});
document.getElementById('btn-next').addEventListener('click', () => {
  idx = (idx + 1) % SLIDES.length;
  render();
});
document.getElementById('btn-print').addEventListener('click', () => window.print());

document.addEventListener('keydown', (e) => {
  const tag = e.target?.tagName;
  if (e.key === ' ' && (tag === 'BUTTON' || tag === 'A')) return;
  if (e.key === 'ArrowRight' || e.key === ' ') {
    e.preventDefault();
    idx = (idx + 1) % SLIDES.length;
    render();
  } else if (e.key === 'ArrowLeft') {
    e.preventDefault();
    idx = (idx - 1 + SLIDES.length) % SLIDES.length;
    render();
  }
});

render();
