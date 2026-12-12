// KAVACH Interactive Client Controller

const state = {
  scanId: 0,
  audio: {},
  receipt: {},
  receiptFile: null,
  receiptRotation: 0,
  receiptPreviewUrl: null,
  completed: [],
  lang: 'en',
  lastVerdict: null,
  lastTargetIdentifier: '',
  localized: null,
  cooldownTimer: null,
  callSimTimers: [],
  recognition: null,
  gymScore: 500,
  gymScenarios: [],
  activeScenarioId: 'digital_arrest',
  examples: [],
  status: null,
  privacy: { consentExternalAi: false, consentSafeBrowsing: false, saveHistory: false },
  auth: { authenticated: false, user: null },
  guardianToken: '',
  sseSource: null
};

const HERO_I18N = {
  en: {
    badge: 'SNOWCODE • CYBERSECURITY & DEEPFAKES',
    sub: 'Screen suspicious messages, UPI requests and call transcripts in English, Hindi & Marathi. Local demo alerts; no banking integration.'
  },
  hi: {
    badge: 'स्नोकोड • साइबर सुरक्षा और डीपफेक',
    sub: 'संदिग्ध संदेश, UPI अनुरोध और कॉल के लिखित अंश की जांच करें। यह स्थानीय डेमो है, बैंकिंग सेवा नहीं।'
  },
  mr: {
    badge: 'स्नोकोड • सायबर सुरक्षा आणि डीपफेक',
    sub: 'संशयास्पद संदेश, UPI विनंत्या आणि कॉलचा मजकूर तपासा. हा स्थानिक डेमो आहे, बँकिंग सेवा नाही.'
  }
};

const MESSAGE_PRESETS = {
  digital_arrest:
    'URGENT: This is CBI Cyber Cell Mumbai. A FedEx parcel linked to your Aadhaar has seized narcotics. You are under Digital Arrest. Stay on WhatsApp video call and transfer ₹45,000 for RBI verification within 2 hours or arrest warrant will be issued. Call +91-98204-77193.',
  sbi_kyc:
    'Dear Customer, your SBI YONO account KYC expired today and will be suspended tonight! Update immediately via http://sbi-kyc-update-alert.in/verify or share OTP with our helpdesk.',
  electricity_marathi:
    'तात्काळ सूचना: आपला MSEDCL वीज पुरवठा आज रात्री 9:30 वाजता खंडित केला जाईल. बिल अपडेट करण्यासाठी AnyDesk डाउनलोड करा किंवा msedcl.billpay.help@ybl वर ₹10 भरा.',
  telegram_task:
    'Congrats! You earned ₹150 for liking YouTube videos. Complete the VIP merchant prepaid task by sending ₹5,000 to receive ₹6,800 guaranteed cashback today!',
  legit_bank:
    'HDFC Bank: INR 1,250.00 debited from A/c XX4821 for UPI merchant BigBasket. If not done by you, call official helpline. HDFC Bank NEVER asks for your OTP or UPI PIN.'
};

const UPI_PRESETS = {
  collect_trap: {
    payload: 'upi://pay?pa=refund-support99@okicici&pn=Ramesh%20Kumar%20Yadav&am=4999&tn=Amazon%20Cashback%20Refund&mode=04',
    flow: 'collect',
    reason: 'Amazon customer care told me to enter UPI PIN to receive ₹4,999 cashback refund'
  },
  electricity_vpa: {
    payload: 'upi://pay?pa=msedcl.billpay.help@ybl&pn=Vikram%20Singhania&am=1850&tn=Urgent%20Electricity%20Bill',
    flow: 'pay',
    reason: 'Officer said MSEDCL power disconnects tonight unless paid to this handle'
  },
  olx_army: {
    payload: 'upi://pay?pa=capt.suraj.army@axl&pn=Suraj%20Verma&am=12000&tn=OLX%20Sofa%20Advance%20Receive',
    flow: 'pay',
    reason: 'OLX buyer sent QR saying scan and enter PIN to receive ₹12,000 advance'
  },
  official_safe: {
    payload: 'upi://pay?pa=msedcl@sbi&pn=MSEDCL%20Mahavitaran&am=1420&mc=4900&tn=Monthly%20Electricity%20Bill',
    flow: 'pay',
    reason: 'Official Mahavitaran monthly bill payment'
  }
};

const SIMULATED_CALL_SCRIPT = [
  { delay: 400, text: '[00:01] Caller: "Hello, I am Inspector Vikram from Mumbai Cyber Crime Cell..."' },
  { delay: 2200, text: '[00:04] Caller: "Your Aadhaar is linked to an illegal FedEx parcel with narcotics in Customs."' },
  { delay: 4200, text: '[00:07] Caller: "Stay on video call—you are under Digital Arrest! Do not inform your family or we send police."' },
  { delay: 6200, text: '[00:10] Caller: "Open GPay and send ₹45,000 to RBI verification account or share your OTP now!"' }
];

// --- Utility Helpers ---
function showToast(message) {
  const el = document.getElementById('toast');
  el.textContent = message;
  el.classList.add('show');
  setTimeout(() => el.classList.remove('show'), 3200);
}

async function api(url, options = {}) {
  const mergedHeaders = { 'Content-Type': 'application/json', ...(options.headers || {}) };
  if (state.guardianToken && !mergedHeaders['X-Guardian-Token']) {
    mergedHeaders['X-Guardian-Token'] = state.guardianToken;
  }
  const res = await fetch(url, {
    signal: AbortSignal.timeout(25000),
    ...options,
    headers: mergedHeaders
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || 'Request failed');
  return data;
}

function speakText(text, langCode = state.lang) {
  if (!('speechSynthesis' in window)) {
    showToast('Speech synthesis unavailable in this browser.');
    return;
  }
  window.speechSynthesis.cancel();
  const utter = new SpeechSynthesisUtterance(text);
  utter.lang = langCode === 'hi' ? 'hi-IN' : langCode === 'mr' ? 'mr-IN' : 'en-IN';
  utter.rate = 0.96;
  window.speechSynthesis.speak(utter);
}

// --- Verdict Panel Renderer ---
function renderVerdict({
  riskScore,
  verdict,
  headline,
  advice,
  spoken,
  triggers = [],
  tokens = [],
  coolDownSeconds = 0,
  targetIdentifier = '',
  recommendedActions = [],
  aiInsight = null,
  aiMeta = null
}) {
  state.lastVerdict = { riskScore, verdict, headline, advice, spoken, triggers, tokens, recommendedActions, aiInsight, aiMeta };
  state.lastTargetIdentifier = targetIdentifier;
  if (verdict === 'CRITICAL' && window.kavach3D) {
    window.kavach3D.pulseThreat(true);
  }

  const badge = document.getElementById('verdict-badge');
  badge.className = `verdict-badge badge-${verdict === 'CRITICAL' ? 'CRITICAL' : verdict === 'SAFE' ? 'SAFE' : 'CAUTION'}`;
  badge.textContent = verdict === 'SAFE' ? 'LOW RISK' : verdict;

  document.getElementById('verdict-headline').textContent = headline;
  document.getElementById('verdict-advice').textContent = advice;
  document.getElementById('score-num').textContent = riskScore;

  const ring = document.getElementById('score-ring');
  ring.style.setProperty('--score', riskScore);
  const color = verdict === 'CRITICAL' ? '#FF4D4D' : verdict === 'SAFE' ? '#34D399' : '#FFB000';
  ring.style.background = `conic-gradient(${color} ${riskScore}%, rgba(255,255,255,0.08) 0)`;

  const tokenStrip = document.getElementById('token-strip');
  tokenStrip.innerHTML = tokens
    .slice(0, 8)
    .map((t) => `<span class="token-pill">${escapeHtml(t)}</span>`)
    .join('');

  const triggerList = document.getElementById('trigger-list');
  if (triggers.length === 0) {
    triggerList.innerHTML = `<div class="trigger-item is-safe"><div class="trigger-title">No Malicious Patterns Flagged</div><div class="trigger-detail">Still never share OTP or enter UPI PIN to receive money. Cannot guarantee safety.</div></div>`;
  } else {
    triggerList.innerHTML = triggers
      .map((tr) => {
        const cls = tr.severity === 'SAFE' ? 'is-safe' : tr.severity === 'CRITICAL' || riskScore >= 70 ? 'is-critical' : '';
        return `
          <div class="trigger-item ${cls}">
            <div class="trigger-title">${escapeHtml(tr.category || tr.title || tr.metric)}</div>
            <div class="trigger-detail">${escapeHtml(tr.reason || tr.detail || '')}</div>
          </div>`;
      })
      .join('');
  }

  const aiBox = document.getElementById('ai-insight-box');
  if (aiBox) {
    if (aiInsight && (aiInsight.summary || aiInsight.explanation || aiInsight.scamType)) {
      aiBox.style.display = 'block';
      aiBox.innerHTML = `
        <strong>AI Contextual Check (Gemini • Redacted Input):</strong>
        <div style="margin-top:4px;">${escapeHtml(aiInsight.summary || aiInsight.explanation || '')}</div>
        ${aiInsight.confidenceNote ? `<div style="font-size:0.74rem; color:var(--muted-light); margin-top:4px;">${escapeHtml(aiInsight.confidenceNote)}</div>` : ''}
      `;
    } else if (aiMeta && aiMeta.attempted && !aiMeta.used) {
      aiBox.style.display = 'block';
      aiBox.innerHTML = `<strong>AI Contextual Check:</strong> Local deterministic engine used (${escapeHtml(aiMeta.reason || 'fallback')}).`;
    } else {
      aiBox.style.display = 'none';
      aiBox.innerHTML = '';
    }
  }

  const actionsBox = document.getElementById('recommended-actions-box');
  if (actionsBox) {
    if (Array.isArray(recommendedActions) && recommendedActions.length > 0) {
      actionsBox.style.display = 'block';
      actionsBox.innerHTML = `
        <strong>Recommended Protective Actions:</strong>
        <ul>${recommendedActions.slice(0, 5).map((a) => `<li>${escapeHtml(a)}</li>`).join('')}</ul>
      `;
    } else {
      actionsBox.style.display = 'none';
      actionsBox.innerHTML = '';
    }
  }

  // Cooldown Friction Lock for UPI high-risk
  const cdSlot = document.getElementById('cooldown-slot');
  if (state.cooldownTimer) clearInterval(state.cooldownTimer);
  if (coolDownSeconds > 0) {
    let rem = coolDownSeconds;
    const renderCd = () => {
      cdSlot.innerHTML = `
        <div class="cooldown-banner">
          <div>
            <strong style="font-size:0.84rem; color:#B91C1C;">DEMO SAFETY COUNTDOWN</strong>
            <div style="font-size:0.78rem; color:#7F1D1D; font-weight:500;">Wait ${rem}s to verify independently. No bank payment is blocked.</div>
          </div>
          <span style="font-family:var(--font-mono); font-size:1.15rem; font-weight:800; color:#B91C1C;">${rem}s</span>
        </div>`;
    };
    renderCd();
    state.cooldownTimer = setInterval(() => {
      rem -= 1;
      if (rem <= 0) {
        clearInterval(state.cooldownTimer);
        cdSlot.innerHTML = '';
      } else {
        renderCd();
      }
    }, 1000);
  } else {
    cdSlot.innerHTML = '';
  }
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// --- Tab 1: Message Analysis ---
async function runMessageAnalysis(textOverride, source = 'Scam Verdict Engine', autoAlert = true) {
  const input = document.getElementById('msg-input');
  const text = textOverride !== undefined ? textOverride : input.value;
  if (textOverride !== undefined) input.value = textOverride;
  if (!text.trim()) {
    showToast('Please paste a message or select a preset first.');
    return;
  }

  const scanId = ++state.scanId;
  const res = await api('/api/analyze', {
    method: 'POST',
    body: JSON.stringify({ text, source, autoAlert })
  });

  if (scanId !== state.scanId) return;
  state.localized = res.localized;
  const loc = res.localized[state.lang] || res.localized.en;
  renderVerdict({
    riskScore: res.riskScore,
    verdict: res.verdict,
    headline: loc.headline,
    advice: loc.advice,
    spoken: loc.spoken,
    triggers: res.triggers,
    tokens: res.highlightedTokens,
    recommendedActions: res.recommendedActions || [],
    aiInsight: res.aiInsight || null,
    aiMeta: res.aiMeta || null,
    targetIdentifier: res.entities.upis[0] || res.entities.phones[0] || res.entities.urls[0] || ''
  });

  if (state.privacy.saveHistory) loadHistory().catch(() => {});

  if (res.guardianUpdate) {
    await refreshGuardianState();
    showToast('High-risk signal: local guardian demo updated.');
  }
}

async function runUnifiedScan() {
  const raw = document.getElementById('msg-input').value.trim();
  if (!raw) {
    showToast('Enter text, a URL, or a upi:// link first.');
    return;
  }
  const compact = raw.replace(/\s+/g, '');
  if (/^upi:\/\/pay/i.test(compact) || /^[a-z0-9._-]{2,}@[a-z]{2,}$/i.test(compact)) {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b.dataset.tab === 'tab-upi'));
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-upi'));
    document.getElementById('upi-payload-input').value = compact;
    document.getElementById('upi-reason-input').value = '';
    showToast('Detected UPI payload — routed to UPI Pre-Payment Guard.');
    await runUpiGuard();
    return;
  }
  await runMessageAnalysis(raw);
}

// --- Tab 2: Live Scam Call Shield ---
function stopCallStream() {
  state.scanId++;
  state.callSimTimers.forEach((id) => clearTimeout(id));
  state.callSimTimers = [];
  if (state.recognition) {
    try { state.recognition.stop(); } catch {}
    state.recognition = null;
  }
  document.getElementById('call-waveform').classList.remove('active');
  document.getElementById('call-status-label').textContent = 'STREAM STOPPED';
  if ('speechSynthesis' in window) window.speechSynthesis.cancel();
}

function startSimulatedCall() {
  stopCallStream();
  const transcriptEl = document.getElementById('call-transcript');
  const waveform = document.getElementById('call-waveform');
  const statusEl = document.getElementById('call-status-label');

  transcriptEl.textContent = '';
  waveform.classList.add('active');
  statusEl.textContent = 'PLAYING SIMULATED CALL...';

  let accumulated = '';
  SIMULATED_CALL_SCRIPT.forEach((line, idx) => {
    const timer = setTimeout(async () => {
      const scanId = ++state.scanId;
      accumulated += (accumulated ? '\n' : '') + line.text;
      transcriptEl.textContent = accumulated;
      transcriptEl.scrollTop = transcriptEl.scrollHeight;

      if (idx === 2 || idx === SIMULATED_CALL_SCRIPT.length - 1) {
        const res = await api('/api/analyze', {
          method: 'POST',
          body: JSON.stringify({ text: accumulated, source: 'Simulated call' })
        });
        if (scanId !== state.scanId) return;
        state.localized = res.localized;
        const loc = res.localized[state.lang] || res.localized.en;
        renderVerdict({
          riskScore: res.riskScore,
          verdict: res.verdict,
          headline: loc.headline,
          advice: loc.advice,
          spoken: loc.spoken,
          triggers: res.triggers,
          tokens: res.highlightedTokens,
          targetIdentifier: ''
        });

        if (idx === SIMULATED_CALL_SCRIPT.length - 1) {
          waveform.classList.remove('active');
          statusEl.textContent = 'SIMULATED CALL FINISHED — REVIEW THE WARNING';
          await refreshGuardianState();
          speakText(loc.spoken, state.lang);
          showToast('Demo call risk warning displayed!');
        }
      }
    }, line.delay);
    state.callSimTimers.push(timer);
  });
}

function startLiveMicShield() {
  const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SpeechRec) {
    showToast('Live browser microphone transcription unsupported. Use the separate demo button.');
    return;
  }
  if (!confirm('Microphone transcription may be processed by your browser provider. Do not speak passwords, OTPs or other sensitive information. Continue?')) return;
  stopCallStream();
  const recognition = new SpeechRec();
  recognition.continuous = true;
  recognition.interimResults = false;
  recognition.lang = state.lang === 'hi' ? 'hi-IN' : state.lang === 'mr' ? 'mr-IN' : 'en-IN';

  const transcriptEl = document.getElementById('call-transcript');
  const waveform = document.getElementById('call-waveform');
  document.getElementById('call-status-label').textContent = 'LISTENING LIVE VIA MICROPHONE...';
  waveform.classList.add('active');

  recognition.onresult = async (event) => {
    const scanId = ++state.scanId;
    const fullText = Array.from(event.results)
      .map((r) => r[0].transcript)
      .join(' ');
    transcriptEl.textContent = fullText;
    const res = await api('/api/analyze', {
      method: 'POST',
      body: JSON.stringify({ text: fullText, source: 'Live Mic Shield' })
    });
    if (scanId !== state.scanId || state.recognition !== recognition) return;
    state.localized = res.localized;
    const loc = res.localized[state.lang] || res.localized.en;
    if (res.guardianUpdate) await refreshGuardianState();
    if (res.verdict === 'CRITICAL') { recognition.stop(); speakText(loc.spoken); }
    renderVerdict({
      riskScore: res.riskScore,
      verdict: res.verdict,
      headline: loc.headline,
      advice: loc.advice,
      spoken: loc.spoken,
      triggers: res.triggers,
      tokens: res.highlightedTokens
    });
  };

  recognition.onerror = () => {
    waveform.classList.remove('active');
    document.getElementById('call-status-label').textContent = 'MIC PERMISSION DENIED OR UNAVAILABLE';
  };

  recognition.onend = () => { if(state.recognition === recognition) { state.recognition=null; waveform.classList.remove('active'); document.getElementById('call-status-label').textContent='STREAM STOPPED'; } };
  state.recognition = recognition;
  recognition.start();
}

// --- Tab 3: UPI Pre-Payment Guard ---
async function runUpiGuard() {
  const payload = document.getElementById('upi-payload-input').value.trim();
  const flowType = document.getElementById('upi-flow-select').value;
  const claimedReason = document.getElementById('upi-reason-input').value.trim();

  if (!payload) {
    showToast('Enter a UPI ID or pick a QR preset first.');
    return;
  }

  const scanId = ++state.scanId;
  const res = await api('/api/upi-check', {
    method: 'POST',
    body: JSON.stringify({ payload, flowType, claimedReason })
  });

  if (scanId !== state.scanId) return;
  state.localized = null;
  const parsedBox = document.getElementById('upi-parsed-box');
  parsedBox.style.display = 'block';
  parsedBox.innerHTML = `
    <div style="font-family:var(--font-mono); font-size:0.76rem; color:var(--amber-soft); margin-bottom:6px;">PARSED NPCI PAYLOAD</div>
    <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; font-size:0.82rem;">
      <div><span style="color:var(--text-muted);">UPI Handle:</span> <code>${escapeHtml(res.parsed.vpa)}</code></div>
      <div><span style="color:var(--text-muted);">Name in payload:</span> <strong>${escapeHtml(res.parsed.payeeName)}</strong></div>
      <div><span style="color:var(--text-muted);">Flow:</span> <strong style="color:${res.parsed.flow.includes('COLLECT') ? '#FF8585' : 'var(--amber-soft)'};">${escapeHtml(res.parsed.flow)}</strong></div>
      <div><span style="color:var(--text-muted);">Amount / 24h Reports:</span> ₹${res.parsed.amount || '0'} • <strong>${res.communityReports24h} reports</strong></div>
    </div>
  `;

  const headline =
    res.verdict === 'CRITICAL'
      ? `HIGH-RISK PAYMENT WARNING (${res.riskScore}/100) — High-Risk UPI Trap`
      : res.verdict === 'CAUTION'
      ? `VERIFY PAYEE (${res.riskScore}/100) — Unverified Handle`
      : `${res.verdict === 'INVALID' ? 'INVALID INPUT' : 'PAYEE NOT VERIFIED'}`;

  const advice =
    res.verdict === 'CRITICAL'
      ? 'STOP and independently verify the payee. Never enter a PIN to receive money.'
      : res.flags[0]?.detail || 'Proceed only if you initiated this payment yourself.';

  renderVerdict({
    riskScore: res.riskScore,
    verdict: res.verdict,
    headline,
    advice,
    spoken: advice,
    triggers: res.flags,
    recommendedActions: res.recommendedActions || [
      'Never enter your UPI PIN to receive money or refunds.',
      'Cross-verify merchant handles against official bank portals.'
    ],
    tokens: [res.parsed.vpa, res.parsed.flow],
    coolDownSeconds: res.coolDownSeconds,
    targetIdentifier: res.parsed.vpa
  });

  if (state.privacy.saveHistory) loadHistory().catch(() => {});

  if (res.guardianUpdate) {
    await refreshGuardianState();
    showToast('High-risk payment: local guardian demo updated.');
  }
}

// --- Tab 4: Deepfake & Receipt Audit ---
async function runVoiceDeepfakeScan() {
  const scanId = ++state.scanId;
  const transcript = document.getElementById('df-transcript').value;
  const hasPcm = Array.isArray(state.audio?.pcm16k) && state.audio.pcm16k.length > 0;
  const endpoint = hasPcm ? '/api/deepfake/audio-classify' : '/api/deepfake/inspect';
  const payload = hasPcm
    ? { transcript, ...state.audio }
    : { mode: 'voice-deepfake', transcript, ...state.audio };

  const res = await api(endpoint, { method: 'POST', body: JSON.stringify(payload) });
  if (scanId !== state.scanId) return;
  state.localized = null;
  const probText = typeof res.syntheticProbability === 'number'
    ? `Audio synthetic score: ${res.syntheticProbability}% (${res.modelUsed || 'local'})`
    : 'Audio authenticity: INCONCLUSIVE';
  const verdictLabel = res.riskScore >= 70 || (typeof res.syntheticProbability === 'number' && res.syntheticProbability >= 65) ? 'CRITICAL' : 'CAUTION';

  renderVerdict({
    riskScore: res.riskScore,
    verdict: verdictLabel,
    headline: res.verdict,
    advice: res.modelResult?.reason
      ? `${probText}. Quality note: ${res.modelResult.reason}. Always call back on a saved trusted number.`
      : 'Score screens transcript coercion & measured audio metrics. Call back on a known number.',
    spoken: 'Voice caution issued. Verify the caller on their saved trusted number before paying.',
    triggers: (res.flags || []).map((f) => ({ category: `${f.metric}: ${f.value}`, reason: f.detail })),
    recommendedActions: [
      'Hang up cleanly and call the person back using your saved contact.',
      'Ask a personal verification question not visible on social media.',
      'Never transfer money under urgency or secrecy demands.'
    ],
    tokens: [probText, `Transcript risk: ${res.transcriptRiskScore ?? res.riskScore}/100`]
  });
  if (state.privacy.saveHistory) loadHistory().catch(() => {});
}

async function runReceiptAudit() {
  const scanId = ++state.scanId;
  const utr = document.getElementById('df-utr').value.trim();
  const metadataEditor = document.getElementById('df-editor').value.trim();
  const claimedAmountRaw = document.getElementById('df-amount')?.value.trim();
  const claimedAmount = claimedAmountRaw ? Number(claimedAmountRaw) : state.receipt?.claimedAmount ?? null;
  const timestampText = document.getElementById('df-timestamp')?.value.trim() || state.receipt?.timestampText || '';
  const paymentStatus = document.getElementById('df-status')?.value || state.receipt?.paymentStatus || '';
  const payeeVpaOrName = document.getElementById('df-payee')?.value.trim() || '';

  const res = await api('/api/deepfake/inspect', {
    method: 'POST',
    body: JSON.stringify({
      mode: 'receipt-tamper',
      ...state.receipt,
      utr,
      metadataEditor,
      claimedAmount: Number.isFinite(claimedAmount) ? claimedAmount : null,
      timestampText,
      paymentStatus,
      payeeVpa: payeeVpaOrName.includes('@') ? payeeVpaOrName : state.receipt?.payeeVpa || '',
      payeeName: !payeeVpaOrName.includes('@') && payeeVpaOrName ? payeeVpaOrName : state.receipt?.payeeName || ''
    })
  });
  if (scanId !== state.scanId) return;
  state.localized = null;
  renderVerdict({
    riskScore: res.riskScore,
    verdict: res.riskScore >= 70 ? 'CRITICAL' : 'CAUTION',
    headline: res.verdict,
    advice: 'Never release goods or mark an order paid from a screenshot alone. Confirm actual credit directly inside your own bank or merchant app.',
    spoken: 'Payment not verified. Confirm directly in your own bank app before releasing goods.',
    triggers: (res.flags || []).map((f) => ({ category: `${f.metric}: ${f.value}`, reason: f.detail })),
    recommendedActions: [
      'Open your own bank passbook or merchant settlement dashboard directly.',
      'Match the exact 12-digit UTR, amount, and settled status before handing over goods.',
      'Treat APK/editor strings or Failed/Pending status as non-settlement.'
    ],
    tokens: [`UTR: ${res.utr}`, claimedAmount ? `₹${claimedAmount}` : 'Amount manual']
  });
  if (state.privacy.saveHistory) loadHistory().catch(() => {});
}

// --- Community Scam Radar ---
async function refreshRadar(type = 'all', q = '') {
  const data = await api(`/api/radar?type=${encodeURIComponent(type)}&q=${encodeURIComponent(q)}`);
  const grid = document.getElementById('radar-grid');

  grid.innerHTML = data.records
    .map((r) => {
      const statusTag = r.demo
        ? 'DEMO SAMPLE'
        : r.moderationStatus === 'reviewed'
        ? 'REVIEWED REPORT'
        : r.moderationStatus === 'flagged'
        ? 'FLAGGED REPORT'
        : 'LOCAL UNVERIFIED';
      const modControls = !r.demo
        ? `<div style="display:flex; gap:6px; margin-top:8px;">
            <button type="button" class="pill-btn pill-btn-dark-ghost pill-btn-sm radar-mod-btn" data-id="${escapeHtml(r.id)}" data-action="approve">Review</button>
            <button type="button" class="pill-btn pill-btn-dark-ghost pill-btn-sm radar-mod-btn" data-id="${escapeHtml(r.id)}" data-action="hide">Hide</button>
           </div>`
        : '';
      return `
      <div class="glass-card radar-card">
        <div>
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:8px;">
            <span class="verdict-badge ${r.demo ? 'badge-CAUTION' : 'badge-CRITICAL'}">${escapeHtml(r.type.toUpperCase())} • ${statusTag}</span>
            <span style="font-family:var(--font-mono); font-size:0.74rem; color:var(--amber-soft);">${r.reports24h} ${r.demo ? 'sample reports' : 'local report'}</span>
          </div>
          <div class="radar-id">${escapeHtml(r.identifier)}</div>
          <div style="font-size:0.84rem; font-weight:600; margin:6px 0 4px;">${escapeHtml(r.category)}</div>
          <div style="font-size:0.78rem; color:var(--text-muted);">${escapeHtml(r.summary)}</div>
        </div>
        <div>
          <div class="radar-stat-row">
            <span>Claims: <strong style="color:#fff;">${escapeHtml(r.claimedEntity)}</strong></span>
            <span>${escapeHtml(r.city)} • ${r.lastReported ? new Date(r.lastReported).toLocaleDateString() : 'demo'}</span>
          </div>
          ${modControls}
        </div>
      </div>`;
    })
    .join('') || '<p>No matching demo records.</p>';

  grid.querySelectorAll('.radar-mod-btn').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await api('/api/radar/moderate', {
        method: 'POST',
        body: JSON.stringify({ id: btn.dataset.id, action: btn.dataset.action })
      });
      await refreshRadar(type, q);
      showToast(`Report ${btn.dataset.action}d.`);
    });
  });
}

// --- Family Guardian Console ---
async function refreshGuardianState() {
  const data = await api('/api/guardian/state');
  const frozen = Boolean(data.protectedUser?.paymentFreezeActive);

  document.getElementById('elder-freeze-banner').style.display = frozen ? 'block' : 'none';
  document.getElementById('elder-shield-status').textContent = frozen
    ? 'DEMO HOLD — No bank payment blocked'
    : 'Demo ready — inspect a message or payment QR';

  const pairCodeEl = document.getElementById('elder-pair-code');
  const pairStatusEl = document.getElementById('guardian-pair-status');
  const revokeBtn = document.getElementById('btn-revoke-pair');
  const newCodeBtn = document.getElementById('btn-new-pair-code');
  const threshSlider = document.getElementById('guardian-threshold-slider');
  const threshVal = document.getElementById('guardian-threshold-val');

  if (!data.authenticated) {
    if (pairCodeEl) pairCodeEl.textContent = 'SIGN IN REQUIRED';
    if (pairStatusEl) pairStatusEl.textContent = 'Guest mode: local demo hold active — sign in for real pairing';
    if (newCodeBtn) newCodeBtn.style.display = 'none';
    if (revokeBtn) revokeBtn.style.display = 'none';
    if (threshSlider) threshSlider.disabled = true;
    const joinBtn = document.getElementById('btn-join-pair');
    if (joinBtn) joinBtn.disabled = false;
  } else if (data.role === 'guardian') {
    if (pairCodeEl) pairCodeEl.textContent = 'LINKED DEVICE';
    if (pairStatusEl) pairStatusEl.textContent = `Connected to ${data.protectedUser?.name || 'Protected Device'} via SSE`;
    if (newCodeBtn) newCodeBtn.style.display = 'none';
    if (revokeBtn) revokeBtn.style.display = 'inline-flex';
    if (threshSlider) threshSlider.disabled = true;
  } else {
    if (newCodeBtn) newCodeBtn.style.display = 'inline-flex';
    if (threshSlider) threshSlider.disabled = false;
    if (pairCodeEl) pairCodeEl.textContent = data.guardian?.pairCode || '------';
    if (revokeBtn) revokeBtn.style.display = data.guardian?.paired ? 'inline-flex' : 'none';
    if (pairStatusEl) {
      if (data.guardian?.paired) {
        pairStatusEl.textContent = `Paired with ${data.guardian.guardianName || data.guardian.name || 'Guardian'} (${data.guardian.activeLinksCount || 1} active)`;
      } else if (data.guardian?.pairCodeExpired) {
        pairStatusEl.textContent = 'Invitation expired — click New Pair Code';
      } else {
        pairStatusEl.textContent = 'Invitation active (10 min expiry)';
      }
    }
  }
  if (threshSlider && data.guardian?.autoFreezeThreshold != null) {
    threshSlider.value = String(data.guardian.autoFreezeThreshold);
    if (threshVal) threshVal.textContent = String(data.guardian.autoFreezeThreshold);
  }

  const toggleBtn = document.getElementById('btn-toggle-freeze');
  toggleBtn.textContent = frozen ? 'Release Demo Hold' : 'Activate Demo Hold';
  toggleBtn.dataset.frozen = frozen ? '1' : '0';

  const feed = document.getElementById('guardian-alert-feed');
  feed.innerHTML = (data.alerts || [])
    .map(
      (a) => `
      <div class="alert-feed-item">
        <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
          <strong style="font-size:0.82rem; color:#FF9E9E;">${escapeHtml(a.source)} • Risk ${a.riskScore}</strong>
          <span style="font-family:var(--font-mono); font-size:0.68rem; color:var(--text-muted);">${new Date(a.timestamp).toLocaleTimeString()}</span>
        </div>
        <div style="font-family:var(--font-mono); font-size:0.75rem; color:var(--amber-soft); margin-bottom:4px;">${escapeHtml(a.target)}</div>
        <div style="font-size:0.78rem; color:var(--text-muted);">${escapeHtml(a.reason)}</div>
        <div style="font-size:0.72rem; color:var(--safe); margin-top:4px;">Action: ${escapeHtml(a.actionTaken)}</div>
      </div>`
    )
    .join('');
}

// --- Fraud Gym ---
async function initFraudGym() {
  const data = await api('/api/gym/scenarios');
  state.gymScenarios = data.scenarios;
  state.gymScore=data.score; state.completed=data.completed;
  document.getElementById('gym-score-val').textContent=`${data.score} / 1000 XP`;
  const badge=document.getElementById('gym-rank-badge');badge.textContent=data.score>=750?'Cyber Sentinel':data.score>=500?'Scam Aware':'Needs Shielding';badge.className='verdict-badge '+(data.score>=750?'badge-SAFE':data.score>=500?'badge-CAUTION':'badge-CRITICAL');
  renderGymList();
  selectGymScenario(state.gymScenarios[0].id);
}

function renderGymList() {
  const listEl = document.getElementById('gym-scenario-list');
  listEl.innerHTML = state.gymScenarios
    .map(
      (s) => `
      <button type="button" class="gym-scenario-btn ${s.id === state.activeScenarioId ? 'active' : ''}" data-gym-id="${s.id}">
        <div style="font-weight:600; font-size:0.88rem; margin-bottom:3px;">${escapeHtml(s.title)}</div>
        <div style="font-size:0.75rem; color:var(--text-muted);">${escapeHtml(s.tactic)} • ${escapeHtml(s.difficulty)}</div>
      </button>`
    )
    .join('');

  listEl.querySelectorAll('.gym-scenario-btn').forEach((btn) => {
    btn.addEventListener('click', () => selectGymScenario(btn.dataset.gymId));
  });
}

function selectGymScenario(scenarioId) {
  state.activeScenarioId = scenarioId;
  renderGymList();
  const s = state.gymScenarios.find((x) => x.id === scenarioId);
  if (!s) return;

  document.getElementById('gym-active-title').textContent = s.title;
  document.getElementById('gym-active-tactic').textContent = s.tactic;

  document.getElementById('gym-chat-log').innerHTML = `
    <div class="chat-bubble bubble-scammer">
      <div style="font-family:var(--font-mono); font-size:0.68rem; color:#FF9E9E; margin-bottom:4px;">INCOMING SCAMMER</div>
      ${escapeHtml(s.openingMessage)}
    </div>
  `;

  const optsEl = document.getElementById('gym-options-box');
  optsEl.innerHTML = s.turns[0].options
    .map(
      (opt) => `<button type="button" class="gym-option-btn" data-opt-id="${opt.id}">▸ ${escapeHtml(opt.label)}</button>`
    )
    .join('');

  optsEl.querySelectorAll('.gym-option-btn').forEach((btn) => {
    btn.addEventListener('click', () => submitGymChoice(scenarioId, btn.dataset.optId));
  });
}

async function submitGymChoice(scenarioId, optionId) {
  const res = await api('/api/gym/evaluate', {
    method: 'POST',
    body: JSON.stringify({ scenarioId, optionId, currentScore: state.gymScore })
  });

  state.gymScore = res.immunityScore;
  document.getElementById('gym-score-val').textContent = `${res.immunityScore} / 1000 XP`;
  const badge = document.getElementById('gym-rank-badge');
  badge.textContent = res.rank;
  badge.className = `verdict-badge ${res.immunityScore >= 750 ? 'badge-SAFE' : res.immunityScore >= 500 ? 'badge-CAUTION' : 'badge-CRITICAL'}`;

  const log = document.getElementById('gym-chat-log');
  log.innerHTML += `
    <div class="chat-bubble bubble-coach">
      <div style="font-family:var(--font-mono); font-size:0.7rem; color:var(--amber-soft); margin-bottom:4px;">
        KAVACH COACH (${res.delta >= 0 ? `+${res.delta}` : res.delta} XP) • ${escapeHtml(res.tacticExposed)}
      </div>
      <div>${escapeHtml(res.feedback)}</div>
      <div style="margin-top:8px; font-size:0.82rem; color:var(--text-muted);">${escapeHtml(res.scammerReply)}</div>
    </div>
  `;
}

// --- Modals (1930 & Pitch Deck) ---
function openModal(id) {
  document.getElementById(id).classList.add('open');
}
function closeModal(id) {
  document.getElementById(id).classList.remove('open');
}

async function download1930Pdf(includeRawIdentifiers = false) {
  const res = await fetch('/api/incident-1930/pdf', {
    method: 'POST',
    signal: AbortSignal.timeout(20000),
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      category: state.lastVerdict?.headline || 'Not supplied',
      riskScore: state.lastVerdict?.riskScore ?? null,
      identifiers: state.lastTargetIdentifier ? [state.lastTargetIdentifier] : [],
      summary: state.lastVerdict?.advice || 'No evidence supplied.',
      includeRawIdentifiers
    })
  });
  if (!res.ok) throw new Error('Could not generate 1930 PDF report.');
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `KAVACH-1930-Report-${Date.now()}.pdf`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
  showToast(includeRawIdentifiers ? 'Unredacted 1930 PDF downloaded.' : 'Redacted 1930 PDF downloaded.');
}

async function open1930Modal() {
  const packet = await api('/api/incident-1930', {
    method: 'POST',
    body: JSON.stringify({
      category: state.lastVerdict?.headline || 'Not supplied',
      riskScore: state.lastVerdict?.riskScore ?? null,
      identifiers: state.lastTargetIdentifier ? [state.lastTargetIdentifier] : [],
      summary: state.lastVerdict?.advice || 'No evidence supplied.'
    })
  });

  document.getElementById('info-modal-title').textContent = `Cybercrime 1930 Dossier • ${packet.referenceId}`;
  document.getElementById('info-modal-body').innerHTML = `
    <p><strong>Helpline:</strong> ${escapeHtml(packet.helpline)}</p>
    <p><strong>Category:</strong> ${escapeHtml(packet.category)} (Risk ${packet.riskScore ?? 'not assessed'})</p>
    <p><strong>Redacted Identifiers:</strong> <code>${escapeHtml(packet.suspectIdentifiers.join(', ') || 'None supplied')}</code></p>
    <p><strong>Summary:</strong> ${escapeHtml(packet.evidenceSummary)}</p>
    <div style="margin-top:12px; padding:12px; border-radius:12px; background:rgba(255,176,0,0.08); border:1px solid rgba(255,176,0,0.3);">
      <strong>Golden Hour Action Checklist:</strong>
      <ul style="margin:6px 0 0 18px;">
        ${packet.immediateSteps.map((s) => `<li>${escapeHtml(s)}</li>`).join('')}
      </ul>
    </div>
    <label style="display:flex; align-items:center; gap:8px; margin-top:12px; font-size:0.8rem; cursor:pointer;">
      <input type="checkbox" id="pdf-raw-toggle" />
      <span>Include unredacted suspect identifiers in PDF (PDFs are redacted by default)</span>
    </label>
  `;
  const btnRow = document.createElement('div');
  btnRow.style.cssText = 'display:flex; gap:10px; flex-wrap:wrap; margin-top:14px;';
  const downloadJson = document.createElement('button');
  downloadJson.type = 'button';
  downloadJson.className = 'pill-btn pill-btn-outline pill-btn-sm';
  downloadJson.textContent = 'Download JSON Dossier';
  downloadJson.addEventListener('click', () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify(packet, null, 2)], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = `${packet.referenceId}.json`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  const downloadPdfBtn = document.createElement('button');
  downloadPdfBtn.type = 'button';
  downloadPdfBtn.className = 'pill-btn pill-btn-ink pill-btn-sm';
  downloadPdfBtn.textContent = 'Download PDF Dossier';
  downloadPdfBtn.addEventListener('click', () =>
    download1930Pdf(Boolean(document.getElementById('pdf-raw-toggle')?.checked))
  );
  btnRow.append(downloadPdfBtn, downloadJson);
  document.getElementById('info-modal-body').append(btnRow);
  openModal('info-modal');
}

function openPitchModal() {
  document.getElementById('info-modal-title').textContent = 'SnowCode Hackathon — v2.0 Architecture & Pitch';
  document.getElementById('info-modal-body').innerHTML = `
    <p><strong>One-Line Pitch:</strong> <em>"KAVACH screens scams, phishing links, UPI Collect traps, payment receipts and call audio locally before money leaves."</em></p>
    <div style="display:grid; gap:10px; margin-top:12px;">
      <div class="trigger-item"><div class="trigger-title">Security &amp; Privacy-First Architecture</div><div class="trigger-detail">Strict CSP, CSRF origin checks, rate limits, automatic PII redaction, SQLite session isolation and explicit consent controls.</div></div>
      <div class="trigger-item"><div class="trigger-title">Multimodal Detection Engines</div><div class="trigger-detail">44+ threat benchmarks in EN/HI/MR/Hinglish, local Tesseract/WinRT receipt OCR + blur checks, and optional CPU Wav2Vec2 deepfake scoring with honest INCONCLUSIVE fallback.</div></div>
      <div class="trigger-item"><div class="trigger-title">Family Guardian &amp; 1930 Response</div><div class="trigger-detail">Consent pairing codes, live SSE family alerts, Fraud Gym prevention training, and downloadable Cybercrime 1930 PDF incident packets.</div></div>
    </div>
    <div style="display:flex; gap:10px; flex-wrap:wrap; margin-top:16px;">
      <a href="/pitch.html" class="pill-btn pill-btn-ink pill-btn-sm">Open Interactive Slide Deck</a>
      <a href="/KAVACH_SnowCode_Pitch.pptx" download class="pill-btn pill-btn-outline pill-btn-sm">Download KAVACH v2.0 Pitch Deck (.pptx)</a>
    </div>
  `;
  openModal('info-modal');
}

// --- v2.0 System Status, Privacy, Examples & History ---
async function loadSystemStatus() {
  const s = await api('/api/status');
  state.status = s;
  state.auth = { authenticated: Boolean(s.authenticated), user: s.user || null };
  const navAuthBtn = document.getElementById('nav-auth-btn');
  if (navAuthBtn) {
    navAuthBtn.textContent = state.auth.authenticated && state.auth.user ? `@${state.auth.user.username}` : 'Sign In';
  }
  if (s.privacy) {
    state.privacy = { ...s.privacy };
    syncPrivacyToggles();
  }
  const bar = document.getElementById('system-status-bar');
  if (!bar) return;
  const voiceLabel = s.audioModel?.verifiedInSession
    ? 'Voice AI: Wav2Vec2 Verified'
    : s.audioModel?.loadedInMemory
    ? 'Voice AI: Loaded'
    : s.audioModel?.weightsCached
    ? 'Voice AI: Weights Cached'
    : 'Voice AI: Not Loaded';
  const chips = [
    { label: state.auth.authenticated ? `Account: @${state.auth.user?.username}` : 'GUEST MODE', cls: 'is-demo' },
    { label: `Storage: ${s.storage?.includes('sqlite') ? 'SQLite Isolated' : 'Memory Fallback'}`, cls: 'is-ready' },
    { label: `OCR: ${s.ocr?.available ? s.ocr.engine : 'Unavailable (Manual)'}`, cls: s.ocr?.available ? 'is-ready' : 'is-warn' },
    { label: voiceLabel, cls: s.audioModel?.ready ? 'is-ready' : 'is-warn' },
    { label: `Gemini: ${s.integrations?.geminiConfigured ? (s.privacy?.consentExternalAi ? 'Consent Active' : 'Standby (Consent Off)') : 'Local Fallback'}`, cls: s.integrations?.geminiConfigured && s.privacy?.consentExternalAi ? 'is-ready' : '' }
  ];
  bar.innerHTML = chips.map((c) => `<span class="status-chip ${c.cls}">${escapeHtml(c.label)}</span>`).join('');
}

function syncPrivacyToggles() {
  const ai = document.getElementById('priv-ai-toggle');
  const sb = document.getElementById('priv-sb-toggle');
  const hist = document.getElementById('priv-hist-toggle');
  if (ai) ai.checked = Boolean(state.privacy.consentExternalAi);
  if (sb) sb.checked = Boolean(state.privacy.consentSafeBrowsing);
  if (hist) {
    hist.checked = Boolean(state.auth.authenticated && state.privacy.saveHistory);
    hist.disabled = !state.auth.authenticated;
  }
}

async function savePrivacySettings(patch) {
  const res = await api('/api/privacy', { method: 'POST', body: JSON.stringify(patch) });
  const priv = res.privacy || res;
  if (typeof priv.saveHistory === 'boolean') {
    state.privacy = {
      consentExternalAi: Boolean(priv.consentExternalAi),
      consentSafeBrowsing: Boolean(priv.consentSafeBrowsing),
      saveHistory: Boolean(priv.saveHistory)
    };
    syncPrivacyToggles();
  }
  await loadSystemStatus();
  if (patch.clearHistory || patch.clearSession || patch.saveHistory) {
    await loadHistory();
  }
}

async function loadThreatExamples() {
  const res = await api('/api/examples');
  state.examples = Array.isArray(res.examples) ? res.examples : [];
  const select = document.getElementById('examples-category-filter');
  if (select) {
    const counts = new Map();
    for (const ex of state.examples) {
      counts.set(ex.category, (counts.get(ex.category) || 0) + 1);
    }
    const opts = [`<option value="all">All Categories (${state.examples.length})</option>`];
    for (const [cat, count] of counts.entries()) {
      opts.push(`<option value="${escapeHtml(cat)}">${escapeHtml(cat)} (${count})</option>`);
    }
    select.innerHTML = opts.join('');
  }
  renderThreatExamples();
}

function triggerThreatExample(ex) {
  if (!ex) return;
  if (ex.mode === 'upi') {
    document.querySelectorAll('.tab-btn').forEach((b) => {
      const on = b.dataset.tab === 'tab-upi';
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-upi'));
    document.getElementById('upi-payload-input').value = ex.payload || '';
    document.getElementById('upi-flow-select').value = ex.flow || 'pay';
    document.getElementById('upi-reason-input').value = ex.reason || '';
    runUpiGuard();
  } else if (ex.mode === 'df-receipt' || ex.mode === 'receipt') {
    document.querySelectorAll('.tab-btn').forEach((b) => {
      const on = b.dataset.tab === 'tab-deepfake';
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-deepfake'));
    document.querySelectorAll('[data-df-mode]').forEach((b) => b.classList.toggle('active', b.dataset.dfMode === 'receipt'));
    document.getElementById('df-voice-form').style.display = 'none';
    document.getElementById('df-receipt-form').style.display = 'block';
    state.receipt = {};
    document.getElementById('df-utr').value = ex.utr || '';
    document.getElementById('df-editor').value = ex.editor || '';
    if (document.getElementById('df-amount')) document.getElementById('df-amount').value = ex.claimedAmount ?? '';
    if (document.getElementById('df-status')) document.getElementById('df-status').value = ex.paymentStatus || '';
    runReceiptAudit();
  } else {
    document.querySelectorAll('.tab-btn').forEach((b) => {
      const on = b.dataset.tab === 'tab-message';
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === 'tab-message'));
    runMessageAnalysis(ex.text || ex.payload || '');
  }
}

function renderThreatExamples() {
  const listEl = document.getElementById('examples-list');
  if (!listEl) return;
  const cat = document.getElementById('examples-category-filter')?.value || 'all';
  const q = (document.getElementById('examples-search')?.value || '').trim().toLowerCase();
  const filtered = state.examples.filter((ex) => {
    if (cat !== 'all' && ex.category !== cat) return false;
    if (!q) return true;
    const blob = `${ex.title} ${ex.category} ${ex.lang} ${ex.text || ''} ${ex.payload || ''} ${ex.reason || ''}`.toLowerCase();
    return blob.includes(q);
  });

  if (filtered.length === 0) {
    listEl.innerHTML = '<div style="font-size:0.8rem; color:var(--muted-light); padding:8px;">No matching examples.</div>';
    return;
  }

  listEl.innerHTML = filtered
    .map(
      (ex) => `
      <button type="button" class="example-item-btn" data-example-id="${escapeHtml(ex.id)}">
        <span style="display:block; font-family:var(--font-mono); font-size:0.68rem; color:var(--cobalt); font-weight:700;">${escapeHtml(ex.category.toUpperCase())} • ${escapeHtml((ex.lang || 'en').toUpperCase())}</span>
        <strong>${escapeHtml(ex.title)}</strong>
      </button>`
    )
    .join('');

  listEl.querySelectorAll('[data-example-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const ex = state.examples.find((item) => item.id === btn.dataset.exampleId);
      triggerThreatExample(ex);
    });
  });
}

async function loadHistory() {
  const listEl = document.getElementById('history-list');
  if (!listEl) return;
  if (!state.auth.authenticated) {
    listEl.innerHTML =
      '<div style="font-size:0.84rem; color:var(--muted-light); padding:12px 0;">Guest Mode active — <a href="/auth.html" style="color:var(--cobalt); font-weight:700;">Sign in</a> to store up to 20 redacted scan records across sessions.</div>';
    return;
  }
  const data = await api('/api/history');
  const rows = Array.isArray(data.records) ? data.records : [];
  if (rows.length === 0) {
    listEl.innerHTML = '<div style="font-size:0.84rem; color:var(--muted-light); padding:12px 0;">No saved scans yet (enable history saving inside Privacy Control Center).</div>';
    return;
  }
  listEl.innerHTML = rows
    .map(
      (r) => `
      <div class="history-item">
        <div class="history-meta">
          <span>${escapeHtml((r.scanType || 'scan').toUpperCase())} • ${escapeHtml(r.verdict || '')} (${r.riskScore ?? '--'}/100)</span>
          <span>${r.createdAt ? new Date(r.createdAt).toLocaleTimeString() : ''}</span>
        </div>
        <div style="font-size:0.82rem; font-weight:600; margin-top:3px;">${escapeHtml(r.summaryRedacted || r.targetRedacted || 'Redacted entry')}</div>
      </div>`
    )
    .join('');
}

function connectGuardianSse() {
  if (typeof window.EventSource !== 'function') return;
  if (state.sseSource) {
    try { state.sseSource.close(); } catch {}
  }
  const badge = document.getElementById('guardian-sse-badge');
  const es = new EventSource('/api/guardian/events');
  state.sseSource = es;
  es.addEventListener('open', () => {
    if (badge) badge.textContent = 'SSE: LIVE LOCAL FEED';
  });
  es.addEventListener('guardian-alert', () => {
    refreshGuardianState().catch(() => {});
  });
  es.addEventListener('guardian-freeze', () => {
    refreshGuardianState().catch(() => {});
  });
  es.addEventListener('guardian-paired', () => {
    refreshGuardianState().catch(() => {});
  });
  es.addEventListener('guardian-revoked', () => {
    state.guardianToken = '';
    refreshGuardianState().catch(() => {});
  });
  es.onerror = () => {
    if (badge) badge.textContent = 'LOCAL DEMO ONLY';
  };
}

function computeLaplacianVariance(canvas) {
  const sampleW = Math.min(180, canvas.width);
  const sampleH = Math.min(180, canvas.height);
  const tmp = document.createElement('canvas');
  tmp.width = sampleW;
  tmp.height = sampleH;
  const ctx = tmp.getContext('2d');
  ctx.drawImage(canvas, 0, 0, sampleW, sampleH);
  const img = ctx.getImageData(0, 0, sampleW, sampleH).data;
  const gray = new Float32Array(sampleW * sampleH);
  for (let i = 0; i < gray.length; i++) {
    const o = i * 4;
    gray[i] = 0.299 * img[o] + 0.587 * img[o + 1] + 0.114 * img[o + 2];
  }
  let sum = 0;
  let sumSq = 0;
  let n = 0;
  for (let y = 1; y < sampleH - 1; y++) {
    for (let x = 1; x < sampleW - 1; x++) {
      const idx = y * sampleW + x;
      const lap = gray[idx - 1] + gray[idx + 1] + gray[idx - sampleW] + gray[idx + sampleW] - 4 * gray[idx];
      sum += lap;
      sumSq += lap * lap;
      n++;
    }
  }
  if (!n) return 0;
  const mean = sum / n;
  return Number((sumSq / n - mean * mean).toFixed(1));
}

async function processAndInspectReceipt(file, rotationDeg = 0) {
  const scanId = ++state.scanId;
  state.receipt = {};
  document.getElementById('df-utr').value = '';
  document.getElementById('df-editor').value = '';
  if (document.getElementById('df-amount')) document.getElementById('df-amount').value = '';
  if (document.getElementById('df-timestamp')) document.getElementById('df-timestamp').value = '';
  if (document.getElementById('df-status')) document.getElementById('df-status').value = '';
  if (document.getElementById('df-payee')) document.getElementById('df-payee').value = '';

  const bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' });
  if (scanId !== state.scanId) {
    bitmap.close();
    return;
  }
  let blurVariance = 0;
  let ocrBase64 = '';
  let previewDataUrl = '';
  try {
    const rotated = rotationDeg % 180 !== 0;
    const rawW = rotated ? bitmap.height : bitmap.width;
    const rawH = rotated ? bitmap.width : bitmap.height;
    const maxEdge = 1600;
    const scale = Math.min(2, Math.max(1, 900 / Math.max(rawW, rawH)), maxEdge / Math.max(rawW, rawH));
    const targetW = Math.max(1, Math.round(rawW * scale));
    const targetH = Math.max(1, Math.round(rawH * scale));

    const canvas = document.createElement('canvas');
    canvas.width = targetW;
    canvas.height = targetH;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#FFFFFF';
    ctx.fillRect(0, 0, targetW, targetH);
    ctx.save();
    ctx.translate(targetW / 2, targetH / 2);
    ctx.rotate((rotationDeg * Math.PI) / 180);
    const drawW = Math.round(bitmap.width * scale);
    const drawH = Math.round(bitmap.height * scale);
    ctx.drawImage(bitmap, -drawW / 2, -drawH / 2, drawW, drawH);
    ctx.restore();

    previewDataUrl = canvas.toDataURL('image/png');
    blurVariance = computeLaplacianVariance(canvas);

    // Grayscale contrast boost copy for cleaner Tesseract / WinRT OCR
    const ocrCanvas = document.createElement('canvas');
    ocrCanvas.width = targetW;
    ocrCanvas.height = targetH;
    const octx = ocrCanvas.getContext('2d');
    octx.filter = 'grayscale(1) contrast(1.28)';
    octx.drawImage(canvas, 0, 0);
    ocrBase64 = ocrCanvas.toDataURL('image/png').split(',')[1];
  } finally {
    bitmap.close();
  }

  const wrap = document.getElementById('df-receipt-preview-wrap');
  const previewImg = document.getElementById('df-receipt-preview');
  const diagEl = document.getElementById('df-ocr-diagnostics');
  if (wrap && previewImg) {
    wrap.style.display = 'flex';
    previewImg.src = previewDataUrl;
  }

  try {
    showToast('Preprocessing image & running local OCR...');
    const res = await api('/api/receipt/ocr', {
      method: 'POST',
      body: JSON.stringify({ image: ocrBase64 })
    });
    if (scanId !== state.scanId) return;
    state.receipt = { ...res, blurVariance };
    if (res.utr) document.getElementById('df-utr').value = res.utr;
    if (res.claimedAmount != null && document.getElementById('df-amount')) document.getElementById('df-amount').value = String(res.claimedAmount);
    if ((res.timestampText || res.dateText) && document.getElementById('df-timestamp')) document.getElementById('df-timestamp').value = res.timestampText || res.dateText;
    if (res.paymentStatus && document.getElementById('df-status')) {
      const mapped = /fail/i.test(res.paymentStatus) ? 'Failed' : /pend|proc/i.test(res.paymentStatus) ? 'Pending' : /succ|comp|paid/i.test(res.paymentStatus) ? 'Success' : '';
      document.getElementById('df-status').value = mapped;
    }
    if ((res.payeeVpa || res.payeeName) && document.getElementById('df-payee')) {
      document.getElementById('df-payee').value = res.payeeVpa || res.payeeName;
    }
    if (diagEl) {
      diagEl.innerHTML = `
        <strong>Preprocess &amp; OCR:</strong> ${escapeHtml(res.ocrEngine || res.ocrStatus || 'local')}<br/>
        <strong>Blur Variance:</strong> ${blurVariance} (${blurVariance < 28 ? 'Blurry image' : 'Sharp enough'}) • Rot: ${rotationDeg}°<br/>
        <strong>OCR Confidence:</strong> ${res.ocrConfidence != null ? `${res.ocrConfidence}%` : 'N/A'}
      `;
    }
    showToast(res.utr ? 'Receipt fields extracted; verify manually before auditing.' : 'No UTR detected by OCR; enter fields manually.');
  } catch (err) {
    if (scanId !== state.scanId) return;
    state.receipt = { ocrStatus: 'unavailable', blurVariance };
    if (diagEl) {
      diagEl.textContent = `OCR unavailable (${err.message}). Blur variance: ${blurVariance}. Enter UTR manually.`;
    }
    showToast(err.message || 'OCR unavailable.');
  }
  if (scanId !== state.scanId) return;
  await runReceiptAudit();
}

function wipeClientWorkspace() {
  state.scanId++;
  stopCallStream();
  state.lastVerdict = null;
  state.lastTargetIdentifier = '';
  state.localized = null;
  state.audio = {};
  state.receipt = {};
  state.receiptFile = null;
  state.receiptRotation = 0;
  state.guardianToken = '';
  if (state.receiptPreviewUrl) {
    try { URL.revokeObjectURL(state.receiptPreviewUrl); } catch {}
    state.receiptPreviewUrl = null;
  }

  for (const id of [
    'msg-input', 'upi-payload-input', 'upi-reason-input', 'df-pitch', 'df-jitter',
    'df-transcript', 'df-utr', 'df-amount', 'df-timestamp', 'df-payee', 'df-editor', 'guardian-pair-input'
  ]) {
    const el = document.getElementById(id);
    if (el) el.value = '';
  }
  const dfStatus = document.getElementById('df-status');
  if (dfStatus) dfStatus.value = '';
  const upiFile = document.getElementById('upi-qr-file');
  if (upiFile) upiFile.value = '';
  const recFile = document.getElementById('df-receipt-file');
  if (recFile) recFile.value = '';
  const audFile = document.getElementById('df-audio-file');
  if (audFile) audFile.value = '';

  const wrap = document.getElementById('df-receipt-preview-wrap');
  const previewImg = document.getElementById('df-receipt-preview');
  const diagEl = document.getElementById('df-ocr-diagnostics');
  if (wrap) wrap.style.display = 'none';
  if (previewImg) previewImg.removeAttribute('src');
  if (diagEl) diagEl.textContent = '';

  const parsedBox = document.getElementById('upi-parsed-box');
  if (parsedBox) {
    parsedBox.style.display = 'none';
    parsedBox.innerHTML = '';
  }
  const transcriptEl = document.getElementById('call-transcript');
  if (transcriptEl) transcriptEl.textContent = 'Cleared.';

  renderVerdict({
    riskScore: 0,
    verdict: 'UNVERIFIED',
    headline: 'Workspace wiped — ready for analysis',
    advice: 'Enter an item to inspect.',
    spoken: 'Workspace wiped.'
  });
  state.lastVerdict = null;
}

// --- Event Wiring ---
document.addEventListener('DOMContentLoaded', async () => {
  // Language switcher
  document.querySelectorAll('.lang-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.lang-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      state.lang = btn.dataset.lang;
      const copy = HERO_I18N[state.lang] || HERO_I18N.en;
      if (state.localized && state.lastVerdict) {
        const loc = state.localized[state.lang];
        renderVerdict({ ...state.lastVerdict, ...loc, targetIdentifier: state.lastTargetIdentifier });
      }
      const badgeEl = document.getElementById('hero-badge-text');
      if (badgeEl && copy.badge) badgeEl.textContent = copy.badge;
      document.getElementById('hero-sub').textContent = copy.sub;
      showToast(`Language switched to ${btn.textContent}`);
    });
  });

  // Tab switching
  function switchTab(tabId) {
    document.querySelectorAll('.tab-btn').forEach((b) => {
      const on = b.dataset.tab === tabId;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', on ? 'true' : 'false');
    });
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === tabId));
    if (tabId === 'tab-history') loadHistory().catch(() => {});
  }

  function setDeepfakeMode(isVoice) {
    document.querySelectorAll('[data-df-mode]').forEach((b) => b.classList.toggle('active', (b.dataset.dfMode === 'voice') === isVoice));
    document.getElementById('df-voice-form').style.display = isVoice ? 'block' : 'none';
    document.getElementById('df-receipt-form').style.display = isVoice ? 'none' : 'block';
  }

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll('[data-jump-tab]').forEach((el) => {
    el.addEventListener('click', () => switchTab(el.dataset.jumpTab));
  });

  // 3D Threat Ring Card Launcher
  window.addEventListener('kavach:run-card', (e) => {
    const card = e.detail;
    if (!card) return;
    if (card.exampleId) {
      const found = state.examples.find((ex) => ex.id === card.exampleId);
      if (found) {
        triggerThreatExample(found);
        return;
      }
    }
    if (card.mode === 'msg') {
      switchTab('tab-message');
      runMessageAnalysis(MESSAGE_PRESETS[card.key] || MESSAGE_PRESETS.digital_arrest);
    } else if (card.mode === 'upi') {
      switchTab('tab-upi');
      const p = UPI_PRESETS[card.key] || UPI_PRESETS.collect_trap;
      document.getElementById('upi-payload-input').value = p.payload;
      document.getElementById('upi-flow-select').value = p.flow;
      document.getElementById('upi-reason-input').value = p.reason;
      runUpiGuard();
    } else if (card.mode === 'df-voice') {
      switchTab('tab-deepfake');
      setDeepfakeMode(true);
      document.getElementById('btn-df-clone-sample').click();
    } else if (card.mode === 'df-receipt') {
      switchTab('tab-deepfake');
      setDeepfakeMode(false);
      document.getElementById('btn-df-fake-utr').click();
    }
  });

  // Horizon Footer Back to Engine
  document.getElementById('btn-back-to-engine')?.addEventListener('click', () => {
    if (window.kavach3D?.scrollTo) {
      window.kavach3D.scrollTo('#shield-engine', () => document.getElementById('msg-input')?.focus());
    } else {
      document.getElementById('shield-engine').scrollIntoView({ behavior: 'smooth' });
    }
  });

  // Hero Demo shortcuts
  document.getElementById('btn-hero-live-demo').addEventListener('click', () => {
    document.getElementById('shield-engine').scrollIntoView({ behavior: 'smooth' });
    switchTab('tab-call');
    setTimeout(startSimulatedCall, 350);
  });

  document.getElementById('hero-alert-toast').addEventListener('click', () => {
    document.getElementById('shield-engine').scrollIntoView({ behavior: 'smooth' });
    switchTab('tab-upi');
    const p = UPI_PRESETS.collect_trap;
    document.getElementById('upi-payload-input').value = p.payload;
    document.getElementById('upi-flow-select').value = p.flow;
    document.getElementById('upi-reason-input').value = p.reason;
    runUpiGuard();
  });

  // Message Presets, Examples Library & Unified Analysis
  document.querySelectorAll('[data-msg-preset]').forEach((btn) => {
    btn.addEventListener('click', () => runMessageAnalysis(MESSAGE_PRESETS[btn.dataset.msgPreset]));
  });
  document.getElementById('btn-analyze-msg').addEventListener('click', () => runMessageAnalysis());
  document.getElementById('btn-unified-scan')?.addEventListener('click', runUnifiedScan);
  document.getElementById('examples-category-filter')?.addEventListener('change', renderThreatExamples);
  document.getElementById('examples-search')?.addEventListener('input', renderThreatExamples);

  document.getElementById('btn-voice-dictate-msg').addEventListener('click', () => {
    const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRec) {
      showToast('Mic dictation unavailable in this browser—paste text or pick a preset!');
      return;
    }
    const rec = new SpeechRec();
    if (!confirm('Your browser provider may process microphone audio. Do not dictate secrets. Continue?')) return;
    rec.lang = state.lang === 'hi' ? 'hi-IN' : state.lang === 'mr' ? 'mr-IN' : 'en-IN';
    rec.onresult = (e) => runMessageAnalysis(e.results[0][0].transcript);
    rec.start();
    showToast('Speak the suspicious message now...');
  });

  // Call Shield Buttons
  document.getElementById('btn-sim-call').addEventListener('click', startSimulatedCall);
  document.getElementById('btn-mic-call').addEventListener('click', startLiveMicShield);
  document.getElementById('btn-stop-call').addEventListener('click', stopCallStream);

  // UPI Presets & Check
  document.querySelectorAll('[data-upi-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const p = UPI_PRESETS[btn.dataset.upiPreset];
      document.getElementById('upi-payload-input').value = p.payload;
      document.getElementById('upi-flow-select').value = p.flow;
      document.getElementById('upi-reason-input').value = p.reason;
      runUpiGuard();
    });
  });
  document.getElementById('btn-check-upi').addEventListener('click', runUpiGuard);

  // Browser-independent QR Image Upload (jsQR primary + BarcodeDetector fallback)
  document.getElementById('upi-qr-file').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      if (file.size > 5 * 1024 * 1024) throw new Error('Image too large (5 MB limit)');
      const bitmap = await createImageBitmap(file, { imageOrientation: 'from-image' });
      let decodedText = '';
      try {
        if (typeof window.jsQR === 'function') {
          const maxDim = 1200;
          const scale = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height));
          const w = Math.max(1, Math.round(bitmap.width * scale));
          const h = Math.max(1, Math.round(bitmap.height * scale));
          const canvas = document.createElement('canvas');
          canvas.width = w;
          canvas.height = h;
          const ctx = canvas.getContext('2d');
          ctx.fillStyle = '#FFFFFF';
          ctx.fillRect(0, 0, w, h);
          ctx.drawImage(bitmap, 0, 0, w, h);
          const imgData = ctx.getImageData(0, 0, w, h);
          const qr = window.jsQR(imgData.data, w, h, { inversionAttempts: 'attemptBoth' });
          if (qr?.data) decodedText = qr.data;
        }
        if (!decodedText && 'BarcodeDetector' in window) {
          const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
          const codes = await detector.detect(bitmap);
          if (codes.length === 1 && codes[0].rawValue) decodedText = codes[0].rawValue;
        }
      } finally {
        bitmap.close();
      }
      if (decodedText) {
        document.getElementById('upi-payload-input').value = decodedText;
        await runUpiGuard();
      } else if (typeof window.jsQR !== 'function' && !('BarcodeDetector' in window)) {
        showToast('Install optional dependencies (npm install) for universal QR decoding, or paste the upi:// link.');
      } else {
        showToast('No QR code detected in uploaded image.');
      }
    } catch (err) {
      showToast(err?.message || 'Could not decode QR image—try pasting the UPI ID.');
    }
  });

  // Deepfake & Receipt Sub-tabs
  document.querySelectorAll('[data-df-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      setDeepfakeMode(btn.dataset.dfMode === 'voice');
    });
  });
  document.getElementById('btn-df-clone-sample').addEventListener('click', () => {
    state.audio = {};
    document.getElementById('df-pitch').value = '';
    document.getElementById('df-jitter').value = '';
    document.getElementById('df-transcript').value = 'Mom urgent transfer 30000 hospital accident please do not tell dad';
    runVoiceDeepfakeScan();
  });
  document.getElementById('btn-df-human-sample').addEventListener('click', () => {
    state.audio = {};
    document.getElementById('df-pitch').value = '';
    document.getElementById('df-jitter').value = '';
    document.getElementById('df-transcript').value = 'Hey Mom, reaching home by 7 PM for dinner.';
    runVoiceDeepfakeScan();
  });
  document.getElementById('btn-run-df-voice').addEventListener('click', runVoiceDeepfakeScan);

  document.getElementById('btn-df-fake-utr').addEventListener('click', () => {
    state.receipt = {};
    document.getElementById('df-utr').value = '434612345699';
    document.getElementById('df-editor').value = 'FakePay APK v2.4';
    if (document.getElementById('df-amount')) document.getElementById('df-amount').value = '12500';
    if (document.getElementById('df-status')) document.getElementById('df-status').value = 'Success';
    if (document.getElementById('df-timestamp')) document.getElementById('df-timestamp').value = '';
    if (document.getElementById('df-payee')) document.getElementById('df-payee').value = '';
    runReceiptAudit();
  });
  document.getElementById('btn-df-real-utr').addEventListener('click', () => {
    state.receipt = {};
    document.getElementById('df-utr').value = '434689104728';
    document.getElementById('df-editor').value = '';
    if (document.getElementById('df-amount')) document.getElementById('df-amount').value = '1250';
    if (document.getElementById('df-status')) document.getElementById('df-status').value = 'Success';
    if (document.getElementById('df-timestamp')) document.getElementById('df-timestamp').value = '12/12/2026 10:15';
    if (document.getElementById('df-payee')) document.getElementById('df-payee').value = 'msedcl@sbi';
    runReceiptAudit();
  });
  document.getElementById('btn-run-df-receipt').addEventListener('click', runReceiptAudit);

  // Resample local audio to 16 kHz mono PCM for CPU deepfake model when uploaded.
  document.getElementById('df-audio-file').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    state.audio = {};
    document.getElementById('df-transcript').value = '';
    if (file.size > 15 * 1024 * 1024) return showToast('Audio limit: 15 MB.');
    let ctx;
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      ctx = new AudioCtx();
      const decoded = await ctx.decodeAudioData(await file.arrayBuffer());
      if (decoded.duration > 300 || decoded.duration < 1) throw Error('Use audio between 1 and 300 seconds.');
      let energy = 0;
      let n = 0;
      let clipped = 0;
      for (let ch = 0; ch < decoded.numberOfChannels; ch++) {
        const samples = decoded.getChannelData(ch);
        const step = Math.max(1, Math.floor(samples.length / 100000));
        for (let i = 0; i < samples.length; i += step) {
          const val = samples[i];
          energy += val ** 2;
          if (Math.abs(val) >= 0.99) clipped++;
          n++;
        }
      }
      const rmsDb = Math.max(-120, 20 * Math.log10(Math.sqrt(energy / Math.max(1, n)) || 1e-6));
      const clippingRatio = Number((clipped / Math.max(1, n)).toFixed(4));

      // Resample up to 15s into 16kHz mono Float32Array
      const targetSeconds = Math.min(decoded.duration, 15);
      const targetSamples = Math.max(1600, Math.round(targetSeconds * 16000));
      let pcm16k = [];
      if (typeof window.OfflineAudioContext === 'function') {
        const off = new window.OfflineAudioContext(1, targetSamples, 16000);
        const src = off.createBufferSource();
        src.buffer = decoded;
        src.connect(off.destination);
        src.start(0);
        const rendered = await off.startRendering();
        pcm16k = Array.from(rendered.getChannelData(0), (v) => Number(v.toFixed(5)));
      }

      state.audio = { durationSeconds: decoded.duration, rmsDb, clippingRatio, pcm16k };
      document.getElementById('df-pitch').value = decoded.duration.toFixed(2);
      document.getElementById('df-jitter').value = rmsDb.toFixed(1);
      showToast('Audio measured & resampled; running local model check...');
      await runVoiceDeepfakeScan();
    } catch (err) {
      showToast(err.message || 'Could not decode audio.');
    } finally {
      if (ctx) await ctx.close();
    }
  });

  // Preprocess & local OCR receipt inspection
  document.getElementById('df-receipt-file').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 5 * 1024 * 1024 || !['image/png', 'image/jpeg', 'image/webp'].includes(file.type)) {
      return showToast('Use a PNG/JPEG/WEBP image up to 5 MB.');
    }
    state.receiptFile = file;
    state.receiptRotation = 0;
    await processAndInspectReceipt(file, 0);
  });

  document.getElementById('btn-df-rotate-ocr')?.addEventListener('click', async () => {
    if (!state.receiptFile) return showToast('Upload a screenshot image first.');
    state.receiptRotation = (state.receiptRotation + 90) % 360;
    await processAndInspectReceipt(state.receiptFile, state.receiptRotation);
  });

  // Verdict Action Buttons
  document.getElementById('btn-speak-verdict').addEventListener('click', () => {
    if (!state.lastVerdict) return showToast('Run a scan first.');
    speakText(state.lastVerdict.spoken, state.lang);
  });

  document.getElementById('btn-alert-guardian').addEventListener('click', async () => {
    await api('/api/guardian/alert', {
      method: 'POST',
      body: JSON.stringify({
        source: 'Shield Engine Manual Alert',
        riskScore: state.lastVerdict?.riskScore ?? 0,
        target: state.lastTargetIdentifier || 'Suspicious Call / UPI',
        reason: state.lastVerdict?.headline || 'High-risk scam forwarded by user.',
        autoFreeze: true
      })
    });
    await refreshGuardianState();
    showToast('Local demo alert recorded.');
  });

  document.getElementById('btn-report-radar').addEventListener('click', () => {
    if (state.lastTargetIdentifier) {
      document.getElementById('rep-id').value = state.lastTargetIdentifier;
    }
    openModal('report-modal');
  });

  document.getElementById('btn-generate-1930').addEventListener('click', open1930Modal);
  document.getElementById('btn-download-1930-pdf')?.addEventListener('click', () => download1930Pdf(false));
  document.getElementById('btn-hero-1930').addEventListener('click', open1930Modal);
  document.getElementById('btn-open-pitch').addEventListener('click', openPitchModal);
  document.getElementById('btn-footer-pitch').addEventListener('click', openPitchModal);
  document.getElementById('btn-reset-demo').addEventListener('click', async () => {
    await api('/api/demo/reset', { method: 'POST' });
    wipeClientWorkspace();
    await Promise.all([loadSystemStatus(), refreshRadar(), refreshGuardianState(), initFraudGym(), loadHistory()]);
    showToast('Demo Radar & Family Guardian state reset to clean seed!');
  });

  // Privacy Control Center & History
  document.getElementById('btn-open-privacy')?.addEventListener('click', () => {
    syncPrivacyToggles();
    openModal('privacy-modal');
  });
  document.getElementById('btn-history-open-privacy')?.addEventListener('click', () => {
    syncPrivacyToggles();
    openModal('privacy-modal');
  });
  document.getElementById('priv-ai-toggle')?.addEventListener('change', (e) => savePrivacySettings({ consentExternalAi: e.target.checked }));
  document.getElementById('priv-sb-toggle')?.addEventListener('change', (e) => savePrivacySettings({ consentSafeBrowsing: e.target.checked }));
  document.getElementById('priv-hist-toggle')?.addEventListener('change', (e) => savePrivacySettings({ saveHistory: e.target.checked }));
  document.getElementById('btn-clear-history')?.addEventListener('click', async () => {
    await savePrivacySettings({ clearHistory: true });
    showToast('Scan history cleared from this session.');
  });
  document.getElementById('btn-wipe-session')?.addEventListener('click', async () => {
    await savePrivacySettings({ clearSession: true, clearHistory: true });
    wipeClientWorkspace();
    await Promise.all([refreshRadar(), refreshGuardianState(), initFraudGym(), loadHistory()]);
    closeModal('privacy-modal');
    showToast('Session & client inputs wiped cleanly.');
  });
  document.getElementById('btn-history-refresh')?.addEventListener('click', loadHistory);
  document.getElementById('btn-history-clear-tab')?.addEventListener('click', async () => {
    await savePrivacySettings({ clearHistory: true });
    showToast('Scan history cleared.');
  });

  // Radar Filtering & Reporting
  let currentRadarType = 'all';
  document.querySelectorAll('.radar-filter').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.radar-filter').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      currentRadarType = btn.dataset.type;
      refreshRadar(currentRadarType, document.getElementById('radar-search').value);
    });
  });

  document.getElementById('radar-search').addEventListener('input', (e) => {
    refreshRadar(currentRadarType, e.target.value);
  });

  document.getElementById('btn-open-report-modal').addEventListener('click', () => openModal('report-modal'));
  document.getElementById('btn-submit-radar').addEventListener('click', async () => {
    const identifier = document.getElementById('rep-id').value.trim();
    if (!identifier) return showToast('Enter a UPI ID, phone, or domain.');
    await api('/api/radar/report', {
      method: 'POST',
      body: JSON.stringify({
        type: document.getElementById('rep-type').value,
        identifier,
        claimedEntity: document.getElementById('rep-entity').value.trim(),
        city: document.getElementById('rep-city').value.trim(),
        summary: document.getElementById('rep-summary').value.trim()
      })
    });
    closeModal('report-modal');
    await refreshRadar(currentRadarType, document.getElementById('radar-search').value);
    showToast('Unverified report saved in this demo session.');
  });

  // Family Guardian Controls
  document.getElementById('btn-elder-speak-hi').addEventListener('click', () => {
    speakText('सावधान! यह एक खतरनाक स्कैम हो सकता है। कृपया ओटीपी या यूपीआई पिन किसी को न बताएं।', 'hi');
  });
  document.getElementById('btn-elder-speak-mr').addEventListener('click', () => {
    speakText('सावधान! हा धोकादायक स्कॅम असू शकतो. कृपया ओटीपी किंवा यूपीआय पिन शेअर करू नका.', 'mr');
  });

  document.getElementById('btn-toggle-freeze').addEventListener('click', async (e) => {
    const isFrozen = e.currentTarget.dataset.frozen === '1';
    await api('/api/guardian/freeze', {
      method: 'POST',
      body: JSON.stringify({ active: !isFrozen })
    });
    await refreshGuardianState();
    showToast(!isFrozen ? 'Demo hold activated.' : 'Demo hold released.');
  });

  document.getElementById('btn-sim-guardian-sos').addEventListener('click', async () => {
    await api('/api/guardian/alert', {
      method: 'POST',
      body: JSON.stringify({
        source: 'Scam Call Shield (Live)',
        riskScore: 98,
        target: '+91-98204-77193 (Fake CBI)',
        reason: 'Parent on 12-minute Skype call with "Digital Arrest" script; attempted ₹45,000 transfer.',
        autoFreeze: true
      })
    });
    await refreshGuardianState();
    showToast('Demo SOS recorded; no external notification sent.');
  });

  document.getElementById('btn-new-pair-code')?.addEventListener('click', async () => {
    const res = await api('/api/guardian/pair/create', {
      method: 'POST',
      body: JSON.stringify({ protectedName: 'Meera Sharma' })
    });
    await refreshGuardianState();
    showToast(`New family pairing code generated: ${res.pairCode}`);
  });

  document.getElementById('btn-revoke-pair')?.addEventListener('click', async () => {
    await api('/api/guardian/pair/revoke', { method: 'POST', body: JSON.stringify({}) });
    state.guardianToken = '';
    await refreshGuardianState();
    showToast('Family Guardian pairing revoked cleanly.');
  });

  document.getElementById('btn-join-pair')?.addEventListener('click', async () => {
    const pairCode = document.getElementById('guardian-pair-input')?.value.trim();
    const consentAccepted = Boolean(document.getElementById('guardian-consent-check')?.checked);
    if (!pairCode) return showToast('Enter the pairing code shown on the Protected Device.');
    if (!consentAccepted) return showToast('Confirm family consent before pairing.');
    const res = await api('/api/guardian/pair/join', {
      method: 'POST',
      body: JSON.stringify({ pairCode, guardianName: 'Aarav Sharma', consentAccepted })
    });
    state.guardianToken = res.guardianToken || '';
    await refreshGuardianState();
    showToast('Guardian Console paired with verified session token.');
  });

  document.getElementById('guardian-threshold-slider')?.addEventListener('input', (e) => {
    const valEl = document.getElementById('guardian-threshold-val');
    if (valEl) valEl.textContent = e.target.value;
  });
  document.getElementById('guardian-threshold-slider')?.addEventListener('change', async (e) => {
    await api('/api/guardian/threshold', {
      method: 'POST',
      body: JSON.stringify({ threshold: Number(e.target.value) })
    });
    showToast(`Alert threshold updated to ${e.target.value}`);
  });

  // Modal Close
  document.querySelectorAll('[data-close-modal]').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
  });

  // Initial Data Load + Seed Default Preview (establish session cookie first)
  await api('/api/health');
  await Promise.all([
    loadSystemStatus(),
    loadThreatExamples(),
    refreshRadar(),
    refreshGuardianState(),
    initFraudGym(),
    loadHistory()
  ]);
  connectGuardianSse();
});

window.addEventListener('unhandledrejection',event=>{event.preventDefault();showToast(event.reason?.message||'Operation failed. Please retry.');});
