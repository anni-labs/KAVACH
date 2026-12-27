/**
 * Browser-Local Screening Engine (Zero Server Transmission)
 * Mirrors deterministic EN/HI/MR fraud rules, URL structural inspection,
 * and UPI URI syntax checks entirely inside the user's browser tab.
 */

const LOCAL_PATTERNS = [
  {
    id: 'local_otp_screenshare',
    category: 'OTP / PIN / Remote Screen-Share Trap',
    weight: 75,
    regex: /\b(anydesk|teamviewer|quicksupport|rustdesk|airdroid|screen\s*share|share\s*(?:your\s*)?(?:otp|pin|cvv|mpin|password)|enter\s*(?:upi\s*)?pin\s*to\s*(?:receive|claim))\b|(ओटीपी|पिन\s*डालें|पिन\s*नंबर\s*सांगा|स्क्रीन\s*शेअर|ओटीपी\s*सांगा)|(?:पिन(?:\s*नंबर)?|ओटीपी|पासवर्ड)[^\n]{0,45}?(?:शेअर\s*करा|सांगा|बताएं|पाठवा)/i,
    reason: 'Asks for OTP, UPI PIN, CVV, or remote screen-sharing software.'
  },
  {
    id: 'local_digital_arrest',
    category: 'Digital Arrest / Authority Coercion',
    weight: 45,
    regex: /\b(digital\s*arrest|cbi|ncb|enforcement\s*directorate|cyber\s*cell|crime\s*branch|stay\s*on\s*(?:video|whatsapp)|arrest\s*warrant|money\s*laundering)\b|(डिजिटल\s*अरेस्ट|डिजिटल\s*अटकेत|अटक\s*वॉरंट|पोलीस\s*ठाणे|सीबीआय|तपासणीसाठी\s*पैसे)/i,
    reason: 'Impersonates police or regulators using coercion.'
  },
  {
    id: 'local_urgency',
    category: 'Artificial Urgency / Suspension Panic',
    weight: 25,
    regex: /\b(account\s*(?:will\s*be\s*)?(?:blocked|suspended)|kyc\s*(?:expired|pending|update)|within\s*\d+\s*(?:min|hours)|tonight|immediately|last\s*warning|power\s*(?:cut|disconnect))\b|(बिजली\s*कटेगी|वीज\s*पुरवठा\s*खंडित|खाते\s*बंद|अंतिम\s*ताकीद|केवायसी|तात्काळ|तुरंत|लगेच)/i,
    reason: 'Uses artificial urgency or account/power cutoff threats.'
  },
  {
    id: 'local_bait',
    category: 'Cashback / Task / Prize Bait',
    weight: 48,
    regex: /\b(won\s*(?:a\s*)?(?:lottery|prize|reward)|cashback\s*of|claim\s*refund|prepaid\s*task|telegram\s*task|guaranteed\s*daily\s*income|scan\s*(?:qr|code)\s*to\s*receive)\b|\b(?:lucky\s*draw|kbc\b|lottery|prize)[^\n]{0,120}?\b(?:processing\s*fee|registration\s*fee|jeete|claim\s*fee|bhejein|pay)\b|(कैशबैक|इनाम|लाखो\s*रुपये|प्रीपेड\s*टास्क|दुप्पट\s*पैसे)/i,
    reason: 'Promises unearned rewards, refunds, or prepaid task payouts.'
  },
  {
    id: 'local_investment',
    category: 'Investment / Crypto / Stock Tip Fraud',
    weight: 50,
    regex: /\b(double\s*your\s*money|guaranteed\s*\d+%\s*(?:profit|return)|pre[\s-]*ipo\s*allotment|trading\s*pool|vip\s*stock\s*tips)\b|(पक्की\s*कमाई|दोगुना\s*पैसा|दुप्पट\s*पैसे|हमखास\s*नफा)/i,
    reason: 'Promises guaranteed high investment returns or exclusive trading groups.'
  },
  {
    id: 'local_courier_student',
    category: 'Courier / Customs or Student Fee Scam',
    weight: 45,
    regex: /\b(?:dhl|fedex|indiapost|courier|parcel|scholarship|hostel\s*security)\b[^\n]{0,180}?\b(?:customs|clearance\s*(?:penalty|fee)|seized|registration\s*fee|re[\s-]*delivery\s*fee)\b|(कस्टम\s*शुल्क|पार्सल\s*जप्त|कस्टममध्ये\s*अडकले)/i,
    reason: 'Uses fake parcel seizure or student grant fee pretexts to extract money.'
  },
  {
    id: 'local_extortion',
    category: 'Sextortion / Instant-Loan Extortion Blackmail',
    weight: 70,
    regex: /(?:video\s*record|morphed\s*photo|leak[^\n]{0,40}?(?:photo|video|contact)|वीडियो\s*रिकॉर्ड|सोशल\s*मीडिया[^\n]{0,40}?(?:भेज|वायरल)|फोटो\s*व्हायरल)[^\n]{0,160}?(?:pay|transfer|charge|contact|पैसे\s*(?:ट्रांसफर|ट्रान्सफर|भेज|दे|पाठवा)|file\s*charge)|\b(?:instant\s*loan|loan\s*app)[^\n]{0,160}?(?:leak|morphed|contacts|file\s*charge)/i,
    reason: 'Threatens video/photo leaks or loan harassment unless payment is sent.'
  }
];

const TYPO_BRANDS = ['hdfc', 'icici', 'axis', 'kotak', 'npci', 'paytm', 'phonepe', 'googlepay', 'amazon', 'flipkart', 'msedcl', 'indiapost', 'sbi'];
const SHORTENER_HOSTS = /^(?:www\.)?(bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|ngrok(?:-free)?\.app|ngrok\.io|shorturl\.at|is\.gd|t\.co|goo\.gl)$/i;

function normalizeBrandStem(host) {
  return String(host || '')
    .toLowerCase()
    .split('.')
    .slice(0, -1)
    .join('.')
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/rn/g, 'm')
    .replace(/vv/g, 'w');
}

function extractUrlsBrowser(rawText) {
  const candidates = new Set();
  const masked = rawText.replace(/https?:\/\/[^\s<>"']{1,400}/gi, (m) => {
    if (candidates.size < 25) candidates.add(m.replace(/[),.;!?]+$/, ''));
    return ' '.repeat(m.length);
  });
  for (const m of masked.match(/(?<![@\w.])(?:[\p{L}0-9-]{1,63}\.){1,6}(?:com|in|co|org|net|gov|io|xyz|top|tk|ml|ga|cf|online|site|invalid|example|ly|gy|gd|at|app|me|gl|link|click)(?:\/[^\s<>"']{0,200})?/giu) || []) {
    if (candidates.size < 25) candidates.add(m.replace(/[),.;!?]+$/, ''));
  }

  const flagged = [];
  for (const raw of candidates) {
    const rawAuthority = (raw.replace(/^https?:\/\//i, '').split(/[/?#]/)[0] || '').split('@').pop().split(':')[0];
    try {
      const u = new URL(/^https?:\/\//i.test(raw) ? raw : `https://${raw}`);
      const h = u.hostname.toLowerCase();
      const reasons = [];
      if (u.username || u.password) reasons.push('Embedded credentials in URL');
      if (SHORTENER_HOSTS.test(h)) reasons.push('URL shortener or tunnel host');
      if (/^0x[0-9a-f]+(?:\.0x[0-9a-f]+)*$/i.test(rawAuthority) || /^\d{8,10}$/.test(rawAuthority) || /^0[0-7]+(?:\.[0-7]+){3}$/.test(rawAuthority)) {
        reasons.push('Obfuscated decimal/hex/octal IP host');
      } else if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) {
        reasons.push('Raw IPv4 host');
      }
      if (/[^\x00-\x7f]/.test(rawAuthority) || h.startsWith('xn--') || h.includes('.xn--')) {
        reasons.push('Unicode homoglyph / Punycode domain');
      }
      if (/^https:/i.test(raw) === false && /^http:/i.test(raw)) reasons.push('Unencrypted HTTP link');
      if (/\.(tk|ml|ga|cf|xyz|top|buzz)$/i.test(h)) reasons.push('High-risk TLD');
      if (/\.(apk|exe|msi|bat|cmd|ps1|scr)$/i.test(u.pathname)) reasons.push('Direct executable/APK download');
      const stem = h.split('.').slice(0, -1).join('.');
      const norm = normalizeBrandStem(h);
      if (!h.endsWith('.gov.in') && !h.endsWith('sbi.co.in') && norm !== stem && TYPO_BRANDS.some((b) => norm.includes(b))) {
        reasons.push('Typosquatted brand domain');
      }
      if (reasons.length > 0) flagged.push({ url: raw, reasons });
    } catch {
      flagged.push({ url: raw, reasons: ['Malformed URL syntax'] });
    }
  }
  return { all: [...candidates], flagged };
}

export function screenMessageLocally(rawText) {
  const text = String(rawText || '').trim();
  const scanText = text
    .replace(/\b(?:do not|don['’]?t|never)\s+(?:asks?\s+for|share)\s+(?:your\s+)?(?:otp|pin|upi\s*pin)\b/gi, 'security reminder')
    .replace(/(?:otp|पिन|ओटीपी)[^\n]{0,30}?(?:नहीं\s*(?:मांगता|पूछता)|मागत\s*नाही|शेअर\s*करू\s*नका)/gi, 'security reminder');
  let score = 0;
  const triggers = [];
  for (const rule of LOCAL_PATTERNS) {
    if (rule.regex.test(scanText)) {
      score += rule.weight;
      triggers.push({
        id: rule.id,
        category: rule.category,
        weight: rule.weight,
        severity: rule.weight >= 70 ? 'HIGH' : 'MEDIUM',
        reason: rule.reason
      });
    }
  }
  if (/(?:hospital|accident|emergency|operation|अस्पताल|अपघात|रुग्णालय|ऑपरेशन)/i.test(text) && /(?:send|transfer|pay|urgently|भेज|भेजें|पाठव|पैसे)/i.test(text)) {
    score += 50;
    triggers.push({
      id: 'local_emergency_payment',
      category: 'Emergency / Impersonation Payment Request',
      weight: 50,
      severity: 'HIGH',
      reason: 'Urgent hospital/emergency request demanding immediate transfer requires callback verification.'
    });
  }

  const urlRes = extractUrlsBrowser(text);
  if (urlRes.flagged.length > 0) {
    score += 40;
    triggers.push({
      id: 'local_url_structure',
      category: 'Suspicious URL Structure',
      weight: 40,
      severity: 'HIGH',
      reason: urlRes.flagged.map((f) => `${f.url}: ${f.reasons.join(', ')}`).join(' | ')
    });
  }
  if (triggers.length >= 3) score += 10;

  const riskScore = Math.max(2, Math.min(99, score));
  const verdict = riskScore >= 70 ? 'CRITICAL' : riskScore >= 20 ? 'CAUTION' : 'LOW RISK — No Known Threat Signals Detected';
  const totalWeight = triggers.reduce((a, b) => a + b.weight, 0);
  return {
    riskScore,
    heuristicScore: riskScore,
    modelProbability: null,
    verdict,
    processingMode: 'browser-local',
    scamType: triggers[0]?.category || 'No known local pattern detected',
    triggers,
    riskContributions: triggers.map((t) => ({
      signalId: t.id,
      label: t.category,
      weight: t.weight,
      sharePct: totalWeight > 0 ? Math.round((t.weight / totalWeight) * 100) : 0
    })),
    highlightedTokens: urlRes.all.slice(0, 5),
    recommendedActions: [
      'Screened strictly inside your browser tab; zero payload text was sent to KAVACH servers or external APIs.',
      'Never share OTP, UPI PIN, or remote screen-share access.'
    ],
    limitations: [
      'Browser-local mode runs matching EN/HI/MR heuristic & URL rules without Community Radar cross-reference, OCR/Wav2Vec2, or opt-in external APIs.',
      'Low risk verdicts never guarantee legitimacy.'
    ],
    localized: {
      en: {
        headline:
          verdict === 'CRITICAL'
            ? `BROWSER-LOCAL CRITICAL (${riskScore}/100) — High-Risk Indicators`
            : verdict === 'CAUTION'
            ? `BROWSER-LOCAL CAUTION (${riskScore}/100) — Verify Carefully`
            : `BROWSER-LOCAL LOW RISK (${riskScore}/100) — No Known Threat Signals Detected`,
        advice: 'Processed strictly in your browser with zero server transmission.',
        spoken: `Browser local screen verdict: ${verdict}.`
      }
    }
  };
}

export function screenUpiLocally(payload) {
  const raw = String(payload || '').trim();
  let pa = raw;
  let action = 'pay';
  let am = null;
  let tn = '';
  let refUrl = '';
  if (/^upi:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      action = u.hostname.toLowerCase();
      pa = u.searchParams.get('pa') || '';
      am = u.searchParams.get('am');
      tn = u.searchParams.get('tn') || '';
      refUrl = u.searchParams.get('url') || '';
    } catch {}
  }
  let score = 0;
  const flags = [];
  if (action === 'collect') {
    score += 45;
    flags.push({ severity: 'HIGH', title: 'Collect pull request', detail: 'Verify independently before entering UPI PIN.' });
  }
  if (/refund|cashback|prize|lottery/i.test(`${tn} ${pa}`)) {
    score += 75;
    flags.push({ severity: 'CRITICAL', title: 'Cashback/refund wording in UPI link', detail: 'Receiving money never requires entering UPI PIN.' });
  }
  if (refUrl) {
    score += 40;
    flags.push({ severity: 'HIGH', title: 'Embedded URL in UPI payload', detail: `Inspect URL carefully: ${refUrl}` });
  }
  const riskScore = Math.min(99, score);
  const verdict = riskScore >= 70 ? 'CRITICAL' : riskScore >= 35 ? 'CAUTION' : 'UNVERIFIED';
  return {
    riskScore,
    heuristicScore: riskScore,
    modelProbability: null,
    processingMode: 'browser-local',
    verdict,
    parsed: { vpa: pa || 'Invalid', amount: am ? Number(am) : null, flow: action.toUpperCase() },
    flags,
    limitations: ['Browser-local UPI syntax check does not query Radar history or verify bank account holders.']
  };
}
