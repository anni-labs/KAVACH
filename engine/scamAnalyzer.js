/**
 * KAVACH Multilingual Scam & Voice Transcript Analyzer
 * Detects Digital Arrest, Phishing, OTP/PIN/Screen-Share, Fake Employment,
 * Investment/Crypto Fraud, Family Impersonation, Courier/Customs, Student,
 * and Customer-Support Fraud across English, Hindi, Marathi, and Hinglish.
 */

import { inspectUrlsLocally } from './urlInspector.js';
import { buildUnifiedRiskDecision, LOW_RISK_VERDICT } from './riskPipeline.js';

const SIGNAL_RULES = [
  {
    id: 'digital_arrest',
    category: 'Digital Arrest / Authority Coercion',
    weight: 42,
    patterns: [
      /\bdigital\s*arrest\b/i,
      /\bED\b/,
      /\b(cbi|ncb|enforcement\s*directorate|cyber\s*cell|crime\s*branch|narcotics|customs|fedex\s*parcel|mumbai\s*police|delhi\s*police)\b/i,
      /\b(stay\s*on\s*(video|skype|whatsapp)|do\s*not\s*disconnect|camera\s*on|under\s*surveillance|arrest\s*warrant)\b/i,
      /\b(rbi\s*verification|supreme\s*court\s*order|money\s*laundering|aadhaar\s*(linked|seized|blocked)|escrow\s*account)\b/i,
      /(गिरफ्तार|डिजिटल\s*अरेस्ट|डिजिटल\s*अटकेत|पुलिस|सीबीआई|सीबीआय\s*अधिकारी|सीधा\s*वीडियो|पोलीस\s*ठाणे|अटक\s*वॉरंट|नाहीतर\s*अटक|मनी\s*लाँड्रिंग|नार्कोटिक्स\s*पार्सल|तपासणीसाठी\s*पैसे)/i,
      /\b(giraftar|thana|warrant|video\s*call\s*par\s*raho|kisi\s*ko\s*mat\s*batana|ataak)\b/i
    ],
    reason: 'Impersonates law enforcement or regulators to isolate you on video and coerce verification transfers.',
    action: 'Disconnect immediately. Indian police and courts never conduct "Digital Arrest" over video calls.'
  },
  {
    id: 'credential_screenshare',
    category: 'OTP / PIN / Remote Screen-Share Trap',
    weight: 75,
    patterns: [
      /\b(share\s*(your\s*)?(?:\d+-digit\s*)?(otp|pin|mpin|upi\s*pin|cvv|password)|tell\s*me\s*the\s*code)\b/i,
      /\b(anydesk|teamviewer|quicksupport|rustdesk|airdroid|screen\s*share)\b/i,
      /\.(apk|exe|msi)(?:\b|[?#]|$)/i,
      /\b(enter\s*(your\s*)?(?:upi\s*)?pin\s*to\s*(receive|claim|get)|enter\s*card\s*cvv)\b/i,
      /(ओटीपी|पिन\s*डालें|पिन\s*नंबर\s*सांगा|स्क्रीन\s*शेयर|स्क्रीन\s*शेअरिंग|एनीडेस्क|टीमव्यूअर|रस्टडेस्क|ओटीपी\s*(?:सांगा|शेअर\s*करा|बताएं)|क्यूआर\s*कोड\s*स्कॅन)/i,
      /(?:पिन(?:\s*नंबर)?|ओटीपी|पासवर्ड)[^\n]{0,45}?(?:शेअर\s*करा|सांगा|बताएं|पाठवा)/i,
      /\b(otp\s*(batao|bhejo|sanga)|pin\s*(dalo|taka|sanga))\b/i
    ],
    reason: 'Asks for OTP, UPI PIN, CVV, or remote-access apps (AnyDesk/APK). Legitimate support never needs a PIN or screen share.',
    action: 'Never share OTP, UPI PIN, CVV, or install AnyDesk/QuickSupport/unknown APK files.'
  },
  {
    id: 'urgency_coercion',
    category: 'Artificial Urgency & Panic Trigger',
    weight: 22,
    patterns: [
      /\b(within\s*\d+\s*(min|minute|minutes|hour|hours)|tonight|immediately|urgent|urgently|last\s*warning|final\s*notice)\b/i,
      /\b(account\s*(will\s*be\s*)?(blocked|suspended|frozen|closed)|sim\s*(will\s*be\s*)?(deactivat|block)|power\s*(cut|disconnect)|blacklisted)\b/i,
      /\b(kyc\s*(expired|pending|update|suspend)|electricity\s*bill\s*not\s*updated)\b/i,
      /(ब्लॉक|बंद\s*हो\s*जायेगा|खाते\s*बंद\s*होईल|सिम\s*कार्ड\s*बंद|बिजली\s*कटेगी|तुरंत|केवाईसी|केवायसी\s*अपूर्ण|अंतिम\s*ताकीद|तात्काळ|वीज\s*पुरवठा\s*खंडित|आज\s*रात्री\s*बंद)/i,
      /\b(turant|aaj\s*raat|band\s*ho\s*jayega|bijli\s*kat|tatkal|lagech)\b/i
    ],
    reason: 'Creates artificial time-pressure (midnight suspension / power cut) to prevent independent verification.',
    action: 'Pause and verify directly inside your official bank, telecom, or utility app.'
  },
  {
    id: 'greed_bait',
    category: 'Fake Refund / Cashback / Employment Task Bait',
    weight: 48,
    patterns: [
      /\b(won\s*(a\s*)?(lottery|prize|reward)|cashback\s*of|claim\s*refund|scan\s*(qr|code)\s*to\s*receive|tax\s*refund\s*of)\b/i,
      /\b(?:lucky\s*draw|kbc\b|lottery|prize)[^\n]{0,120}?\b(?:processing\s*fee|registration\s*fee|jeete|claim\s*fee|bhejein|pay)\b/i,
      /\b(part[\s-]*time\s*job|like\s*youtube\s*video|prepaid\s*task|guaranteed\s*daily\s*income|vip\s*merchant\s*task)\b/i,
      /\b(telegram\s*task|liking\s*youtube\s*videos|security\s*deposit\s*for\s*id|laptop\s*dispatch\s*&\s*background\s*verification\s*fee)\b/i,
      /(कैशबैक|इनाम|लॉटरी|रिफंड\s*पाने\s*के\s*लिए|बक्षीस|टास्क\s*पूरा\s*करें|लाखो\s*रुपये\s*जिंकले|प्रीपेड\s*टास्क|टेलीग्राम\s*टास्क|वर्क\s*फ्रॉम\s*होम)/i
    ],
    reason: 'Lures victims with effortless job payouts, upfront deposits, or cashback refunds that convert into UPI/advance-fee fraud.',
    action: 'Never pay registration deposits, verification fees, or prepaid task amounts to receive income or refunds.'
  },
  {
    id: 'investment_fraud',
    category: 'Investment / Crypto / Stock Tip Fraud',
    weight: 50,
    patterns: [
      /\b(double\s*your\s*money|guaranteed\s*\d+%\s*(profit|return)|upper[\s-]*circuit|pre[\s-]*ipo\s*allotment|trading\s*pool|ai\s*arbitrage\s*bot|crypto\s*bonus)\b/i,
      /\b(vip\s*(?:institutional\s*)?stock\s*tips|lock\s*guaranteed\s*listing\s*gains)\b/i,
      /(पक्की\s*कमाई|दोगुना\s*पैसा|दुप्पट\s*पैसे|हमखास\s*नफा|ट्रेडिंग\s*ग्रुप)/i
    ],
    reason: 'Promises guaranteed high returns or exclusive trading/IPO pools—hallmarks of pig-butchering and advance-fee scams.',
    action: 'Verify investment platforms on SEBI official registries; guaranteed multi-bagger returns are fraudulent.'
  },
  {
    id: 'courier_customs',
    category: 'Courier / Customs Parcel Scam',
    weight: 45,
    patterns: [
      /\b(?:dhl|fedex|indiapost|bluedart|courier|parcel|package)\b[^\n]{0,200}?\b(?:customs|clearance\s*(?:penalty|fee)|re[\s-]*delivery\s*fee|illegal\s*parcel|seized)\b/i,
      /(कस्टममध्ये\s*अडकले|कस्टम\s*शुल्क|पार्सल\s*(?:पकड़ा\s*गया|जप्त)|पोलिस\s*कारवाई)/i
    ],
    reason: 'Claims a parcel is stuck in customs or requires a small re-delivery fee to steal card details or extort victims.',
    action: 'Check tracking directly on the official courier website; couriers never demand clearance penalties via SMS links.'
  },
  {
    id: 'student_fraud',
    category: 'Student Scholarship / Exam / Hostel Scam',
    weight: 45,
    patterns: [
      /\b(?:scholarship|hostel\s*security\s*deposit|admit\s*card|hall\s*ticket)\b[^\n]{0,200}?\b(?:verification\s*(?:&|and)?\s*registration\s*fee|qr\s*scan|collect\s*request|late\s*fee|suspended)\b/i
    ],
    reason: 'Targets students with fake scholarship grants, admit-card panic, or hostel deposit refunds requiring upfront fees or UPI PINs.',
    action: 'Confirm directly with your university office or official National Scholarship Portal (.gov.in).'
  },
  {
    id: 'extortion_sextortion',
    category: 'Sextortion / Instant-Loan Extortion Blackmail',
    weight: 70,
    patterns: [
      /(?:video\s*record|morphed\s*photo|leak[^\n]{0,40}?(?:photo|video|contact)|वीडियो\s*रिकॉर्ड|सोशल\s*मीडिया[^\n]{0,40}?(?:भेज|वायरल)|फोटो\s*व्हायरल)[^\n]{0,160}?(?:pay|transfer|charge|contact|पैसे\s*(?:ट्रांसफर|ट्रान्सफर|भेज|दे|पाठवा)|file\s*charge)/i,
      /\b(?:instant\s*loan|loan\s*app)[^\n]{0,160}?(?:leak|morphed|contacts|file\s*charge)/i
    ],
    reason: 'Threatens social-media exposure, morphed photos, or video leaks unless payment or fees are transferred.',
    action: 'Do not pay blackmail demands. Preserve screenshots, block contacts, and report via cybercrime.gov.in or 1930.'
  }
];

export function extractEntities(rawText) {
  const text = String(rawText || '');
  const atTokens = [...new Set(text.match(/\b[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}\b/g) || [])];
  const upis = [];
  const emails = [];
  for (const tok of atTokens) {
    const domain = tok.split('@')[1] || '';
    if (domain.includes('.')) {
      emails.push(tok);
    } else if (/^[a-zA-Z0-9]{2,32}$/.test(domain)) {
      upis.push(tok);
    }
  }

  const phonesSet = new Set();
  const phoneRegex = /(?:^|[^\d])((?:\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5})(?!\d)/g;
  let pm;
  while ((pm = phoneRegex.exec(text)) !== null) {
    phonesSet.add(pm[1].trim());
  }

  const { urls } = inspectUrlsLocally(text);
  return {
    upis,
    emails,
    phones: [...phonesSet],
    urls: urls.filter((u) => !emails.some((e) => e.toLowerCase() === u.toLowerCase()))
  };
}

function buildLocalizedCopy(verdict, riskScore, scamType) {
  if (verdict === 'CRITICAL') {
    return {
      en: {
        headline: `HIGH RISK WARNING (${riskScore}/100) — ${scamType}`,
        advice: 'STOP! Strong fraud indicators detected. Disconnect immediately, never share OTP/PIN, and confirm independently.',
        spoken: `Warning! High risk ${scamType} detected. Do not share OTP, do not enter UPI PIN, and do not transfer any money.`
      },
      hi: {
        headline: `खतरनाक स्कैम अलर्ट (${riskScore}/100) — ${scamType}`,
        advice: 'रुकें! मजबूत फ्रॉड संकेत मिले हैं। तुरंत संपर्क बंद करें, OTP/PIN साझा न करें और स्वतंत्र रूप से पुष्टि करें।',
        spoken: 'सावधान! यह एक खतरनाक स्कैम हो सकता है। कृपया अपना ओटीपी या यूपीआई पिन किसी को न बताएं और कोई पैसा न भेजें।'
      },
      mr: {
        headline: `धोकादायक स्कॅम अलर्ट (${riskScore}/100) — ${scamType}`,
        advice: 'थांबा! फसवणुकीचे स्पष्ट संकेत आढळले आहेत. संपर्क बंद करा, OTP/PIN शेअर करू नका आणि खात्री करा.',
        spoken: 'सावधान! हा धोकादायक स्कॅम असू शकतो. कृपया ओटीपी किंवा यूपीआय पिन शेअर करू नका आणि पैसे पाठवू नका.'
      }
    };
  }

  if (verdict === 'CAUTION') {
    return {
      en: {
        headline: `SUSPICIOUS ACTIVITY (${riskScore}/100) — Verify Before Acting`,
        advice: 'Unusual urgency, financial request, or unverified URL detected. Confirm via official app or known number.',
        spoken: 'Caution! This message looks suspicious. Please verify with your family member before taking any action.'
      },
      hi: {
        headline: `संदिग्ध गतिविधि (${riskScore}/100) — जांच के बिना आगे न बढ़ें`,
        advice: 'असत्यापित लिंक या जल्दबाजी का दबाव देखा गया। आधिकारिक ऐप या ज्ञात नंबर से पुष्टि करें।',
        spoken: 'सावधान रहें! यह संदेश संदिग्ध लग रहा है। कृपया आगे बढ़ने से पहले परिवार से पुष्टि करें।'
      },
      mr: {
        headline: `संशयास्पद संदेश (${riskScore}/100) — खात्री केल्याशिवाय कृती करू नका`,
        advice: 'अधिकृत बँक ॲपवरून तपासल्याशिवाय कोणतीही लिंक उघडू नका किंवा पैसे पाठवू नका.',
        spoken: 'सावधान रहा! हा संदेश संशयास्पद आहे. कृपया कुटुंबातील सदस्याची मदत घ्या.'
      }
    };
  }

  return {
    en: {
      headline: `LOW RISK (${riskScore}/100) — No Known Scam Patterns (Not Verified Safe)`,
      advice: 'No known rule matched. Legitimacy is NOT guaranteed—never share OTP, PIN, or transfer money without verifying.',
      spoken: 'No known scam indicators detected, though legitimacy is not guaranteed.'
    },
    hi: {
      headline: `कम जोखिम (${riskScore}/100) — कोई ज्ञात पैटर्न नहीं (सुरक्षित प्रमाणित नहीं)`,
      advice: 'कोई ज्ञात फ्रॉड पैटर्न नहीं मिला, लेकिन यह सुरक्षित होने की गारंटी नहीं है। OTP/PIN कभी साझा न करें।',
      spoken: 'कोई ज्ञात स्कैम संकेत नहीं मिला; संदेश की पूर्ण पुष्टि नहीं हुई है।'
    },
    mr: {
      headline: `कमी धोका (${riskScore}/100) — ज्ञात पॅटर्न नाही (सुरक्षित असल्याची खात्री नाही)`,
      advice: 'कोणताही ज्ञात स्कॅम पॅटर्न आढळला नाही, परंतु सुरक्षिततेची हमी नाही. OTP किंवा PIN शेअर करू नका.',
      spoken: 'कोणतेही ज्ञात स्कॅम संकेत नाहीत; संदेशाची खात्री झालेली नाही.'
    }
  };
}

export function analyzeMessage(rawText, radarRecords = []) {
  const text = typeof rawText === 'string'
    ? rawText.normalize('NFKC').replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').slice(0, 20000).trim()
    : '';
  const scanText = text
    .replace(
      /\b(?:do not|don['’]?t|never)\s+(?:asks?\s+for|share)\s+(?:your\s+)?(?:otp|pin|upi\s*pin|password)\b/gi,
      'security reminder'
    )
    .replace(/(?:otp|पिन|ओटीपी)[^\n]{0,30}?(?:नहीं\s*(?:मांगता|पूछता)|मागत\s*नाही|शेअर\s*करू\s*नका)/gi, 'security reminder');

  if (!text) {
    return {
      ...buildUnifiedRiskDecision({
        heuristicScore: 0,
        verdictOverride: 'INVALID',
        scamType: 'Empty Input',
        baseActions: ['Paste a message, URL, or transcript before analyzing.']
      }),
      triggers: [],
      highlightedTokens: [],
      communityHits: [],
      entities: { upis: [], emails: [], phones: [], urls: [] },
      localized: Object.fromEntries(
        ['en', 'hi', 'mr'].map((k) => [
          k,
          { headline: 'Insufficient input', advice: 'Enter a message to analyze.', spoken: 'Enter a message to analyze.' }
        ])
      ),
      shouldAlertGuardian: false
    };
  }

  let score = 0;
  const triggers = [];
  const recommendedActions = new Set();
  const highlightedTokens = new Set();

  for (const rule of SIGNAL_RULES) {
    let matchedRule = false;
    for (const pattern of rule.patterns) {
      const globalPat = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`);
      for (const m of scanText.matchAll(globalPat)) {
        matchedRule = true;
        highlightedTokens.add(m[0]);
      }
    }
    if (matchedRule) {
      score += rule.weight;
      triggers.push({
        id: rule.id,
        category: rule.category,
        weight: rule.weight,
        reason: rule.reason
      });
      if (rule.action) recommendedActions.add(rule.action);
    }
  }

  const entities = extractEntities(text);

  // Family / Medical emergency + money transfer context
  const emergencyContext =
    /(?:hospital|accident|emergency|operation|अस्पताल|अपघात|रुग्णालय|ऑपरेशन)/i.test(text) &&
    /(?:send|transfer|pay|urgently|भेज|भेजें|पाठव|पैसे)/i.test(text);
  const authorityMoneyRequest =
    /(?:gift\s*cards|stuck\s*in\s*a\s*board\s*meeting|confidential\s*client)/i.test(text) &&
    /(?:send|transfer|pay)/i.test(text);

  if (emergencyContext || authorityMoneyRequest) {
    score += 50;
    triggers.push({
      id: 'emergency_payment',
      category: 'Emergency / Impersonation Payment Request',
      weight: 50,
      reason: 'Urgent crisis or authority request demanding immediate money merits out-of-band callback verification.'
    });
    recommendedActions.add('Call the person back on their existing saved phone number before transferring money.');
  }

  // Local URL structural inspection (never visits submitted URLs)
  const urlInspection = inspectUrlsLocally(text);
  if (urlInspection.flagged.length > 0) {
    score += 40;
    for (const item of urlInspection.flagged) {
      highlightedTokens.add(item.url);
    }
    const reasonSummary = urlInspection.flagged
      .map((f) => `${f.host || f.url}: ${f.reasons.join(', ')}`)
      .slice(0, 2)
      .join(' | ');
    triggers.push({
      id: 'url_structure',
      category: 'Suspicious / Unverified URL Structure',
      weight: 40,
      reason: `${reasonSummary}. Submitted URLs are inspected structurally offline and never fetched.`
    });
    recommendedActions.add('Do not open unverified links; navigate manually to the official domain or app.');
  }

  // Cross-reference Radar records accurately
  const normalizePhone = (value) => String(value || '').replace(/\D/g, '').slice(-10);
  const normalizeUrl = (value) => {
    try {
      const u = new URL(/^https?:\/\//i.test(value) ? value : `https://${value}`);
      return u.hostname.toLowerCase() + u.pathname.replace(/\/$/, '');
    } catch {
      return '';
    }
  };

  const communityHits = (Array.isArray(radarRecords) ? radarRecords : []).filter((rec) => {
    const id = String(rec?.identifier || '').trim();
    if (!id) return false;
    if (rec.type === 'phone') {
      const targetPhone = normalizePhone(id);
      return targetPhone.length === 10 && entities.phones.some((v) => normalizePhone(v) === targetPhone);
    }
    if (rec.type === 'upi') return entities.upis.some((v) => v.toLowerCase() === id.toLowerCase());
    if (rec.type === 'url') {
      const norm = normalizeUrl(id);
      return norm && entities.urls.some((v) => normalizeUrl(v) === norm);
    }
    return false;
  });

  for (const hit of communityHits) {
    score = Math.max(score, hit.demo ? 85 : 40);
    highlightedTokens.add(hit.identifier);
    triggers.unshift({
      id: `radar_${hit.id}`,
      category: hit.demo ? 'Illustrative radar match (Demo)' : 'Unverified local report',
      weight: hit.demo ? 85 : 40,
      reason: 'A matching radar record is a warning indicator, not independent proof of fraud.'
    });
  }

  if (triggers.length >= 3) score += 10;

  const riskScore = Math.max(2, Math.min(99, score));
  const verdict = riskScore >= 70 ? 'CRITICAL' : riskScore >= 20 ? 'CAUTION' : LOW_RISK_VERDICT;
  const scamType = triggers[0]?.category || 'No known indicators detected';

  if (recommendedActions.size === 0) {
    recommendedActions.add('Even when no known scam pattern is detected, verify the sender independently and never share OTP/PIN.');
  }

  const unified = buildUnifiedRiskDecision({
    heuristicScore: riskScore,
    modelProbability: null,
    triggers,
    entities,
    scamType,
    processingMode: 'hosted',
    baseActions: [...recommendedActions]
  });

  return {
    ...unified,
    triggers,
    highlightedTokens: [...highlightedTokens],
    communityHits,
    entities,
    urlAnalysis: urlInspection.flagged,
    localized: buildLocalizedCopy(verdict, riskScore, scamType),
    shouldAlertGuardian: riskScore >= 75
  };
}
