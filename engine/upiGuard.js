/**
 * Local UPI risk screening.
 * Validates UPI URI syntax strictly, detects Collect/Cashback traps and brand mismatches,
 * and explicitly never claims official merchant verification or initiates payments.
 */

import { buildUnifiedRiskDecision } from './riskPipeline.js';
import { inspectUrlsLocally } from './urlInspector.js';

export const isVpa = (s) => typeof s === 'string' && /^[a-z0-9][a-z0-9._-]{1,254}@[a-z0-9]{2,64}$/i.test(s);

export function parseUpiPayload(rawInput) {
  const input = typeof rawInput === 'string' ? rawInput.trim() : '';
  const out = { isUri: false, action: 'pay', pa: input, pn: '', am: null, tn: '', mc: '', mode: '', refUrl: '', error: null };
  if (/^upi:\/\//i.test(input)) {
    out.isUri = true;
    try {
      const url = new URL(input);
      const p = url.searchParams;
      out.action = url.hostname.toLowerCase();
      if (
        !['pay', 'collect'].includes(out.action) ||
        (url.pathname && url.pathname !== '/') ||
        url.username ||
        url.password ||
        url.port ||
        url.hash
      ) {
        throw Error('Unsupported payment URI');
      }
      for (const key of new Set(p.keys())) {
        if (p.getAll(key).length > 1) throw Error('Duplicate payment parameters');
      }
      for (const key of ['pa', 'pn', 'tn', 'mc', 'mode']) out[key] = (p.get(key) || '').trim();
      out.refUrl = (p.get('url') || '').trim();
      if (p.has('am')) {
        const amount = p.get('am');
        if (!/^\d+(?:\.\d{1,2})?$/.test(amount) || !Number.isFinite(+amount) || +amount <= 0) {
          throw Error('Amount must be positive with at most two decimals');
        }
        out.am = +amount;
      }
      if (p.has('cu') && p.get('cu') !== 'INR') throw Error('Unsupported currency');
    } catch (e) {
      out.error = e.message;
    }
  }
  if (!isVpa(out.pa)) out.error ||= 'Enter a complete valid-format UPI ID or payment QR payload';
  return out;
}

export function checkUpiPayment({ payload, claimedReason = '', flowType = 'pay' }, radarRecords = []) {
  const p = parseUpiPayload(payload);
  const flags = [];
  let score = 0;
  const flag = (weight, severity, title, detail) => {
    score += weight;
    flags.push({ severity, title, detail });
  };

  const collect = flowType === 'collect' || p.action === 'collect' || p.mode === '04' || /collect/i.test(p.mode);
  const parsed = {
    vpa: p.error ? 'Invalid input' : p.pa,
    payeeName: p.pn || 'Not verified',
    amount: p.am,
    note: p.tn || claimedReason || 'No note',
    flow: collect ? 'COLLECT (Pull Request)' : 'PAY (Push Transfer)'
  };

  if (p.error || !['pay', 'collect'].includes(flowType)) {
    return {
      parsed,
      riskScore: 0,
      verdict: 'INVALID',
      flags: [{ severity: 'CAUTION', title: 'Invalid payment data', detail: p.error || 'Invalid payment flow' }],
      communityReports24h: 0,
      coolDownSeconds: 0,
      shouldAlertGuardian: false
    };
  }

  const note = `${p.tn} ${claimedReason}`;
  const receiving = /refund|cashback|prize|lottery|receive|credit|olx|advance|scholarship|रिफंड|कैशबैक|परतावा|पैसे मिळ|पैसे पाने/i.test(note);

  if (collect && receiving) {
    flag(85, 'CRITICAL', 'Collect request claims incoming money', 'Do not approve: a collect request can debit your account.');
  } else if (collect) {
    flag(45, 'HIGH', 'Collect request', 'Confirm independently before approving a debit request.');
  } else if (receiving) {
    flag(75, 'CRITICAL', 'Payment link claims incoming money', 'A payment QR or link is not required to receive a refund. Check the request in your bank app.');
  }

  const vpaLocal = p.pa.split('@')[0] || '';
  if (/refund|cashback|support|helpdesk|kyc|customercare|lottery|prize|claim|verify|officer|cyber|billpay/i.test(vpaLocal)) {
    flag(35, 'HIGH', 'Unverified support or incentive wording in UPI handle', 'Handle wording is self-chosen and is not proof of organization identity.');
  }

  const brand = /amazon|flipkart|msedcl|bescom|sbi|hdfc|icici|axis|rbi|trai|police|jio|airtel/i.exec(`${note} ${vpaLocal}`);
  if (brand && p.pn && !p.pn.toLowerCase().includes(brand[0].toLowerCase())) {
    flag(40, 'HIGH', 'Claimed organization differs from payload name', 'The payee name in a QR payload is self-supplied and does not match the claimed brand.');
  }

  if (p.am && p.am >= 20000) {
    flag(15, 'CAUTION', 'High-value transaction', `Amount ₹${p.am} warrants double-checking payee identity in your official UPI app.`);
  }

  if (p.refUrl) {
    const urlCheck = inspectUrlsLocally(p.refUrl);
    if (urlCheck.flagged.length > 0) {
      flag(40, 'HIGH', 'Suspicious embedded reference URL in UPI QR', `Reference URL flagged locally: ${urlCheck.flagged[0].reasons.join(', ')}`);
    } else {
      flag(15, 'CAUTION', 'Embedded reference URL present', 'Verify invoice URL independently before opening.');
    }
  }

  const hit = (Array.isArray(radarRecords) ? radarRecords : []).find(
    (r) => r.type === 'upi' && String(r.identifier || '').toLowerCase() === p.pa.toLowerCase()
  );
  if (hit) {
    flag(
      hit.demo ? 80 : 40,
      'HIGH',
      hit.demo ? 'Illustrative radar match (Demo)' : 'Unverified local report',
      'A report is a warning indicator, not independent proof of fraud. Verify independently.'
    );
  }

  const riskScore = Math.min(99, score);
  const verdict = riskScore >= 70 ? 'CRITICAL' : riskScore >= 35 ? 'CAUTION' : 'UNVERIFIED';
  flags.push({
    severity: 'CAUTION',
    title: 'Payee identity not verified',
    detail: 'Confirm the payee and amount in your official UPI app. KAVACH cannot verify bank ownership or block payment.'
  });

  const unified = buildUnifiedRiskDecision({
    heuristicScore: riskScore,
    modelProbability: null,
    triggers: flags.map((f, idx) => ({
      id: `upi_flag_${idx + 1}`,
      category: f.title,
      severity: f.severity,
      weight: f.severity === 'CRITICAL' ? 75 : f.severity === 'HIGH' ? 40 : 15,
      reason: f.detail
    })),
    entities: { upis: [parsed.vpa], urls: p.refUrl ? [p.refUrl] : [] },
    scamType: flags[0]?.title || 'UPI screening',
    processingMode: 'hosted',
    verdictOverride: verdict,
    limitations: ['KAVACH cannot verify NPCI bank ownership or cancel/block real bank transactions.'],
    baseActions: [
      'Remember: receiving money via UPI NEVER requires entering your UPI PIN or scanning a payment QR.',
      'Confirm the registered banking name shown inside your official UPI app before authorizing.'
    ]
  });

  return {
    ...unified,
    parsed,
    riskScore,
    verdict,
    communityReports24h: hit?.reports24h || 0,
    coolDownSeconds: verdict === 'CRITICAL' ? 15 : verdict === 'CAUTION' ? 6 : 0,
    shouldAlertGuardian: riskScore >= 75,
    flags
  };
}
