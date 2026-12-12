import { analyzeMessage } from './scamAnalyzer.js';
import { buildUnifiedRiskDecision } from './riskPipeline.js';

/**
 * Separates transcript scam analysis from audio authenticity inspection,
 * and evaluates payment receipt OCR & metadata consistency without overclaiming.
 */

export function inspectVoiceDeepfake({
  transcript = '',
  durationSeconds = null,
  rmsDb = null,
  clippingRatio = null,
  modelResult = null,
  sampleLabel = ''
} = {}) {
  const flags = [];

  if (modelResult && modelResult.evaluated) {
    flags.push({
      metric: 'Voice Deepfake Classifier',
      value: `${modelResult.verdict} (Fake: ${modelResult.fakeProbability}%, Real: ${modelResult.realProbability}%)`,
      status: modelResult.fakeProbability >= 65 ? 'WARNING' : 'INFO',
      detail: `${modelResult.modelUsed}. ${modelResult.limitations?.[0] || ''}`.trim()
    });
  } else {
    flags.push({
      metric: 'Voice authenticity',
      value: modelResult?.verdict || 'Not evaluated',
      status: 'WARNING',
      detail:
        modelResult?.reason ||
        'No trained deepfake classifier was run on this input. Audio measurements cannot establish whether a voice is genuine.'
    });
  }

  if (Number.isFinite(durationSeconds) && durationSeconds > 0) {
    flags.push({
      metric: 'Audio duration',
      value: `${durationSeconds.toFixed(2)} s`,
      status: 'INFO',
      detail: 'Measured from decoded audio in the browser.'
    });
  }
  if (Number.isFinite(rmsDb)) {
    flags.push({
      metric: 'Signal level',
      value: `${rmsDb.toFixed(1)} dBFS`,
      status: rmsDb < -50 ? 'WARNING' : 'INFO',
      detail: 'Signal level reflects recording loudness, not voice cloning.'
    });
  }
  if (Number.isFinite(clippingRatio) && clippingRatio > 0.05) {
    flags.push({
      metric: 'Waveform clipping',
      value: `${Math.round(clippingRatio * 100)}%`,
      status: 'WARNING',
      detail: 'Clipped audio degrades speech analysis reliability.'
    });
  }

  // Separate transcript scam analysis from media authenticity
  const scan = analyzeMessage(transcript);
  for (const t of scan.triggers) {
    flags.push({
      metric: `Transcript: ${t.category}`,
      value: 'Fraud script signal',
      status: 'WARNING',
      detail: t.reason
    });
  }

  const riskScore = scan.verdict === 'INVALID' ? 0 : scan.riskScore;
  const syntheticProbability = modelResult?.evaluated ? modelResult.fakeProbability : null;
  const verdict = modelResult?.evaluated
    ? modelResult.verdict
    : 'INCONCLUSIVE — VOICE AUTHENTICITY UNKNOWN';

  const unified = buildUnifiedRiskDecision({
    heuristicScore: riskScore,
    modelProbability: syntheticProbability,
    triggers: flags.map((f, idx) => ({
      id: `voice_flag_${idx + 1}`,
      category: f.metric,
      severity: f.status,
      weight: f.status === 'WARNING' ? 40 : 10,
      reason: f.detail
    })),
    scamType: verdict,
    processingMode: 'hosted',
    verdictOverride: verdict,
    limitations: modelResult?.limitations || [
      'Transcript scam risk and vocal deepfake inference are separate measurements.',
      'KAVACH never fabricates voice deepfake probabilities when a model is absent or audio quality fails.'
    ],
    baseActions: scan.recommendedActions
  });

  return {
    ...unified,
    mode: 'voice-deepfake',
    sampleLabel,
    syntheticProbability,
    modelProbability: syntheticProbability,
    modelUsed: modelResult?.modelUsed || null,
    transcriptRiskScore: riskScore,
    riskScore,
    verdict,
    flags
  };
}

export function inspectPaymentReceipt({
  utr = '',
  metadataEditor = '',
  claimedAmount = null,
  ocrExtractedAmount = null,
  timestampText = '',
  paymentStatus = '',
  payeeName = '',
  payeeVpa = '',
  blurVariance = null,
  ocrConfidence = null,
  ocrEngine = '',
  ocrStatus = 'manual'
} = {}) {
  const flags = [];
  let riskScore = 0;
  const add = (weight, metric, value, detail, status = 'WARNING') => {
    riskScore += weight;
    flags.push({ metric, value, status, detail });
  };

  const cleanUtr = typeof utr === 'string' ? utr.trim() : '';
  if (!cleanUtr) {
    add(0, 'Reference (UTR)', 'Not found', 'Missing or unreadable reference is insufficient evidence; verify manually or re-upload a clearer screenshot.');
  } else if (!/^\d{12}$/.test(cleanUtr)) {
    add(35, 'Reference format', cleanUtr, 'Authentic Indian UPI UTRs are 12 numeric digits. Unexpected format requires bank-statement verification.');
  } else if (/(\d)\1{5,}|012345|123456|234567|345678|456789|987654|876543|765432|654321|000000/.test(cleanUtr)) {
    add(45, 'UTR pattern check', cleanUtr, 'Sequential or repeated digits detected in 12-digit reference; common in synthetic test/generator receipts.');
  } else {
    flags.push({
      metric: 'Reference format',
      value: '12 digits',
      status: 'INFO',
      detail: 'Matches standard 12-digit UPI format; format alone never proves settlement.'
    });
  }

  const cleanStatus = String(paymentStatus || '').trim();
  if (/^(failed|pending|processing|declined|cancelled)$/i.test(cleanStatus)) {
    add(50, 'Payment status consistency', cleanStatus, `Receipt text indicates "${cleanStatus}" rather than settled payment. Do not release goods.`);
  } else if (cleanStatus && cleanStatus !== 'Unknown') {
    flags.push({
      metric: 'OCR payment status',
      value: cleanStatus,
      status: 'INFO',
      detail: 'Machine-read text only; screenshots can display "Completed" without real bank credit.'
    });
  }

  if (Number.isFinite(claimedAmount)) {
    if (claimedAmount <= 0) {
      add(25, 'Amount consistency', `₹${claimedAmount}`, 'Zero or negative payment amount is inconsistent with valid settlement.');
    } else if (claimedAmount > 100000) {
      add(15, 'High-value UPI check', `₹${claimedAmount}`, 'Exceeds typical standard P2P ₹1,00,000 UPI cap; verify bank settlement directly.');
    } else {
      flags.push({
        metric: 'OCR amount',
        value: `₹${claimedAmount}`,
        status: 'INFO',
        detail: 'Machine-read text; verify credit in your bank or merchant app.'
      });
    }
  }

  if (Number.isFinite(claimedAmount) && Number.isFinite(ocrExtractedAmount) && Math.abs(claimedAmount - ocrExtractedAmount) > 1) {
    add(
      45,
      'Amount mismatch (Claimed vs OCR)',
      `₹${claimedAmount} vs ₹${ocrExtractedAmount}`,
      'Entered amount differs from OCR-read figure on the receipt screenshot. Inspect both carefully.'
    );
  }

  if (timestampText) {
    const dateMatch = String(timestampText).match(/\b(\d{1,2})[/-](\d{1,2})[/-](\d{2,4})\b/);
    let futureFlag = false;
    if (dateMatch) {
      const d = Number(dateMatch[1]);
      const m = Number(dateMatch[2]);
      let y = Number(dateMatch[3]);
      if (y < 100) y += 2000;
      const parsedDate = new Date(y, m - 1, d);
      if (m < 1 || m > 12 || d < 1 || d > 31 || parsedDate.getTime() > Date.now() + 2 * 86400000) {
        futureFlag = true;
      }
    }
    if (futureFlag) {
      add(25, 'Date / timestamp consistency', timestampText, 'Receipt date appears invalid or in the future relative to current clock.');
    } else {
      flags.push({ metric: 'OCR date/time', value: timestampText, status: 'INFO', detail: 'Machine-read text; not independently verified.' });
    }
  }

  if (payeeName || payeeVpa) {
    flags.push({
      metric: 'OCR Payee details',
      value: [payeeName, payeeVpa].filter(Boolean).join(' • '),
      status: 'INFO',
      detail: 'Extracted payee details; confirm against your own UPI account history.'
    });
  }

  if (Number.isFinite(blurVariance) && blurVariance < 22) {
    add(10, 'Image sharpness (blur check)', `Low (${Math.round(blurVariance)})`, 'Low sharpness can hide visual edits and lower OCR accuracy.');
  }

  if (Number.isFinite(ocrConfidence)) {
    flags.push({
      metric: 'OCR confidence',
      value: `${ocrConfidence}% (${ocrEngine || 'OCR'})`,
      status: ocrConfidence < 60 ? 'WARNING' : 'INFO',
      detail: ocrConfidence < 60 ? 'Low OCR confidence; inspect and correct extracted fields manually.' : 'Tesseract word confidence average.'
    });
  }

  if (metadataEditor) {
    add(
      20,
      'Metadata / editor note',
      metadataEditor,
      'Editing metadata is a warning indicator, not proof of forgery; metadata can be stripped by messaging apps or added legitimately.'
    );
  }

  if (ocrStatus === 'unavailable') {
    add(0, 'OCR', 'Unavailable', 'Enter visible reference, amount, and status manually.');
  }

  const clampedScore = Math.min(99, riskScore);
  const unified = buildUnifiedRiskDecision({
    heuristicScore: clampedScore,
    modelProbability: null,
    triggers: flags.map((f, idx) => ({
      id: `receipt_flag_${idx + 1}`,
      category: f.metric,
      severity: f.status,
      weight: f.status === 'WARNING' ? 30 : 5,
      reason: f.detail
    })),
    scamType: 'Payment receipt consistency audit',
    processingMode: 'hosted',
    verdictOverride: 'PAYMENT NOT VERIFIED',
    limitations: [
      'OCR extraction and image heuristics cannot prove a receipt is authentic or settled in your bank account.'
    ],
    baseActions: [
      'Verify actual fund credit inside your official bank passbook or merchant UPI dashboard before releasing goods.'
    ]
  });

  return {
    ...unified,
    mode: 'receipt-tamper',
    utr: cleanUtr || 'N/A',
    tamperProbability: null,
    riskScore: clampedScore,
    verdict: 'PAYMENT NOT VERIFIED',
    flags
  };
}
