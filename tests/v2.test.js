import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { analyzeMessage } from '../engine/scamAnalyzer.js';
import { LOW_RISK_VERDICT } from '../engine/riskPipeline.js';
import { checkUpiPayment } from '../engine/upiGuard.js';
import { inspectPaymentReceipt, inspectVoiceDeepfake } from '../engine/deepfakeInspector.js';
import { extractReceiptFields } from '../engine/ocrInspector.js';
import { inspectUrlsLocally, isOfficialDomain } from '../engine/urlInspector.js';
import { redactSensitiveData } from '../db/privacy.js';
import { validateGeminiPayload, optionalGeminiAnalyze } from '../engine/geminiClient.js';
import { validateAudioQuality, classifyAudioDeepfake } from '../engine/audioDeepfakeModel.js';
import { FRAUD_GYM_SCENARIOS } from '../engine/fraudGym.js';
import { buildIncidentPdf } from '../engine/pdfReport.js';
import { createAppServer } from '../server.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('Expanded 44+ threat examples dataset uses synthetic identifiers and evaluates live', async () => {
  const examples = JSON.parse(await fs.readFile(path.join(root, 'data', 'threat-examples.json'), 'utf8'));
  assert.ok(Array.isArray(examples) && examples.length >= 40, `Expected >=40 examples, got ${examples.length}`);

  let legitChecked = 0;
  let threatsFlagged = 0;

  for (const ex of examples) {
    assert.ok(ex.id && ex.category && ex.title && ex.mode);
    if (ex.mode === 'msg') {
      const res = analyzeMessage(ex.text);
      assert.ok(typeof res.riskScore === 'number');
      if (ex.category === 'legitimate') {
        assert.equal(res.verdict, LOW_RISK_VERDICT, `Legitimate example ${ex.id} false-flagged: ${res.riskScore}`);
        legitChecked++;
      } else if (res.riskScore >= 40) {
        threatsFlagged++;
      }
    } else if (ex.mode === 'upi') {
      const res = checkUpiPayment({ payload: ex.payload, flowType: ex.flow || 'pay', claimedReason: ex.reason || '' });
      assert.ok(typeof res.riskScore === 'number');
      if (ex.category === 'legitimate') {
        assert.ok(res.riskScore < 70);
        legitChecked++;
      } else if (res.riskScore >= 40) {
        threatsFlagged++;
      }
    } else if (ex.mode === 'df-receipt' || ex.mode === 'receipt') {
      const res = inspectPaymentReceipt({
        utr: ex.utr || '',
        metadataEditor: ex.editor || '',
        claimedAmount: ex.claimedAmount ?? null,
        paymentStatus: ex.paymentStatus || ''
      });
      assert.equal(res.verdict, 'PAYMENT NOT VERIFIED');
      if (ex.category === 'legitimate') {
        assert.equal(res.riskScore, 0);
        legitChecked++;
      } else if (res.riskScore >= 25) {
        threatsFlagged++;
      }
    }
  }

  assert.ok(legitChecked >= 5, 'Must verify at least 5 legitimate baseline messages');
  assert.ok(threatsFlagged >= 34, `Expected threats flagged cleanly, got ${threatsFlagged}`);
});

test('Sensitive data redactor masks phones, emails, 12-digit IDs, accounts, and OTP/PIN values', () => {
  const raw = 'Call +91-9876543210 or mail user.demo@example.com with UTR 434612345678, A/c 1234567890123 and OTP 445566.';
  const redacted = redactSensitiveData(raw);
  assert.doesNotMatch(redacted, /9876543210/);
  assert.doesNotMatch(redacted, /user\.demo@example\.com/);
  assert.doesNotMatch(redacted, /434612345678/);
  assert.doesNotMatch(redacted, /1234567890123/);
  assert.doesNotMatch(redacted, /445566/);
});

test('Gemini payload validator enforces strict schema and optionalGeminiAnalyze respects consent', async () => {
  assert.equal(validateGeminiPayload(null), null);
  assert.equal(validateGeminiPayload({ riskLevel: 'HACKED' }), null);
  const valid = validateGeminiPayload({
    riskLevel: 'critical',
    scamCategory: 'Digital Arrest',
    evidence: ['CBI coercion'],
    explanation: 'Coercive arrest threat demanding immediate transfer.',
    recommendedAction: 'Hang up and dial 1930.'
  });
  assert.equal(valid.riskLevel, 'CRITICAL');

  const res = await optionalGeminiAnalyze('Urgent transfer OTP 1234', 'CRITICAL', false);
  assert.equal(res.used, false);
  assert.equal(res.insight, null);
  assert.match(res.reason, /disabled/i);
});

test('URL structural analyzer detects phishing anomalies without visiting links', () => {
  assert.equal(isOfficialDomain('onlinesbi.sbi'), true);
  assert.equal(isOfficialDomain('cybercrime.gov.in'), true);
  assert.equal(isOfficialDomain('sbi-kyc-verify.invalid'), false);

  const ipCheck = inspectUrlsLocally('Tap http://198.51.100.10:8080/kyc-update.apk');
  assert.equal(ipCheck.flagged.length, 1);
  assert.ok(ipCheck.flagged[0].reasons.some((r) => /IPv4/i.test(r)));
  assert.ok(ipCheck.flagged[0].reasons.some((r) => /\.apk/i.test(r)));

  const atTrick = inspectUrlsLocally('https://sbi.co.in@evil-phish.invalid/login');
  assert.equal(atTrick.flagged.length, 1);
  assert.ok(atTrick.flagged[0].reasons.some((r) => /Embedded credentials|\(@\)/i.test(r)));
});

test('Receipt OCR field extractor and consistency inspector catch forged fields without overclaiming', () => {
  const fields = extractReceiptFields('Paid to Coffee Corner @ okaxis Rs. 1,450.00 Date: 12/12/2026 11:20 AM Status: Failed UTR: 123456789012 payee@okaxis');
  assert.equal(fields.utr, '123456789012');
  assert.equal(fields.claimedAmount, 1450);
  assert.equal(fields.paymentStatus, 'Failed');
  assert.equal(fields.payeeVpa, 'payee@okaxis');

  const audit = inspectPaymentReceipt({
    utr: '123456789012',
    claimedAmount: 1450,
    timestampText: '25/12/2099 10:00',
    paymentStatus: 'Failed',
    blurVariance: 10,
    ocrConfidence: 52,
    ocrEngine: 'tesseract-cli'
  });
  assert.equal(audit.tamperProbability, null);
  assert.equal(audit.verdict, 'PAYMENT NOT VERIFIED');
  assert.ok(audit.riskScore >= 85);
  assert.ok(audit.flags.some((f) => f.metric.includes('UTR pattern check')));
  assert.ok(audit.flags.some((f) => f.metric.includes('Payment status consistency')));
  assert.ok(audit.flags.some((f) => f.metric.includes('Date / timestamp consistency')));
});

test('Audio quality validator and deepfake model return INCONCLUSIVE honestly when input cannot be evaluated', async () => {
  const badShort = validateAudioQuality({ durationSeconds: 0.6, rmsDb: -20, clippingRatio: 0, sampleRate: 16000 });
  assert.equal(badShort.ok, false);
  const badSilent = validateAudioQuality({ durationSeconds: 3, rmsDb: -75, clippingRatio: 0, sampleRate: 16000 });
  assert.equal(badSilent.ok, false);

  const missingPcm = await classifyAudioDeepfake({ pcm16k: null, durationSeconds: 3, rmsDb: -20, clippingRatio: 0 });
  assert.equal(missingPcm.evaluated, false);
  assert.match(missingPcm.verdict, /INCONCLUSIVE/);
  assert.equal(missingPcm.fakeProbability, null);

  const voiceAudit = inspectVoiceDeepfake({ transcript: 'Urgent transfer ₹20,000 hospital emergency', durationSeconds: 3, rmsDb: -18 });
  assert.equal(voiceAudit.syntheticProbability, null);
  assert.ok(voiceAudit.transcriptRiskScore >= 25);
});

test('Fraud Gym expanded to 8 scenarios and zero-dep PDF 1930 generator produces valid PDF', () => {
  assert.ok(Object.values(FRAUD_GYM_SCENARIOS).length >= 8, `Expected >=8 Fraud Gym scenarios`);
  const pdfBuf = buildIncidentPdf({
    referenceId: 'KAV-1930-TEST01',
    category: 'UPI Collect Trap',
    riskScore: 92,
    suspectIdentifiers: ['fraud@okicici'],
    evidenceSummary: 'Victim asked to enter UPI PIN for refund.',
    immediateSteps: ['Call 1930 immediately.']
  });
  assert.ok(Buffer.isBuffer(pdfBuf));
  assert.ok(pdfBuf.subarray(0, 8).toString('utf8').startsWith('%PDF-1.4'));
  assert.ok(pdfBuf.toString('utf8').includes('KAV-1930-TEST01'));
});

test('Server v2 security hardening, session isolation, pairing tokens, privacy controls, and PDF endpoint', async () => {
  const server = createAppServer({ dbPath: ':memory:' });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    // 1. Strict headers & CSP check + Establish session cookies via /api/session (not /api/health)
    const home = await fetch(`${baseUrl}/`);
    assert.equal(home.status, 200);
    assert.equal(home.headers.get('x-frame-options'), 'DENY');
    assert.equal(home.headers.get('x-content-type-options'), 'nosniff');
    assert.match(home.headers.get('content-security-policy') || '', /script-src 'self'/);

    const healthCheck = await fetch(`${baseUrl}/api/health`);
    assert.equal(healthCheck.status, 200);
    assert.equal(healthCheck.headers.get('set-cookie'), null);

    const sessA = await fetch(`${baseUrl}/api/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: '{}'
    });
    const cookieA = (sessA.headers.get('set-cookie') || '').split(';')[0];
    assert.match(cookieA, /^kavach_session=/);
    assert.match(sessA.headers.get('set-cookie') || '', /SameSite=Strict/i);
    let csrfA = (await sessA.json()).csrfToken;
    assert.ok(csrfA);

    // 2. Cross-origin CSRF protection blocks POST mutations
    const csrfRes = await fetch(`${baseUrl}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: 'https://evil.example', Cookie: cookieA, 'X-CSRF-Token': csrfA },
      body: JSON.stringify({ text: 'test' })
    });
    assert.equal(csrfRes.status, 403);

    // 3. System status & 44 examples endpoint
    const statusRes = await fetch(`${baseUrl}/api/status`, { headers: { Cookie: cookieA } });
    const statusJson = await statusRes.json();
    assert.match(statusJson.version, /^(2|3|4)\./);
    assert.ok(statusJson.ocr);
    assert.ok(statusJson.audioModel);

    const exRes = await fetch(`${baseUrl}/api/examples`, { headers: { Cookie: cookieA } });
    const exJson = await exRes.json();
    assert.ok(exJson.count >= 40);

    // 4. Register User A & User B (capturing rotated cookies & CSRF tokens) for isolated persistent history & Guardian pairing
    const regA = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieA, Origin: baseUrl, 'X-CSRF-Token': csrfA },
      body: JSON.stringify({ username: 'user_a_v2', displayName: 'Elder A', password: 'Password123!' })
    });
    assert.equal(regA.status, 201);
    const authCookieA = (regA.headers.get('set-cookie') || '').split(';')[0];
    const authCsrfA = (await regA.json()).csrfToken;

    await fetch(`${baseUrl}/api/privacy`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: authCookieA, Origin: baseUrl, 'X-CSRF-Token': authCsrfA },
      body: JSON.stringify({ saveHistory: true })
    });
    await fetch(`${baseUrl}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: authCookieA, Origin: baseUrl, 'X-CSRF-Token': authCsrfA },
      body: JSON.stringify({ text: 'Urgent CBI KYC blocked call +91-9876543210 share OTP 9988' })
    });

    const sessB = await fetch(`${baseUrl}/api/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: '{}'
    });
    const cookieB = (sessB.headers.get('set-cookie') || '').split(';')[0];
    const csrfB = (await sessB.json()).csrfToken;
    const regB = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: cookieB, Origin: baseUrl, 'X-CSRF-Token': csrfB },
      body: JSON.stringify({ username: 'user_b_v2', displayName: 'Guardian B', password: 'Password123!' })
    });
    assert.equal(regB.status, 201);
    const authCookieB = (regB.headers.get('set-cookie') || '').split(';')[0];
    const authCsrfB = (await regB.json()).csrfToken;

    const histA = await (await fetch(`${baseUrl}/api/history`, { headers: { Cookie: authCookieA } })).json();
    const histB = await (await fetch(`${baseUrl}/api/history`, { headers: { Cookie: authCookieB } })).json();

    assert.equal(histA.records.length, 1);
    assert.doesNotMatch(histA.records[0].summaryRedacted, /9876543210/);
    assert.equal(histB.records.length, 0);

    // 5. Family Guardian Consent Pairing & Authorization Token check across User A -> User B
    const pairCreate = await (
      await fetch(`${baseUrl}/api/guardian/pair/create`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: authCookieA, Origin: baseUrl, 'X-CSRF-Token': authCsrfA },
        body: JSON.stringify({ protectedName: 'Elder A' })
      })
    ).json();
    assert.ok(pairCreate.pairCode);

    const joinNoConsent = await fetch(`${baseUrl}/api/guardian/pair/join`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: authCookieB, Origin: baseUrl, 'X-CSRF-Token': authCsrfB },
      body: JSON.stringify({ pairCode: pairCreate.pairCode, guardianName: 'Son', consentAccepted: false })
    });
    assert.equal(joinNoConsent.status, 400);

    const joinOk = await (
      await fetch(`${baseUrl}/api/guardian/pair/join`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: authCookieB, Origin: baseUrl, 'X-CSRF-Token': authCsrfB },
        body: JSON.stringify({ pairCode: pairCreate.pairCode, guardianName: 'Son', consentAccepted: true })
      })
    ).json();
    assert.ok(joinOk.guardianToken);

    const badTokenFreeze = await fetch(`${baseUrl}/api/guardian/freeze`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: authCookieB,
        Origin: baseUrl,
        'X-CSRF-Token': authCsrfB,
        'X-Guardian-Token': 'wrong-token'
      },
      body: JSON.stringify({ active: true })
    });
    assert.equal(badTokenFreeze.status, 403);

    const goodFreeze = await fetch(`${baseUrl}/api/guardian/freeze`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: authCookieB,
        Origin: baseUrl,
        'X-CSRF-Token': authCsrfB,
        'X-Guardian-Token': joinOk.guardianToken
      },
      body: JSON.stringify({ active: true })
    });
    assert.equal(goodFreeze.status, 200);

    // 6. PDF 1930 download endpoint
    const pdfResp = await fetch(`${baseUrl}/api/incident-1930/pdf`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: authCookieA, Origin: baseUrl, 'X-CSRF-Token': authCsrfA },
      body: JSON.stringify({ category: 'Phishing', riskScore: 88, identifiers: ['fake@okaxis'], summary: 'Attempted scam.' })
    });
    assert.equal(pdfResp.status, 200);
    assert.equal(pdfResp.headers.get('content-type'), 'application/pdf');
    const pdfBytes = Buffer.from(await pdfResp.arrayBuffer());
    assert.ok(pdfBytes.subarray(0, 8).toString('utf8').startsWith('%PDF-1.4'));
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
