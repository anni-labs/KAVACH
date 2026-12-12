import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { analyzeMessage } from '../engine/scamAnalyzer.js';
import { LOW_RISK_VERDICT } from '../engine/riskPipeline.js';
import { checkUpiPayment } from '../engine/upiGuard.js';
import { inspectVoiceDeepfake, inspectPaymentReceipt } from '../engine/deepfakeInspector.js';
import { evaluateGymMove } from '../engine/fraudGym.js';
import { createAppServer } from '../server.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const radarSeed = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', 'data', 'scam-radar.json'), 'utf8')
);

test('analyzeMessage flags CBI Digital Arrest and cross-references Community Radar', () => {
  const res = analyzeMessage(
    'This is CBI Cyber Cell. You are under Digital Arrest. Stay on video call and call +91-98204-77193.',
    radarSeed
  );
  assert.equal(res.verdict, 'CRITICAL');
  assert.ok(res.riskScore >= 85);
  assert.equal(res.shouldAlertGuardian, true);
  assert.ok(res.communityHits.length >= 1);
});

test('analyzeMessage flags Marathi electricity + AnyDesk scam', () => {
  const res = analyzeMessage(
    'तात्काळ सूचना: वीज पुरवठा खंडित केला जाईल. AnyDesk डाउनलोड करा.',
    radarSeed
  );
  assert.ok(res.riskScore >= 45);
  assert.notEqual(res.verdict, LOW_RISK_VERDICT);
});

test('analyzeMessage treats legitimate official bank alert as low risk', () => {
  const res = analyzeMessage(
    'HDFC Bank: INR 1,250 debited at BigBasket. HDFC Bank NEVER asks for OTP.',
    radarSeed
  );
  assert.equal(res.verdict, LOW_RISK_VERDICT);
  assert.equal(res.shouldAlertGuardian, false);
});

test('checkUpiPayment catches Collect Request disguised as cashback + payee mismatch', () => {
  const res = checkUpiPayment(
    {
      payload: 'upi://pay?pa=refund-support99@okicici&pn=Ramesh%20Kumar&am=4999&tn=Amazon%20Cashback&mode=04',
      flowType: 'collect',
      claimedReason: 'Enter PIN to receive cashback refund'
    },
    radarSeed
  );
  assert.equal(res.verdict, 'CRITICAL');
  assert.equal(res.coolDownSeconds, 15);
  assert.equal(res.communityReports24h, 42);
  assert.equal(res.shouldAlertGuardian, true);
});

test('checkUpiPayment does not claim official merchant verification', () => {
  const res = checkUpiPayment(
    {
      payload: 'upi://pay?pa=msedcl@sbi&pn=MSEDCL%20Mahavitaran&am=1420&mc=4900',
      flowType: 'pay',
      claimedReason: 'Electricity bill'
    },
    radarSeed
  );
  assert.equal(res.verdict, 'UNVERIFIED');
  assert.equal(res.coolDownSeconds, 0);
});

test('deepfakeInspector does not invent authenticity probabilities', () => {
  const voice = inspectVoiceDeepfake({ pitchVarianceHz: 9, pauseJitterMs: 12, backgroundFloorDb: -58, transcript: 'Mom urgent transfer hospital' });
  assert.equal(voice.syntheticProbability, null);
  assert.match(voice.verdict, /INCONCLUSIVE/);

  const receipt = inspectPaymentReceipt({ utr: '434612345699', metadataEditor: 'FakePay APK', fontAnomalyDetected: true });
  assert.equal(receipt.verdict, 'PAYMENT NOT VERIFIED');
  assert.equal(receipt.tamperProbability, null);
});

test('Fraud Gym rewards refusing Digital Arrest isolation', () => {
  const res = evaluateGymMove('digital_arrest', 'b', 500);
  assert.equal(res.isTrap, false);
  assert.equal(res.immunityScore, 545);
  assert.equal(res.rank, 'Scam Aware');

  const top = evaluateGymMove('digital_arrest', 'b', 710);
  assert.equal(top.immunityScore, 755);
  assert.equal(top.rank, 'Cyber Sentinel');
});

test('HTTP server API endpoints respond correctly end-to-end', async () => {
  const server = createAppServer({ dbPath: ':memory:' });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const health = await fetch(`${baseUrl}/api/health`).then((r) => r.json());
    assert.equal(health.status, 'ok');

    const sessRes = await fetch(`${baseUrl}/api/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}'
    });
    const cookie = (sessRes.headers.get('set-cookie') || '').split(';')[0];
    const { csrfToken } = await sessRes.json();
    const postHeaders = { 'Content-Type': 'application/json', Cookie: cookie, 'X-CSRF-Token': csrfToken };

    const radar = await fetch(`${baseUrl}/api/radar?type=upi`, { headers: { Cookie: cookie } }).then((r) => r.json());
    assert.ok(radar.count >= 2);

    const upiRes = await fetch(`${baseUrl}/api/upi-check`, {
      method: 'POST',
      headers: postHeaders,
      body: JSON.stringify({
        payload: 'upi://pay?pa=msedcl@sbi&pn=MSEDCL%20Mahavitaran&am=1420&mc=4900',
        flowType: 'pay',
        autoAlert: false
      })
    }).then((r) => r.json());
    assert.equal(upiRes.verdict, 'UNVERIFIED');

    const packet = await fetch(`${baseUrl}/api/incident-1930`, {
      method: 'POST',
      headers: postHeaders,
      body: JSON.stringify({ category: 'Digital Arrest', riskScore: 98, identifiers: ['+91-98204-77193'] })
    }).then((r) => r.json());
    assert.ok(packet.referenceId.startsWith('KVC-1930-'));

    const pitchRes = await fetch(`${baseUrl}/pitch.html`);
    assert.equal(pitchRes.status, 200);

    const pptxRes = await fetch(`${baseUrl}/KAVACH_SnowCode_Pitch.pptx`);
    assert.equal(pptxRes.status, 200);
    assert.match(pptxRes.headers.get('content-type') || '', /presentationml\.presentation/);

    const resetRes = await fetch(`${baseUrl}/api/demo/reset`, {
      method: 'POST',
      headers: postHeaders,
      body: '{}'
    }).then((r) => r.json());
    assert.equal(resetRes.reset, true);
    assert.ok(resetRes.radarCount >= 6);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
