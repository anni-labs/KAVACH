import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { loadEnvFile } from '../config/loadEnv.js';
import { redactSensitiveData } from '../db/privacy.js';
import { interpretClassificationOutputs, classifyAudioDeepfake, getAudioModelStatus } from '../engine/audioDeepfakeModel.js';
import { runReceiptOcr, getOcrCapabilities } from '../engine/ocrInspector.js';
import { inspectPaymentReceipt } from '../engine/deepfakeInspector.js';
import { createStore } from '../db/sqliteStore.js';
import { createAppServer } from '../server.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fixturesDir = path.join(root, 'tests', 'fixtures');

test('loadEnvFile automatically parses .env syntax without overriding host environment', async () => {
  const tmpEnv = path.join(os.tmpdir(), `kavach-env-${Date.now()}.env`);
  await fs.writeFile(
    tmpEnv,
    `# comment\nKAVACH_TEST_A=hello_world # inline comment\nexport KAVACH_TEST_B="quoted value"\nKAVACH_TEST_EXISTING=from_file\n`
  );
  const envObj = { KAVACH_TEST_EXISTING: 'from_host' };
  try {
    const res = loadEnvFile(tmpEnv, envObj);
    assert.equal(res.loaded, true);
    assert.equal(envObj.KAVACH_TEST_A, 'hello_world');
    assert.equal(envObj.KAVACH_TEST_B, 'quoted value');
    assert.equal(envObj.KAVACH_TEST_EXISTING, 'from_host');
  } finally {
    await fs.rm(tmpEnv, { force: true });
  }
});

test('redactSensitiveData strips UPI URIs, URLs with query strings, UPI VPAs, cards, IFSC, PAN, phones, emails, and secrets', () => {
  const dirty =
    'Pay via upi://pay?pa=victim.help@okicici&pn=Demo&am=4999&tn=Refund or open https://phish.invalid/verify?token=topsecret123&uid=99 or VPA scam99@ybl CARD 4111-2222-3333-4444 PAN ABCDE1234F IFSC SBIN0001234 OTP: 778899 mobile +91-9876543210 email test@example.com key AIzaSyDemoFakeKeyValue1234567890';
  const clean = redactSensitiveData(dirty);
  assert.doesNotMatch(clean, /victim\.help@okicici/);
  assert.doesNotMatch(clean, /topsecret123/);
  assert.doesNotMatch(clean, /phish\.invalid/);
  assert.doesNotMatch(clean, /scam99@ybl/);
  assert.doesNotMatch(clean, /4111-2222-3333-4444/);
  assert.doesNotMatch(clean, /ABCDE1234F/);
  assert.doesNotMatch(clean, /SBIN0001234/);
  assert.doesNotMatch(clean, /778899/);
  assert.doesNotMatch(clean, /9876543210/);
  assert.doesNotMatch(clean, /test@example\.com/);
  assert.doesNotMatch(clean, /AIzaSyDemoFakeKeyValue/);
});

test('Audio classifier interprets valid/missing/low-margin outputs honestly and reports accurate status', async () => {
  assert.equal(interpretClassificationOutputs([]).valid, false);
  assert.equal(interpretClassificationOutputs([{ label: 'LABEL_0', score: 0.9 }]).valid, false);
  assert.equal(interpretClassificationOutputs([{ label: 'fake', score: 0.99 }]).valid, false);
  assert.equal(interpretClassificationOutputs([{ label: 'fake', score: 0.1 }, { label: 'real', score: 0.1 }]).valid, false);

  const lowMargin = interpretClassificationOutputs([
    { label: 'fake', score: 0.56 },
    { label: 'real', score: 0.44 }
  ]);
  assert.equal(lowMargin.valid, true);
  assert.match(lowMargin.verdict, /INCONCLUSIVE/);

  const clearReal = interpretClassificationOutputs([
    { label: 'real', score: 0.91 },
    { label: 'fake', score: 0.09 }
  ]);
  assert.equal(clearReal.valid, true);
  assert.equal(clearReal.realProbability, 91);
  assert.equal(clearReal.fakeProbability, 9);
  assert.match(clearReal.verdict, /NOT PROOF/);

  const status = await getAudioModelStatus();
  assert.equal(typeof status.ready, 'boolean');
  assert.equal(typeof status.weightsCached, 'boolean');

  // If transformers + weights are cached locally, run genuine inference and verify real model output
  if (status.ready) {
    const sampleRate = 16000;
    const pcm16k = Array.from({ length: sampleRate * 2 }, (_, i) => Math.sin((2 * Math.PI * 180 * i) / sampleRate) * 0.25);
    const res = await classifyAudioDeepfake({ pcm16k, durationSeconds: 2.0, rmsDb: -15, clippingRatio: 0 });
    assert.equal(res.evaluated, true);
    assert.equal(typeof res.fakeProbability, 'number');
    assert.equal(typeof res.realProbability, 'number');
  }
});

const ocrCaps = await getOcrCapabilities();

test('Multi-fixture OCR extracts watermarked valid/failed receipts and degrades safely on blurry/rotated fixtures', { skip: !ocrCaps.available }, async () => {
  const validPng = await fs.readFile(path.join(fixturesDir, 'receipt-valid.png'));
  const validRes = await runReceiptOcr(validPng, '.png');
  assert.equal(validRes.ocrStatus, 'read');
  assert.equal(validRes.utr, '434689104728');
  assert.equal(validRes.claimedAmount, 1420);
  assert.equal(validRes.paymentStatus, 'Completed');
  assert.equal(validRes.payeeVpa, 'msedcl@sbi');

  const failedPng = await fs.readFile(path.join(fixturesDir, 'receipt-watermarked-failed.png'));
  const failedRes = await runReceiptOcr(failedPng, '.png');
  assert.equal(failedRes.ocrStatus, 'read');
  assert.equal(failedRes.utr, '123456789012');
  assert.equal(failedRes.claimedAmount, 4999);
  assert.equal(failedRes.paymentStatus, 'Failed');
  const failedAudit = inspectPaymentReceipt(failedRes);
  assert.equal(failedAudit.verdict, 'PAYMENT NOT VERIFIED');
  assert.ok(failedAudit.riskScore >= 85, `Expected high risk on failed+future+sequential fixture, got ${failedAudit.riskScore}`);

  const blurryPng = await fs.readFile(path.join(fixturesDir, 'receipt-blurry-lowres.png'));
  const blurryRes = await runReceiptOcr(blurryPng, '.png');
  assert.equal(blurryRes.ocrStatus, 'read');
  const blurryAudit = inspectPaymentReceipt({ ...blurryRes, blurVariance: 14 });
  assert.equal(blurryAudit.verdict, 'PAYMENT NOT VERIFIED');
  assert.ok(blurryAudit.flags.some((f) => /sharpness/i.test(f.metric)));

  const rotatedPng = await fs.readFile(path.join(fixturesDir, 'receipt-rotated-90.png'));
  const rotatedRes = await runReceiptOcr(rotatedPng, '.png');
  assert.equal(rotatedRes.ocrStatus, 'read');
});

test('Cross-session Family Guardian pairing enforces consent, single-use codes, expiry, token auth, and revocation', async () => {
  // Store unit check for expired invitation using authenticated sessions
  const memStore = await createStore({ dbPath: ':memory:', seedRadar: [] });
  const u1 = await memStore.registerUser({ username: 'elder_exp', displayName: 'Elder', password: 'Password123!' });
  const u2 = await memStore.registerUser({ username: 'child_exp', displayName: 'Child', password: 'Password123!' });
  const s1 = memStore.createSession({ userId: u1.user.id });
  const s2 = memStore.createSession({ userId: u2.user.id });
  const expPair = memStore.createPairingCode(s1, 'Elder', 1);
  await new Promise((r) => setTimeout(r, 15));
  const expJoin = memStore.joinPairing(s2, { pairCode: expPair.pairCode, guardianName: 'Child', consentAccepted: true });
  assert.match(expJoin.error || '', /expired/i);

  const server = createAppServer({ dbPath: ':memory:' });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  async function makeClient(username) {
    const h = await fetch(`${baseUrl}/api/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: '{}'
    });
    let cookie = (h.headers.get('set-cookie') || '').split(';')[0];
    let csrf = (await h.json()).csrfToken;
    const req = async (route, body, headers = {}) => {
      const method = body === undefined ? 'GET' : 'POST';
      const res = await fetch(`${baseUrl}${route}`, {
        method,
        headers: {
          'Content-Type': 'application/json',
          Cookie: cookie,
          Origin: baseUrl,
          ...(method !== 'GET' && csrf ? { 'X-CSRF-Token': csrf } : {}),
          ...headers
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) })
      });
      const setC = res.headers.get('set-cookie');
      if (setC) cookie = setC.split(';')[0];
      const text = await res.text();
      const data = text ? JSON.parse(text) : {};
      if (data.csrfToken) csrf = data.csrfToken;
      return { status: res.status, headers: res.headers, data };
    };
    if (username) {
      const reg = await req('/api/auth/register', { username, displayName: username, password: 'Password123!' });
      assert.equal(reg.status, 201);
    }
    return req;
  }

  try {
    const elderA = await makeClient('elder_v21');
    const guardianB = await makeClient('guardian_v21');
    const attackerC = await makeClient('attacker_v21');

    // 1. Elder creates 10-min single-use invitation
    const created = await elderA('/api/guardian/pair/create', { protectedName: 'Meera A' });
    assert.ok(created.data.pairCode);

    // 2. Guardian B pairs from an independent session
    const joined = await guardianB('/api/guardian/pair/join', {
      pairCode: created.data.pairCode,
      guardianName: 'Aarav B',
      consentAccepted: true
    });
    assert.equal(joined.status, 200);
    assert.equal(joined.data.crossAccount, true);
    assert.ok(joined.data.guardianToken);

    // 3. Replaying same single-use code from Attacker C must fail
    const replay = await attackerC('/api/guardian/pair/join', {
      pairCode: created.data.pairCode,
      guardianName: 'Attacker',
      consentAccepted: true
    });
    assert.equal(replay.status, 400);

    // 4. Guardian B cannot adjust Protected threshold or freeze without matching token
    const threshBlocked = await guardianB('/api/guardian/threshold', { threshold: 50 });
    assert.equal(threshBlocked.status, 403);

    const noTokFreeze = await guardianB('/api/guardian/freeze', { active: true });
    assert.equal(noTokFreeze.status, 403);

    const badTokFreeze = await guardianB('/api/guardian/freeze', { active: true }, { 'X-Guardian-Token': 'bad' });
    assert.equal(badTokFreeze.status, 403);

    // 5. Guardian B with valid X-Guardian-Token freezes Elder A across independent sessions
    const okFreeze = await guardianB(
      '/api/guardian/freeze',
      { active: true },
      { 'X-Guardian-Token': joined.data.guardianToken }
    );
    assert.equal(okFreeze.status, 200);
    assert.equal((await elderA('/api/guardian/state')).data.protectedUser.paymentFreezeActive, true);

    // 6. Elder A scam alert is visible to linked Guardian B without leaking Elder A's private scan history
    await elderA('/api/privacy', { saveHistory: true });
    const aRes = await elderA('/api/analyze', {
      text: 'URGENT: This is CBI Cyber Cell Mumbai. A FedEx parcel linked to your Aadhaar has seized narcotics. You are under Digital Arrest. Stay on WhatsApp video call and transfer ₹45,000 for RBI verification or share OTP.'
    });
    assert.ok(aRes.data.riskScore >= 75, `Expected risk >= 75 to trigger threshold, got ${aRes.data.riskScore}`);
    assert.ok((await guardianB('/api/guardian/state')).data.alerts.length >= 1);
    assert.equal((await guardianB('/api/history')).data.records.length, 0);

    // 7. Revoking pairing immediately strips Guardian B's access and invalidates token
    const revoked = await elderA('/api/guardian/pair/revoke', {});
    assert.equal(revoked.status, 200);
    assert.equal((await guardianB('/api/guardian/state')).data.role, 'protected');
    assert.equal((await guardianB('/api/guardian/state')).data.alerts.length, 0);
    const afterRevokeFreeze = await guardianB(
      '/api/guardian/freeze',
      { active: false },
      { 'X-Guardian-Token': joined.data.guardianToken }
    );
    assert.equal(afterRevokeFreeze.status, 403);

    // 8. Browser-independent jsQR bundle endpoint responds 200 JS cleanly
    const qrJs = await fetch(`${baseUrl}/vendor/jsqr.js`);
    assert.equal(qrJs.status, 200);
    assert.match(qrJs.headers.get('content-type') || '', /javascript/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
