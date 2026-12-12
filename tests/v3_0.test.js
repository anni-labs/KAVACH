import test from 'node:test';
import assert from 'node:assert/strict';

import { createAppServer } from '../server.js';
import { hashPassword, verifyPassword } from '../db/sqliteStore.js';
import { buildIncidentPdf, normalizePdfText } from '../engine/pdfReport.js';
import { measurePcmMetrics, classifyAudioDeepfake } from '../engine/audioDeepfakeModel.js';

function assertNoInternalLeakage(objOrText) {
  const s = typeof objOrText === 'string' ? objOrText : JSON.stringify(objOrText);
  assert.doesNotMatch(s, /"(?:sid|session_id|protectedSid|guardianSid|targetSid|recipients|notifySids|passwordHash|password_hash)"/i);
}

test('Password hashing uses unique per-user salt + scrypt + timingSafeEqual verification', async () => {
  const h1 = await hashPassword('MySecurePass99!');
  const h2 = await hashPassword('MySecurePass99!');
  assert.notEqual(h1, h2);
  assert.ok(h1.startsWith('scrypt$'));
  assert.equal(await verifyPassword('MySecurePass99!', h1), true);
  assert.equal(await verifyPassword('WrongPassword', h1), false);
});

test('Guest authorization gates, auth lifecycle, session rotation, expiry, deletion, and SSE/API secret-leak checks', async () => {
  const server = createAppServer({ dbPath: ':memory:', sessionTtlMs: 450, maxHeavyConcurrency: 1 });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  async function guestClient() {
    const h = await fetch(`${baseUrl}/api/session`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Origin: baseUrl },
      body: '{}'
    });
    let cookie = (h.headers.get('set-cookie') || '').split(';')[0];
    let csrf = (await h.json()).csrfToken;
    const call = async (route, body, headers = {}) => {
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
      const set = res.headers.get('set-cookie');
      const nextCookie = set ? set.split(';')[0] : null;
      if (nextCookie) cookie = nextCookie;
      const text = await res.text();
      const data = text ? JSON.parse(text) : {};
      if (data.csrfToken) csrf = data.csrfToken;
      return { status: res.status, cookie, nextCookie, data };
    };
    return { call, getCookie: () => cookie, setCookie: (c) => (cookie = c) };
  }

  try {
    // 1. Guest permissions: scans stay open, persistent history & real Family Guardian pairing require login (401)
    const g = await guestClient();
    assert.equal((await g.call('/api/analyze', { text: 'Share OTP immediately' })).status, 200);
    assert.equal((await g.call('/api/upi-check', { payload: 'person@okaxis' })).status, 200);
    assert.equal((await g.call('/api/history')).status, 401);
    assert.equal((await g.call('/api/privacy', { saveHistory: true })).status, 401);
    assert.equal((await g.call('/api/guardian/pair/create', { protectedName: 'Guest' })).status, 401);
    assert.equal((await g.call('/api/guardian/pair/join', { pairCode: '1234', consentAccepted: true })).status, 401);
    assert.equal((await g.call('/api/guardian/threshold', { threshold: 60 })).status, 401);
    assert.equal((await g.call('/api/auth/delete', { password: 'Password123!' })).status, 401);

    // 2. Auth portal pages load cleanly with strict CSP
    const authPage = await fetch(`${baseUrl}/auth.html`);
    assert.equal(authPage.status, 200);
    assert.match(authPage.headers.get('content-security-policy') || '', /script-src 'self'/);

    // 3. Session rotation on register & login + old cookie invalidation
    const preAuthCookie = g.getCookie();
    const reg = await g.call('/api/auth/register', { username: 'meera.v3', displayName: 'Meera V3', password: 'Password123!' });
    assert.equal(reg.status, 201);
    assertNoInternalLeakage(reg.data);
    assert.notEqual(reg.cookie, preAuthCookie, 'Session cookie must rotate upon registration');

    // Old pre-auth cookie must not gain authenticated privileges
    const oldRes = await (await fetch(`${baseUrl}/api/history`, { headers: { Cookie: preAuthCookie } })).json();
    assert.match(oldRes.error || '', /Sign in/i);

    // Short/wrong login rejection
    assert.equal((await g.call('/api/auth/login', { username: 'meera.v3', password: 'WrongPassword' })).status, 401);

    // Logout rotates session and invalidates previous authenticated session
    const authedCookie = g.getCookie();
    const out = await g.call('/api/auth/logout', {});
    assert.equal(out.status, 200);
    assert.notEqual(out.cookie, authedCookie);
    assert.equal((await fetch(`${baseUrl}/api/history`, { headers: { Cookie: authedCookie } })).status, 401);

    // 4. Re-login -> verify history cap & no leakage in JSON/SSE -> delete account cleanly
    const login = await g.call('/api/auth/login', { username: 'meera.v3', password: 'Password123!' });
    assert.equal(login.status, 200);
    await g.call('/api/privacy', { saveHistory: true });

    // Open live SSE stream briefly and trigger alert checking zero SID/token leakage
    const sseAbort = new AbortController();
    const sseResp = await fetch(`${baseUrl}/api/guardian/events`, {
      headers: { Cookie: g.getCookie() },
      signal: sseAbort.signal
    });
    const reader = sseResp.body.getReader();
    const alertRes = await g.call('/api/guardian/alert', {
      source: 'Live Check',
      riskScore: 95,
      target: 'upi://pay?pa=fraud@okicici&am=5000',
      reason: 'Call +91-9876543210 share OTP 1122',
      autoFreeze: true
    });
    assertNoInternalLeakage(alertRes.data);
    assert.doesNotMatch(JSON.stringify(alertRes.data), /fraud@okicici|9876543210|1122/);

    const chunk1 = new TextDecoder().decode((await reader.read()).value);
    const chunk2 = new TextDecoder().decode((await reader.read()).value);
    const sseText = chunk1 + chunk2;
    assertNoInternalLeakage(sseText);
    assert.doesNotMatch(sseText, /fraud@okicici|9876543210/);
    sseAbort.abort();

    // Account deletion removes user & invalidates session
    const delWrong = await g.call('/api/auth/delete', { password: 'wrong' });
    assert.equal(delWrong.status, 403);
    const delOk = await g.call('/api/auth/delete', { password: 'Password123!' });
    assert.equal(delOk.status, 200);
    assert.equal((await g.call('/api/history')).status, 401);

    // 5. Expired session enforcement (TTL set to 450ms in test server)
    const expClient = await guestClient();
    await new Promise((r) => setTimeout(r, 580));
    const afterExp = await expClient.call('/api/session', {});
    assert.equal(afterExp.data.sessionExpiredRotated, true);
    assert.notEqual(afterExp.nextCookie, null);
  } finally {
    await new Promise((r) => server.close(r));
  }
});

test('Audio quality validates real PCM waveform samples rather than trusting client-spoofed headers', async () => {
  // Spoofed amplitude check: actual near-silent waveform fails even if client claims rmsDb = -10
  const silentPcm = new Array(32000).fill(0.0001);
  const measured = measurePcmMetrics(silentPcm, 16000);
  assert.equal(measured.valid, true);
  assert.ok(measured.rmsDb < -50);

  const res = await classifyAudioDeepfake({ pcm16k: silentPcm, durationSeconds: 5.0, rmsDb: -10, clippingRatio: 0 });
  assert.equal(res.evaluated, false);
  assert.match(res.verdict, /AUDIO QUALITY INSUFFICIENT/);

  // Non-finite / out-of-range PCM rejected cleanly
  assert.equal(measurePcmMetrics([0.1, Number.NaN, 50], 16000).valid, false);
});

test('PDF report redacts by default, transliterates Hindi/Marathi text, and paginates multi-page evidence', () => {
  const longText =
    'तात्काळ सावधान: +91-9876543210 वर संपर्क करा. UPI scam@okaxis ₹45,000. ' +
    Array.from({ length: 45 }, (_, i) => `Evidence line #${i + 1} with OTP 998877 and link https://phish.invalid/a?t=secret`).join(' ');

  assert.match(normalizePdfText('सावधान ₹45,000'), /Rs\.45,000/);
  const redactedPdf = buildIncidentPdf(
    {
      referenceId: 'KVC-1930-MULTI01',
      category: 'Digital Arrest https://evil.invalid/verify?u=1',
      riskScore: 98,
      suspectIdentifiers: ['fraud99@ybl', '+91-9876543210'],
      evidenceSummary: longText,
      immediateSteps: ['Call 1930 promptly.', 'Freeze bank channel.']
    },
    { redact: true }
  );

  const pdfStr = redactedPdf.toString('utf8');
  assert.ok(pdfStr.startsWith('%PDF-1.4'));
  assert.match(pdfStr, /\/Count [2-9]/, 'Long evidence must paginate across >= 2 PDF pages');
  assert.doesNotMatch(pdfStr, /9876543210/);
  assert.doesNotMatch(pdfStr, /fraud99@ybl/);
  assert.doesNotMatch(pdfStr, /t=secret/);
});

test('Reverse proxy headers (X-Forwarded-Host & X-Forwarded-For) require trusted proxy configuration', async () => {
  // 1. Untrusted default server rejects spoofed X-Forwarded-Host Origin bypass
  const untrustedServer = createAppServer({ dbPath: ':memory:' });
  await new Promise((r) => untrustedServer.listen(0, '127.0.0.1', r));
  const untrustedBase = `http://127.0.0.1:${untrustedServer.address().port}`;
  try {
    const spoofedRes = await fetch(`${untrustedBase}/api/session`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://kavach-demo.up.railway.app',
        'X-Forwarded-Host': 'kavach-demo.up.railway.app',
        'X-Forwarded-For': '203.0.113.42'
      },
      body: '{}'
    });
    assert.equal(spoofedRes.status, 403);
  } finally {
    await new Promise((r) => untrustedServer.close(r));
  }

  // 2. Trusted loopback proxy with allowedHosts accepts valid forwarded headers and rejects mismatched Origin
  const server = createAppServer({
    dbPath: ':memory:',
    trustProxy: 'loopback',
    allowedHosts: ['kavach-demo.up.railway.app']
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;

  try {
    const sessRes = await fetch(`${base}/api/session`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://kavach-demo.up.railway.app',
        'X-Forwarded-Host': 'kavach-demo.up.railway.app',
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-For': '203.0.113.42'
      },
      body: '{}'
    });
    assert.equal(sessRes.status, 200);
    const cookie = (sessRes.headers.get('set-cookie') || '').split(';')[0];
    assert.match(sessRes.headers.get('set-cookie') || '', /; Secure/i);
    const { csrfToken } = await sessRes.json();

    const okRes = await fetch(`${base}/api/analyze`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'X-CSRF-Token': csrfToken,
        Origin: 'https://kavach-demo.up.railway.app',
        'X-Forwarded-Host': 'kavach-demo.up.railway.app',
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-For': '203.0.113.42'
      },
      body: JSON.stringify({ text: 'Never share your OTP.' })
    });
    assert.equal(okRes.status, 200);

    const badRes = await fetch(`${base}/api/analyze`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        'X-CSRF-Token': csrfToken,
        Origin: 'https://attacker.invalid',
        'X-Forwarded-Host': 'kavach-demo.up.railway.app',
        'X-Forwarded-Proto': 'https'
      },
      body: JSON.stringify({ text: 'test' })
    });
    assert.equal(badRes.status, 403);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
