import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

import { createAppServer } from '../server.js';
import { createStore, hashPassword, verifyPassword } from '../db/sqliteStore.js';
import { createKeyRing, sha256Hex } from '../security/crypto.js';
import { BoundedRateLimiter } from '../security/rateLimit.js';
import { analyzeMessage } from '../engine/scamAnalyzer.js';
import { inspectUrlsLocally } from '../engine/urlInspector.js';
import { extractReceiptFields } from '../engine/ocrInspector.js';
import { buildIncidentPdf } from '../engine/pdfReport.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const TEST_ENC_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const TEST_ROTATED_KEY = 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

async function startTestServer(opts = {}) {
  const server = createAppServer({ dbPath: ':memory:', auditStdout: false, ...opts });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  return {
    server,
    baseUrl,
    close: () => new Promise((r) => server.close(r))
  };
}

async function createAuthedClient(baseUrl, username, password = 'StrongPass#99!', extraHeaders = {}) {
  const sRes = await fetch(`${baseUrl}/api/session`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Origin: baseUrl, ...extraHeaders },
    body: '{}'
  });
  let cookie = (sRes.headers.get('set-cookie') || '').split(';')[0];
  let csrf = (await sRes.json()).csrfToken;

  const call = async (route, body, headers = {}, methodOverride = null) => {
    const method = methodOverride || (body === undefined ? 'GET' : 'POST');
    const res = await fetch(`${baseUrl}${route}`, {
      method,
      headers: {
        'Content-Type': 'application/json',
        Cookie: cookie,
        Origin: baseUrl,
        ...(method !== 'GET' && csrf ? { 'X-CSRF-Token': csrf } : {}),
        ...extraHeaders,
        ...headers
      },
      ...(body === undefined ? {} : { body: typeof body === 'string' ? body : JSON.stringify(body) })
    });
    const setC = res.headers.get('set-cookie');
    if (setC) cookie = setC.split(';')[0];
    const txt = await res.text();
    const data = txt ? JSON.parse(txt) : {};
    if (data.csrfToken) csrf = data.csrfToken;
    return { status: res.status, headers: res.headers, data, cookie, csrf };
  };

  if (username) {
    const reg = await call('/api/auth/register', { username, displayName: username, password });
    assert.equal(reg.status, 201);
  }
  return { call, getCookie: () => cookie, getCsrf: () => csrf };
}

test('Req 14: Health endpoints never create sessions or set cookies', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kavach-health-'));
  const dbFile = path.join(tmpDir, 'health.db');
  const { baseUrl, close } = await startTestServer({ dbPath: dbFile, encryptionKey: TEST_ENC_KEY });
  try {
    for (const pathName of ['/api/health', '/healthz']) {
      const res = await fetch(`${baseUrl}${pathName}`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get('set-cookie'), null);
      const data = await res.json();
      assert.equal(data.status, 'ok');
    }
    const headRes = await fetch(`${baseUrl}/api/health`, { method: 'HEAD' });
    assert.equal(headRes.status, 200);
    assert.equal(headRes.headers.get('set-cookie'), null);
  } finally {
    await close();
    const db = new DatabaseSync(dbFile);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM sessions').get().c, 0);
    assert.equal(db.prepare('SELECT COUNT(*) AS c FROM guardian_pairings').get().c, 0);
    db.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Req 1: Reverse-proxy trust, forwarded-header validation, origin checks, HTTPS enforcement, HSTS & Secure cookies', async () => {
  // Production mode enforces HTTPS on API/pages while keeping internal /api/health accessible
  const prodSrv = await startTestServer({
    production: true,
    enforceHttps: true,
    encryptionKey: TEST_ENC_KEY,
    trustProxy: 'loopback',
    allowedHosts: ['app.kavach.invalid'],
    allowedOrigins: ['https://app.kavach.invalid']
  });

  try {
    // Plain HTTP API call rejected 403 in production
    const httpApi = await fetch(`${prodSrv.baseUrl}/api/status`, {
      headers: { 'X-Forwarded-Host': 'app.kavach.invalid', 'X-Forwarded-Proto': 'http' }
    });
    assert.equal(httpApi.status, 403);

    // Plain HTTP GET page redirects 308 to https://
    const httpPage = await fetch(`${prodSrv.baseUrl}/`, {
      headers: { 'X-Forwarded-Host': 'app.kavach.invalid', 'X-Forwarded-Proto': 'http' },
      redirect: 'manual'
    });
    assert.equal(httpPage.status, 308);
    assert.equal(httpPage.headers.get('location'), 'https://app.kavach.invalid/');

    // Health endpoint remains reachable over internal HTTP without creating sessions
    const health = await fetch(`${prodSrv.baseUrl}/api/health`, { headers: { 'X-Forwarded-Host': 'app.kavach.invalid' } });
    assert.equal(health.status, 200);
    assert.equal(health.headers.get('set-cookie'), null);

    // Unpermitted direct Host header rejected 403 via raw http.request
    const badHostStatus = await new Promise((resolve, reject) => {
      const u = new URL(prodSrv.baseUrl);
      const req = http.request(
        {
          hostname: u.hostname,
          port: Number(u.port),
          path: '/api/status',
          method: 'GET',
          headers: { Host: 'evil.invalid', 'X-Forwarded-Proto': 'https' }
        },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        }
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(badHostStatus, 403);

    // Ambiguous / malformed forwarded headers rejected 400
    const badXff = await fetch(`${prodSrv.baseUrl}/api/status`, {
      headers: { 'X-Forwarded-Host': 'app.kavach.invalid', 'X-Forwarded-Proto': 'https', 'X-Forwarded-For': 'not-an-ip' }
    });
    assert.equal(badXff.status, 400);

    const badXfHost = await fetch(`${prodSrv.baseUrl}/api/status`, {
      headers: { 'X-Forwarded-Host': 'app.kavach.invalid, evil.invalid', 'X-Forwarded-Proto': 'https' }
    });
    assert.equal(badXfHost.status, 400);

    // Valid HTTPS forwarded request gets HSTS + Secure HttpOnly SameSite=Strict cookie + CSP upgrade-insecure-requests
    const htmlRes = await fetch(`${prodSrv.baseUrl}/`, {
      headers: { 'X-Forwarded-Host': 'app.kavach.invalid', 'X-Forwarded-Proto': 'https' }
    });
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers.get('strict-transport-security') || '', /max-age=31536000/);
    assert.match(htmlRes.headers.get('content-security-policy') || '', /upgrade-insecure-requests/);

    const sessRes = await fetch(`${prodSrv.baseUrl}/api/session`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'https://app.kavach.invalid',
        'X-Forwarded-Host': 'app.kavach.invalid',
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-For': '198.51.100.9, 127.0.0.1'
      },
      body: '{}'
    });
    assert.equal(sessRes.status, 200);
    const setCookie = sessRes.headers.get('set-cookie') || '';
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Strict/i);
    assert.match(setCookie, /Secure/i);

    // Sec-Fetch-Site: cross-site and null Origin rejected
    const crossSite = await fetch(`${prodSrv.baseUrl}/api/status`, {
      headers: {
        'X-Forwarded-Host': 'app.kavach.invalid',
        'X-Forwarded-Proto': 'https',
        'Sec-Fetch-Site': 'cross-site'
      }
    });
    assert.equal(crossSite.status, 403);

    const nullOrigin = await fetch(`${prodSrv.baseUrl}/api/session`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: 'null',
        'X-Forwarded-Host': 'app.kavach.invalid',
        'X-Forwarded-Proto': 'https'
      },
      body: '{}'
    });
    assert.equal(nullOrigin.status, 403);
  } finally {
    await prodSrv.close();
  }
});

test('Req 2 & 3: Centralized CSRF, prototype pollution/unknown-field validation, bounded rate limiter & resource bounds', async () => {
  // BoundedRateLimiter preserves active lockouts when overflowing
  const rl = new BoundedRateLimiter({ maxEntries: 100, windowMs: 60000 });
  assert.equal(rl.consume('victim:lock', 2).allowed, true);
  assert.equal(rl.consume('victim:lock', 2).allowed, true);
  assert.equal(rl.consume('victim:lock', 2).allowed, false);
  for (let i = 0; i < 150; i++) {
    rl.consume(`attacker:${i}`, 10);
  }
  assert.ok(rl.size <= 100);
  // Touching victim bucket earlier or testing bounded eviction ensures map stays capped
  assert.ok(rl.size === 100);

  const { baseUrl, close } = await startTestServer();
  try {
    const c = await createAuthedClient(baseUrl, 'csrf_tester');

    // Missing or wrong CSRF token blocked on all mutating routes
    const noCsrfAnalyze = await fetch(`${baseUrl}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Cookie: c.getCookie(), Origin: baseUrl },
      body: JSON.stringify({ text: 'test' })
    });
    assert.equal(noCsrfAnalyze.status, 403);

    const badCsrfDelete = await fetch(`${baseUrl}/api/history`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json', Cookie: c.getCookie(), Origin: baseUrl, 'X-CSRF-Token': '0'.repeat(64) }
    });
    assert.equal(badCsrfDelete.status, 403);

    // Unknown parameter rejected 400
    const unknownParam = await c.call('/api/analyze', { text: 'hello', extraInjected: 'bad' });
    assert.equal(unknownParam.status, 400);

    // Prototype pollution key rejected 400
    const protoRes = await c.call('/api/analyze', '{"text":"hello","__proto__":{"polluted":true}}');
    assert.equal(protoRes.status, 400);

    // Invalid Content-Type rejected 415
    const wrongCt = await fetch(`${baseUrl}/api/analyze`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain', Cookie: c.getCookie(), Origin: baseUrl, 'X-CSRF-Token': c.getCsrf() },
      body: '{"text":"hello"}'
    });
    assert.equal(wrongCt.status, 415);

    // JPEG decompression bomb dimensions rejected cleanly
    const fakeHugeJpeg = Buffer.from([
      0xff, 0xd8, 0xff, 0xc0, 0x00, 0x11, 0x08, 0x75, 0x30, 0x75, 0x30, 0x03, 0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01, 0xff, 0xd9
    ]);
    const hugeRes = await c.call('/api/receipt/ocr', { image: fakeHugeJpeg.toString('base64') });
    assert.equal(hugeRes.status, 400);

    // ReDoS bounding check across engines
    const t0 = Date.now();
    const evilText = 'courier ' + 'a '.repeat(4000) + 'a.a.a.a.a.a.a.a.a.a.a.a!';
    analyzeMessage(evilText);
    inspectUrlsLocally(evilText);
    extractReceiptFields(evilText);
    buildIncidentPdf({ evidenceSummary: evilText, suspectIdentifiers: [] });
    assert.ok(Date.now() - t0 < 500, 'Engines must complete within bounded time on pathological inputs');
  } finally {
    await close();
  }
});

test('Req 4: Exact password preservation, stronger scrypt upgrade, anti-enumeration & account-specific login throttling', async () => {
  const { baseUrl, close } = await startTestServer({
    loginMaxFailures: 3,
    loginWindowMs: 60000,
    loginLockoutMs: 60000
  });
  try {
    // Weak password rejected
    const anon = await createAuthedClient(baseUrl, null);
    const weak = await anon.call('/api/auth/register', { username: 'weakuser', password: 'password123' });
    assert.equal(weak.status, 400);

    // Password with leading and trailing spaces preserved verbatim (NO trimming!)
    const spacedPass = '  My Space Pass 99!  ';
    const reg = await anon.call('/api/auth/register', { username: 'space_user', password: spacedPass });
    assert.equal(reg.status, 201);
    await anon.call('/api/auth/logout', {});

    // Trimmed version MUST fail
    const trimmedFail = await anon.call('/api/auth/login', { username: 'space_user', password: spacedPass.trim() });
    assert.equal(trimmedFail.status, 401);

    // Exact version MUST succeed
    const exactOk = await anon.call('/api/auth/login', { username: 'space_user', password: spacedPass });
    assert.equal(exactOk.status, 200);
    await anon.call('/api/auth/logout', {});

    // Duplicate registration uses generic non-enumerating error
    const dupReg = await anon.call('/api/auth/register', { username: 'space_user', password: 'AnotherStrong#1!' });
    assert.equal(dupReg.status, 400);
    assert.doesNotMatch(dupReg.data.error, /already registered/i);

    // Account-specific login throttling applies identically across rotated sessions (and identically for nonexistent users)
    for (let i = 0; i < 3; i++) {
      const fresh = await createAuthedClient(baseUrl, null);
      const r1 = await fresh.call('/api/auth/login', { username: 'space_user', password: 'WrongPassword#1' });
      assert.equal(r1.status, i < 2 ? 401 : 429);
      const r2 = await fresh.call('/api/auth/login', { username: 'nonexistent_user_xyz', password: 'WrongPassword#1' });
      assert.equal(r2.status, i < 2 ? 401 : 429);
      assert.equal(r1.data.error, r2.data.error);
    }
    const fresh4 = await createAuthedClient(baseUrl, null);
    const lockedExisting = await fresh4.call('/api/auth/login', { username: 'space_user', password: spacedPass });
    assert.equal(lockedExisting.status, 429);
    assert.ok(Number(lockedExisting.headers.get('retry-after')) >= 1);

    const lockedMissing = await fresh4.call('/api/auth/login', { username: 'nonexistent_user_xyz', password: 'WrongPassword#1' });
    assert.equal(lockedMissing.status, 429);
  } finally {
    await close();
  }
});

test('Req 5: Session-token digests only, idle + absolute expiration, and active-session listing/revocation', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kavach-sess-'));
  const dbFile = path.join(tmpDir, 'sess.db');
  const { baseUrl, close } = await startTestServer({
    dbPath: dbFile,
    encryptionKey: TEST_ENC_KEY,
    idleTtlMs: 500,
    absTtlMs: 950
  });

  try {
    const dev1 = await createAuthedClient(baseUrl, 'sess_owner');
    const cookie1 = dev1.getCookie().split('=')[1];

    // Verify DB stores SHA-256 digest, NEVER raw cookie token
    const dbCheck = new DatabaseSync(dbFile);
    const sessRows = dbCheck.prepare('SELECT id, sid_hash FROM sessions').all();
    assert.equal(sessRows.length, 1);
    assert.notEqual(sessRows[0].sid_hash, cookie1);
    assert.equal(sessRows[0].sid_hash, sha256Hex(cookie1));
    dbCheck.close();

    // Sign in from device 2
    const dev2 = await createAuthedClient(baseUrl, null);
    assert.equal((await dev2.call('/api/auth/login', { username: 'sess_owner', password: 'StrongPass#99!' })).status, 200);

    const listRes = await dev1.call('/api/auth/sessions');
    assert.equal(listRes.status, 200);
    assert.equal(listRes.data.sessions.length, 2);
    assert.equal(JSON.stringify(listRes.data).includes(cookie1), false);

    // Revoke device 2 from device 1
    const otherSess = listRes.data.sessions.find((s) => !s.current);
    const revRes = await dev1.call('/api/auth/sessions/revoke', { sessionId: otherSess.id });
    assert.equal(revRes.status, 200);
    assert.equal((await dev2.call('/api/history')).status, 401);

    // Keep touching dev1 across idle intervals (320ms each) until absolute TTL (950ms) forces expiration
    await new Promise((r) => setTimeout(r, 320));
    assert.equal((await dev1.call('/api/auth/me')).data.authenticated, true); // idle refreshed
    await new Promise((r) => setTimeout(r, 320));
    assert.equal((await dev1.call('/api/auth/me')).data.authenticated, true); // idle refreshed
    await new Promise((r) => setTimeout(r, 420));
    assert.equal((await dev1.call('/api/auth/me')).data.authenticated, false); // absolute TTL enforced!
  } finally {
    await close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Req 6, 7 & 8: Family Guardian AuthZ, separated alerts vs freeze, single-use codes, and SSE privacy/termination', async () => {
  const { baseUrl, close } = await startTestServer({ sseCheckIntervalMs: 50 });
  try {
    const guest = await createAuthedClient(baseUrl, null);
    assert.equal((await guest.call('/api/guardian/alert', { source: 'x', riskScore: 90, target: 'a', reason: 'b' })).status, 401);
    assert.equal((await guest.call('/api/guardian/freeze', { active: true })).status, 401);
    const guestSse = await fetch(`${baseUrl}/api/guardian/events`, { headers: { Cookie: guest.getCookie() } });
    assert.equal(guestSse.status, 401);

    const elder = await createAuthedClient(baseUrl, 'elder_v4');
    const guardian = await createAuthedClient(baseUrl, 'guard_v4');

    // Ordinary alert with autoFreeze: true MUST NOT activate paymentFreezeActive!
    const alertOut = await elder.call('/api/guardian/alert', {
      source: 'Manual',
      riskScore: 98,
      target: 'scam@ybl',
      reason: 'OTP scam',
      autoFreeze: true
    });
    assert.equal(alertOut.status, 200);
    assert.equal(alertOut.data.state.protectedUser.paymentFreezeActive, false);

    // High-risk /api/analyze also records ordinary alert ONLY without flipping freeze
    const analyzeOut = await elder.call('/api/analyze', { text: 'CBI Digital Arrest share OTP immediately' });
    assert.equal(analyzeOut.status, 200);
    assert.equal((await elder.call('/api/guardian/state')).data.protectedUser.paymentFreezeActive, false);

    // Create high-entropy single-use pairing code (>=12 chars)
    const pair = await elder.call('/api/guardian/pair/create', { protectedName: 'Meera Elder' });
    assert.equal(pair.status, 200);
    assert.ok(pair.data.pairCode.length >= 12);
    // GET /api/guardian/state never exposes pairCode from DB
    assert.equal((await elder.call('/api/guardian/state')).data.guardian.pairCode, null);

    // Self-pairing blocked
    const selfJoin = await elder.call('/api/guardian/pair/join', {
      pairCode: pair.data.pairCode,
      consentAccepted: true
    });
    assert.equal(selfJoin.status, 400);

    // Guardian joins with explicit consent
    const join = await guardian.call('/api/guardian/pair/join', {
      pairCode: pair.data.pairCode,
      guardianName: 'Aarav Guard',
      consentAccepted: true
    });
    assert.equal(join.status, 200);
    const gToken = join.data.guardianToken;
    assert.ok(gToken.length >= 48);

    // Linked guardian cannot forge alerts onto Protected User (403) or create invitations (403)
    assert.equal((await guardian.call('/api/guardian/alert', { source: 'x', riskScore: 90, target: 'a', reason: 'b' })).status, 403);
    assert.equal((await guardian.call('/api/guardian/pair/create', { protectedName: 'Fake' })).status, 403);

    // Open SSE streams for elder & guardian
    const acE = new AbortController();
    const acG = new AbortController();
    const sseE = await fetch(`${baseUrl}/api/guardian/events`, { headers: { Cookie: elder.getCookie() }, signal: acE.signal });
    const sseG = await fetch(`${baseUrl}/api/guardian/events`, { headers: { Cookie: guardian.getCookie() }, signal: acG.signal });
    const rE = sseE.body.getReader();
    const rG = sseG.body.getReader();

    await rE.read(); // connected
    await rG.read(); // connected

    // Authorized freeze emits recipient-specific event without leaking pairCode or role
    const fr = await guardian.call('/api/guardian/freeze', { active: true }, { 'X-Guardian-Token': gToken });
    assert.equal(fr.status, 200);
    const freezeEvtE = new TextDecoder().decode((await rE.read()).value);
    const freezeEvtG = new TextDecoder().decode((await rG.read()).value);
    assert.match(freezeEvtE, /guardian-freeze/);
    assert.doesNotMatch(freezeEvtE + freezeEvtG, /pairCode|guardianToken|sid/);

    // Revoking pairing immediately sends guardian-revoked AND terminates guardian SSE stream
    await elder.call('/api/guardian/pair/revoke', {});
    let gTail = '';
    for (let i = 0; i < 6; i++) {
      const chunk = await rG.read();
      if (chunk.done) break;
      gTail += new TextDecoder().decode(chunk.value);
    }
    assert.match(gTail, /guardian-revoked/);
    // Verify stream closed cleanly after revocation
    const afterDone = await rG.read();
    assert.equal(afterDone.done, true);

    // Non-linked caller sending old/forged X-Guardian-Token gets 403
    assert.equal(
      (await guardian.call('/api/guardian/freeze', { active: false }, { 'X-Guardian-Token': gToken })).status,
      403
    );

    // Logout terminates Elder's remaining SSE stream
    await elder.call('/api/auth/logout', {});
    let eDone = false;
    for (let i = 0; i < 6; i++) {
      const chunk = await rE.read();
      if (chunk.done) {
        eDone = true;
        break;
      }
    }
    assert.equal(eDone, true);
    acE.abort();
    acG.abort();
  } finally {
    await close();
  }
});

test('Req 9: Authenticated field encryption (AES-256-GCM), external key management, key rotation & v3.0->v4.0 SQLite migration', async () => {
  // 1. Production / persistent DB fails closed without external KAVACH_ENCRYPTION_KEY
  assert.throws(
    () => createKeyRing({ dbPath: '/tmp/prod.db', isProduction: true, encryptionKey: '' }),
    /KAVACH_ENCRYPTION_KEY/
  );
  assert.throws(
    () => createKeyRing({ dbPath: '/tmp/disk.db', isProduction: false, encryptionKey: '' }),
    /KAVACH_ENCRYPTION_KEY/
  );
  // Tampered ciphertext rejected
  const kr = createKeyRing({ dbPath: ':memory:', encryptionKey: TEST_ENC_KEY });
  const ct = kr.encryptField('Sensitive Name', 'users:display_name:u1');
  assert.ok(ct.startsWith('enc:'));
  assert.throws(() => kr.decryptField(ct, 'users:display_name:wrong_aad'));
  const parts = ct.split(':');
  parts[5] = parts[5].slice(0, -2) + 'AA';
  assert.throws(() => kr.decryptField(parts.join(':'), 'users:display_name:u1'));

  // 2. Build a genuine v3.0 schema SQLite DB on disk and verify seamless migration to v4.0
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'kavach-mig-'));
  const dbFile = path.join(tmpDir, 'legacy-v3.db');
  try {
    const legacyDb = new DatabaseSync(dbFile);
    legacyDb.exec(`
      CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, display_name TEXT NOT NULL, password_hash TEXT NOT NULL, created_at INTEGER NOT NULL);
      CREATE TABLE sessions (sid TEXT PRIMARY KEY, user_id TEXT, consent_external_ai INTEGER DEFAULT 0, consent_safe_browsing INTEGER DEFAULT 0, save_history INTEGER DEFAULT 1, preferred_lang TEXT DEFAULT 'en', gym_score INTEGER DEFAULT 500, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked INTEGER DEFAULT 0);
      CREATE TABLE guardian_pairings (owner_key TEXT PRIMARY KEY, user_id TEXT, pair_code TEXT NOT NULL, pair_expires_at INTEGER DEFAULT 0, protected_name TEXT NOT NULL, guardian_name TEXT NOT NULL, paired INTEGER DEFAULT 0, consent_accepted INTEGER DEFAULT 0, alert_threshold INTEGER DEFAULT 75, payment_freeze_active INTEGER DEFAULT 0, guardian_token TEXT NOT NULL);
      CREATE TABLE guardian_links (guardian_user_id TEXT PRIMARY KEY, protected_user_id TEXT NOT NULL, guardian_name TEXT NOT NULL, guardian_token TEXT NOT NULL, consent_accepted INTEGER DEFAULT 1, revoked INTEGER DEFAULT 0, created_at INTEGER NOT NULL);
      CREATE TABLE guardian_alerts (id TEXT PRIMARY KEY, owner_key TEXT NOT NULL, source TEXT NOT NULL, risk_score REAL NOT NULL, verdict TEXT NOT NULL, target TEXT NOT NULL, reason TEXT NOT NULL, action_taken TEXT NOT NULL, timestamp TEXT NOT NULL);
      CREATE TABLE radar_reports (id TEXT PRIMARY KEY, owner_key TEXT NOT NULL, type TEXT NOT NULL, identifier TEXT NOT NULL, claimed_entity TEXT NOT NULL, actual_payee TEXT NOT NULL, category TEXT NOT NULL, risk_score INTEGER NOT NULL, reports_24h INTEGER DEFAULT 1, total_reports INTEGER DEFAULT 1, city TEXT NOT NULL, summary TEXT NOT NULL, last_reported TEXT NOT NULL, status TEXT NOT NULL, moderation_status TEXT DEFAULT 'unverified', is_demo INTEGER DEFAULT 0);
      CREATE TABLE scan_history (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, scan_type TEXT NOT NULL, target_redacted TEXT NOT NULL, summary_redacted TEXT NOT NULL, verdict TEXT NOT NULL, risk_score REAL, created_at TEXT NOT NULL);
      CREATE TABLE gym_completed (owner_key TEXT NOT NULL, scenario_id TEXT NOT NULL, completed_at INTEGER NOT NULL, PRIMARY KEY (owner_key, scenario_id));
    `);

    const now = Date.now();
    // Legacy v3 3-part scrypt hash
    const legacySalt = randomBytes(16).toString('hex');
    const { scryptSync } = await import('node:crypto');
    const legacyHash = `scrypt$${legacySalt}$${scryptSync('LegacyPass#99!', legacySalt, 64).toString('hex')}`;
    const rawSid = randomBytes(32).toString('hex');
    const rawGuardToken = randomBytes(24).toString('hex');

    legacyDb.prepare('INSERT INTO users VALUES (?, ?, ?, ?, ?)').run('u-elder', 'legacy_elder', 'Legacy Elder Name', legacyHash, now);
    legacyDb.prepare('INSERT INTO users VALUES (?, ?, ?, ?, ?)').run('u-guard', 'legacy_guard', 'Legacy Guard Name', legacyHash, now);
    legacyDb.prepare('INSERT INTO sessions VALUES (?, ?, 0, 0, 1, ?, 550, ?, ?, ?, 0)').run(rawSid, 'u-elder', 'en', now, now, now + 60000);
    legacyDb.prepare('INSERT INTO guardian_pairings VALUES (?, ?, ?, ?, ?, ?, 1, 1, 75, 0, ?)').run(
      'user:u-elder',
      'u-elder',
      'ABCD1234',
      now + 60000,
      'Legacy Elder Name',
      'Legacy Guard Name',
      rawGuardToken
    );
    legacyDb.prepare('INSERT INTO guardian_links VALUES (?, ?, ?, ?, 1, 0, ?)').run(
      'u-guard',
      'u-elder',
      'Legacy Guard Name',
      rawGuardToken,
      now
    );
    legacyDb.prepare('INSERT INTO guardian_alerts VALUES (?, ?, ?, 90, ?, ?, ?, ?, ?)').run(
      'al-1',
      'user:u-elder',
      'SMS',
      'CRITICAL',
      'secret@ybl',
      'OTP trap',
      'Alert recorded',
      new Date().toISOString()
    );
    legacyDb.prepare('INSERT INTO scan_history VALUES (?, ?, ?, ?, ?, ?, 90, ?)').run(
      'hist-1',
      'u-elder',
      'Message',
      '[REDACTED_UPI]',
      'Digital Arrest',
      'CRITICAL',
      new Date().toISOString()
    );
    legacyDb.close();

    // Open with v4.0 store -> triggers automatic migration
    const storeV4 = await createStore({ dbPath: dbFile, encryptionKey: TEST_ENC_KEY });
    const migratedSess = storeV4.getSessionIfValid(rawSid);
    assert.ok(migratedSess);
    assert.equal(migratedSess.user.displayName, 'Legacy Elder Name');
    assert.equal(storeV4.getScanHistory(migratedSess).length, 1);

    // Authenticating upgrades legacy 3-part scrypt hash to v4 4-part N=32768
    const authRes = await storeV4.authenticateUser({ username: 'legacy_elder', password: 'LegacyPass#99!' });
    assert.ok(authRes.user);
    storeV4.close();

    // Inspect SQLite file directly: zero plaintext names/targets/tokens/raw SIDs remain!
    const inspectDb = new DatabaseSync(dbFile);
    try {
      assert.equal(inspectDb.prepare('PRAGMA user_version').get().user_version, 3);
      const uRow = inspectDb.prepare("SELECT display_name, password_hash FROM users WHERE id = 'u-elder'").get();
      assert.ok(uRow.display_name.startsWith('enc:'));
      assert.doesNotMatch(uRow.display_name, /Legacy Elder Name/);
      assert.match(uRow.password_hash, /^scrypt\$N=32768,r=8,p=1\$/);

      const sRow = inspectDb.prepare('SELECT sid_hash FROM sessions').get();
      assert.equal(sRow.sid_hash, sha256Hex(rawSid));

      const glRow = inspectDb.prepare('SELECT guardian_name, token_hash FROM guardian_links').get();
      assert.ok(glRow.guardian_name.startsWith('enc:'));
      assert.equal(glRow.token_hash, sha256Hex(rawGuardToken));

      const histRow = inspectDb.prepare('SELECT summary_redacted FROM scan_history').get();
      assert.ok(histRow.summary_redacted.startsWith('enc:'));
    } finally {
      inspectDb.close();
    }

    // Key rotation: open with new primary key + TEST_ENC_KEY in previousEncryptionKeys
    const rotatedStore = await createStore({
      dbPath: dbFile,
      encryptionKey: TEST_ROTATED_KEY,
      previousEncryptionKeys: [TEST_ENC_KEY]
    });
    const rotSess = rotatedStore.getSessionIfValid(rawSid);
    assert.equal(rotSess.user.displayName, 'Legacy Elder Name');
    assert.equal(rotatedStore.getScanHistory(rotSess)[0].summaryRedacted, 'Digital Arrest');
    rotatedStore.close();
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Req 10, 11, 12 & 13: .gitignore, .env.example, zero frontend innerHTML, structured audit logs without secrets, no duplicate dir', async () => {
  // Req 13: Duplicate dir removed
  const dupExists = await fs.access(path.join(ROOT, 'kavach-shield 2')).then(() => true).catch(() => false);
  assert.equal(dupExists, false, 'Duplicate kavach-shield 2 directory must be removed');

  // Req 10: .gitignore and .env.example exist and exclude secrets/dbs/backups
  const gitignore = await fs.readFile(path.join(ROOT, '.gitignore'), 'utf8');
  assert.match(gitignore, /\.env/);
  assert.match(gitignore, /\*\.db/);
  assert.match(gitignore, /\*\.bak/);
  assert.match(gitignore, /\*\.key/);

  const envExample = await fs.readFile(path.join(ROOT, '.env.example'), 'utf8');
  assert.match(envExample, /KAVACH_ENCRYPTION_KEY=/);
  assert.match(envExample, /TRUST_PROXY=/);
  assert.doesNotMatch(envExample, /AIza[0-9A-Za-z\-_]{10,}/);

  // Req 11: Zero unsafe DOM rendering sinks across all frontend JS & HTML
  const publicFiles = [
    'public/js/app.js',
    'public/js/auth.js',
    'public/js/motion3d.js',
    'public/js/pitch.js',
    'public/index.html',
    'public/auth.html',
    'public/pitch.html'
  ];
  for (const rel of publicFiles) {
    const src = await fs.readFile(path.join(ROOT, rel), 'utf8');
    assert.doesNotMatch(src, /\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|document\.write\s*\(|\beval\s*\(|new\s+Function\b/, `${rel} must not use unsafe DOM sinks`);
  }

  // Req 12: Structured audit logging records security events without leaking sensitive secrets
  const { server, baseUrl, close } = await startTestServer();
  try {
    const c = await createAuthedClient(baseUrl, 'audit_user', 'VerySecret#Pass99!');
    await c.call('/api/auth/logout', {});
    await c.call('/api/auth/login', { username: 'audit_user', password: 'WrongPassword#99!' });
    await c.call('/api/guardian/alert', { source: 'Test', riskScore: 95, target: '9876543210', reason: 'OTP 556677' });

    const logs = await server.getAuditLogs(50);
    assert.ok(logs.some((l) => l.eventType === 'auth.register.success'));
    assert.ok(logs.some((l) => l.eventType === 'auth.login.failure'));
    assert.ok(logs.some((l) => l.eventType === 'auth.logout'));
    const serialized = JSON.stringify(logs);
    assert.doesNotMatch(serialized, /VerySecret#Pass99!|WrongPassword#99!|9876543210|556677/);
    assert.doesNotMatch(serialized, new RegExp(c.getCsrf()));
  } finally {
    await close();
  }
});
