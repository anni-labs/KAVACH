import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createHmac } from 'node:crypto';

import { createAppServer } from '../server.js';
import { ConcurrencyPool } from '../security/concurrency.js';
import { BoundedRateLimiter } from '../security/rateLimit.js';
import { parseProxyConfig, resolveRequestContext } from '../security/proxy.js';
import { buildPageCsp } from '../security/middleware.js';
import { optionalGeminiAnalyze, validateGeminiPayload } from '../engine/geminiClient.js';
import { buildIncidentPdf, shapeDevanagariText } from '../engine/pdfReport.js';
import { verifyAudioModelIntegrity, classifyAudioDeepfake, buildAudioModelManifest } from '../engine/audioDeepfakeModel.js';
import { screenMessageLocally, screenUpiLocally } from '../public/js/localGuard.js';

const ROOT = path.resolve(import.meta.dirname, '..');
const TEST_ENC_KEY = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function decodeBase32(str) {
  const clean = String(str).toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

function totpForSecret(secret, nowMs = Date.now()) {
  const key = decodeBase32(secret);
  const counter = BigInt(Math.floor(nowMs / 1000 / 30));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(counter);
  const hmac = createHmac('sha1', key).update(msg).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const bin =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  return String(bin % 1_000_000).padStart(6, '0');
}

function extractCookies(res) {
  const list = res.headers.getSetCookie ? res.headers.getSetCookie() : [res.headers.get('set-cookie')].filter(Boolean);
  const out = {};
  for (const item of list) {
    const kv = item.split(';')[0];
    const eq = kv.indexOf('=');
    if (eq > 0) out[kv.slice(0, eq).trim()] = kv.slice(eq + 1).trim();
  }
  return out;
}

test('ConcurrencyPool holds capacity slot until underlying processing settles, even past cleanupGraceMs', async () => {
  const pool = new ConcurrencyPool({ maxConcurrent: 1, busyMessage: 'Service busy' });
  let cleanupDone = false;

  const hangingTask = pool.run(
    async (signal) => {
      await new Promise((resolve) => {
        signal.addEventListener(
          'abort',
          () => {
            setTimeout(() => {
              cleanupDone = true;
              resolve('late-cleanup-done');
            }, 140);
          },
          { once: true }
        );
      });
    },
    { timeoutMs: 20, cleanupGraceMs: 25 }
  );

  // Grace period (25ms) expires at ~45ms while underlying task continues cleaning up until ~160ms:
  // Caller receives prompt 504 timeout error, YET pool.active stays 1 until underlying processing terminates!
  await assert.rejects(hangingTask, /timed out/i);
  assert.equal(cleanupDone, false, 'Grace period elapsed before slow underlying cleanup finished');
  assert.equal(pool.active, 1, 'Capacity MUST remain held after cleanupGraceMs until processing settles');
  await assert.rejects(pool.run(async () => 'should-block'), /Service busy/i);

  // Wait for underlying cleanup to terminate
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(cleanupDone, true);
  assert.equal(pool.active, 0, 'Capacity released only once underlying task terminated');

  const nextOut = await pool.run(async () => 'second-ok');
  assert.equal(nextOut, 'second-ok');
});

test('BoundedRateLimiter preserves unexpired counters and active lockouts under storage pressure', () => {
  const now = Date.now();

  // 1) Active restrictions never evicted on maxRestrictions overflow
  const lockLimiter = new BoundedRateLimiter({ maxEntries: 100, maxRestrictions: 2, windowMs: 60_000 });
  assert.equal(lockLimiter.consume('victimA', 1, now).allowed, true);
  assert.equal(lockLimiter.consume('victimA', 1, now + 10).allowed, false);
  assert.equal(lockLimiter.consume('victimB', 1, now + 20).allowed, true);
  assert.equal(lockLimiter.consume('victimB', 1, now + 30).allowed, false);
  assert.equal(lockLimiter.restrictionCount, 2);

  assert.equal(lockLimiter.consume('attackerOverflow', 1, now + 40).allowed, true);
  lockLimiter.consume('attackerOverflow', 1, now + 50);
  assert.equal(lockLimiter.restrictionCount, 2);
  assert.equal(lockLimiter.consume('victimA', 1, now + 100).allowed, false);
  assert.equal(lockLimiter.consume('victimB', 1, now + 100).allowed, false);
  assert.equal(lockLimiter.consume('randomFreshKey', 1, now + 100).saturated, true);

  // 2) Unexpired partial counters in buckets NEVER prematurely evicted under maxEntries storage pressure
  const bucketLimiter = new BoundedRateLimiter({ maxEntries: 3, maxRestrictions: 10, windowMs: 60_000 });
  assert.equal(bucketLimiter.consume('victimCounter', 3, now).allowed, true); // 1/3
  assert.equal(bucketLimiter.consume('victimCounter', 3, now + 5).allowed, true); // 2/3
  assert.equal(bucketLimiter.consume('fill1', 5, now + 10).allowed, true);
  assert.equal(bucketLimiter.consume('fill2', 5, now + 15).allowed, true);
  assert.equal(bucketLimiter.size, 3);

  // Flood untracked overflow keys -> fail closed without resetting victimCounter
  for (let i = 0; i < 10; i++) {
    const ov = bucketLimiter.consume(`flood_${i}`, 5, now + 20);
    assert.equal(ov.allowed, false);
    assert.equal(ov.saturated, true);
  }
  assert.equal(bucketLimiter.size, 3);
  assert.equal(bucketLimiter.consume('victimCounter', 3, now + 25).allowed, true); // 3/3 allowed
  assert.equal(bucketLimiter.consume('victimCounter', 3, now + 30).allowed, false); // counter hit limit 3 -> blocked!
});

test('Production host validation permits strict Docker internal loopback healthcheck only on health routes', async () => {
  assert.throws(
    () =>
      parseProxyConfig({
        isProduction: true,
        env: { NODE_ENV: 'production', ALLOWED_HOSTS: '', ALLOWED_ORIGINS: '', RAILWAY_PUBLIC_DOMAIN: '' }
      }),
    /Production configuration requires explicit ALLOWED_HOSTS and ALLOWED_ORIGINS/i
  );

  const prodCfg = parseProxyConfig({
    isProduction: true,
    env: {
      NODE_ENV: 'production',
      ALLOWED_HOSTS: 'kavach-prod.example.com',
      ALLOWED_ORIGINS: 'https://kavach-prod.example.com'
    }
  });

  // Direct Docker container loopback health probe succeeds on /healthz
  const dockerHealth = resolveRequestContext(
    { headers: { host: '127.0.0.1:3456' }, socket: { remoteAddress: '127.0.0.1' } },
    prodCfg,
    { isHealthRoute: true }
  );
  assert.equal(dockerHealth.valid, true);

  // Loopback host header rejected on API/non-health routes and whenever forwarding headers or external peer exist
  const loopbackApiRejected = resolveRequestContext(
    { headers: { host: '127.0.0.1:3456' }, socket: { remoteAddress: '127.0.0.1' } },
    prodCfg,
    { isHealthRoute: false }
  );
  assert.equal(loopbackApiRejected.valid, false);
  assert.equal(loopbackApiRejected.status, 403);

  const spoofedExternal = resolveRequestContext(
    { headers: { host: '127.0.0.1:3456' }, socket: { remoteAddress: '203.0.113.5' } },
    prodCfg,
    { isHealthRoute: true }
  );
  assert.equal(spoofedExternal.valid, false);
  assert.equal(spoofedExternal.status, 403);

  const forwardedLoopback = resolveRequestContext(
    { headers: { host: '127.0.0.1:3456', 'x-forwarded-for': '203.0.113.5' }, socket: { remoteAddress: '127.0.0.1' } },
    prodCfg,
    { isHealthRoute: true }
  );
  assert.equal(forwardedLoopback.valid, false);
  assert.equal(forwardedLoopback.status, 403);

  // Railway healthcheck.railway.app remains strictly isolated to trusted Railway proxy health routes
  const railCfg = parseProxyConfig({
    isProduction: true,
    env: {
      NODE_ENV: 'production',
      RAILWAY_ENVIRONMENT: 'production',
      RAILWAY_PUBLIC_DOMAIN: 'kavach-sec.up.railway.app'
    }
  });
  assert.equal(railCfg.trustMode, 'private');
  const healthCtx = resolveRequestContext(
    {
      headers: { host: 'healthcheck.railway.app', 'x-real-ip': '198.51.100.42', 'x-forwarded-proto': 'https' },
      socket: { remoteAddress: '100.64.5.20' }
    },
    railCfg,
    { isHealthRoute: true }
  );
  assert.equal(healthCtx.valid, true);
  assert.equal(healthCtx.clientIp, '198.51.100.42');

  const apiHealthHostCtx = resolveRequestContext(
    {
      headers: { host: 'healthcheck.railway.app', 'x-real-ip': '198.51.100.42', 'x-forwarded-proto': 'https' },
      socket: { remoteAddress: '100.64.5.20' }
    },
    railCfg,
    { isHealthRoute: false }
  );
  assert.equal(apiHealthHostCtx.valid, false);

  // Live production server check: HTTP loopback /healthz succeeds with ENFORCE_HTTPS=true while /api/status rejects 127.0.0.1
  const prodServer = createAppServer({
    dbPath: ':memory:',
    encryptionKey: TEST_ENC_KEY,
    isProduction: true,
    enforceHttps: true,
    allowedHosts: 'kavach-prod.example.com',
    allowedOrigins: 'https://kavach-prod.example.com',
    auditStdout: false
  });
  await new Promise((r) => prodServer.listen(0, '127.0.0.1', r));
  try {
    const port = prodServer.address().port;
    const hz = await fetch(`http://127.0.0.1:${port}/healthz`);
    assert.equal(hz.status, 200);
    assert.deepEqual(await hz.json(), { status: 'ok' });
    const apiBlocked = await fetch(`http://127.0.0.1:${port}/api/status`);
    assert.equal(apiBlocked.status, 403);
  } finally {
    await new Promise((r) => prodServer.close(r));
  }
});

test('Gemini client uses x-goog-api-key header, rejects >32KB payload, and enforces strict JSON schema', async () => {
  const prevKey = process.env.GEMINI_API_KEY;
  process.env.GEMINI_API_KEY = 'fake-test-credential-only';
  try {
    let seenUrl = '';
    let seenHeaderKey = '';
    const okRes = await optionalGeminiAnalyze('Urgent KYC OTP trap', 'CRITICAL', true, {
      fetchImpl: async (url, init) => {
        seenUrl = url;
        seenHeaderKey = init.headers['x-goog-api-key'];
        return new Response(
          JSON.stringify({
            candidates: [
              {
                content: {
                  parts: [
                    {
                      text: JSON.stringify({
                        riskLevel: 'CRITICAL',
                        scamCategory: 'KYC_PHISHING',
                        evidence: ['Asks for OTP'],
                        explanation: 'Fraudsters coerce urgent verification.',
                        recommendedAction: 'Do not reply or share OTP.'
                      })
                    }
                  ]
                }
              }
            ]
          }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        );
      }
    });
    assert.equal(seenUrl.includes('?key='), false, 'API key MUST NEVER appear in URL query string');
    assert.equal(seenHeaderKey, 'fake-test-credential-only');
    assert.equal(okRes.used, true);
    assert.equal(okRes.insight.riskLevel, 'CRITICAL');

    const bigRes = await optionalGeminiAnalyze('test oversized', 'CAUTION', true, {
      fetchImpl: async () => new Response('A'.repeat(40000), { status: 200 })
    });
    assert.equal(bigRes.used, false);

    assert.equal(validateGeminiPayload({ riskLevel: 'CRITICAL', scamCategory: 'X', explanation: 'Y', injectedAdmin: true }), null);
    assert.equal(validateGeminiPayload({ riskLevel: 'CRITICAL', scamCategory: 'X', explanation: 'Y', evidence: [123] }), null);
  } finally {
    if (prevKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevKey;
  }
});

test('Audio manifest verification pins every artifact in production and disables inference when incomplete', async () => {
  const tmpCache = await fs.mkdtemp(path.join(os.tmpdir(), 'kavach-onnx-test-'));
  const prevEnv = {
    NODE_ENV: process.env.NODE_ENV,
    KAVACH_ENABLE_LOCAL_MODEL: process.env.KAVACH_ENABLE_LOCAL_MODEL,
    KAVACH_AUDIO_MODEL_MANIFEST: process.env.KAVACH_AUDIO_MODEL_MANIFEST,
    KAVACH_AUDIO_MODEL_SHA256: process.env.KAVACH_AUDIO_MODEL_SHA256
  };
  try {
    const modelRoot = path.join(tmpCache, 'ai8shiro', 'deepfake-audio-wav2vec2-ONNX');
    const onnxDir = path.join(modelRoot, 'onnx');
    await fs.mkdir(onnxDir, { recursive: true });
    await fs.writeFile(path.join(modelRoot, 'config.json'), '{"model_type":"wav2vec2"}');
    await fs.writeFile(path.join(modelRoot, 'preprocessor_config.json'), '{"sampling_rate":16000}');
    await fs.writeFile(path.join(onnxDir, 'model_q4.onnx'), Buffer.alloc(2048, 0x08));

    const manifest = await buildAudioModelManifest({ cacheDir: tmpCache });
    const manifestPath = path.join(tmpCache, 'audio-manifest.json');
    await fs.writeFile(manifestPath, JSON.stringify(manifest));

    // Missing manifest in production MUST fail verification
    const noManifestProd = await verifyAudioModelIntegrity({ cacheDir: tmpCache }, { isProduction: true, manifestSpec: '' });
    assert.equal(noManifestProd.ok, false);
    assert.equal(noManifestProd.manifestVerified, false);

    // Valid complete manifest passes cleanly
    const validProd = await verifyAudioModelIntegrity({ cacheDir: tmpCache }, { isProduction: true, manifestSpec: manifestPath });
    assert.equal(validProd.ok, true);
    assert.equal(validProd.manifestVerified, true);

    // Tampered config.json fails manifest check immediately
    await fs.writeFile(path.join(modelRoot, 'config.json'), '{"model_type":"tampered"}');
    const tamperedProd = await verifyAudioModelIntegrity({ cacheDir: tmpCache }, { isProduction: true, manifestSpec: manifestPath });
    assert.equal(tamperedProd.ok, false);
    assert.equal(tamperedProd.manifestVerified, false);

    // Restore config.json and drop rogue unmanifested artifact -> rejected!
    await fs.writeFile(path.join(modelRoot, 'config.json'), '{"model_type":"wav2vec2"}');
    await fs.writeFile(path.join(onnxDir, 'extra_unpinned.onnx'), Buffer.alloc(2048, 0x08));
    const rogueProd = await verifyAudioModelIntegrity({ cacheDir: tmpCache }, { isProduction: true, manifestSpec: manifestPath });
    assert.equal(rogueProd.ok, false);

    // Production classifyAudioDeepfake keeps inference disabled (INCONCLUSIVE) when manifest is missing/incomplete
    process.env.NODE_ENV = 'production';
    process.env.KAVACH_ENABLE_LOCAL_MODEL = 'true';
    delete process.env.KAVACH_AUDIO_MODEL_MANIFEST;
    delete process.env.KAVACH_AUDIO_MODEL_SHA256;
    const pcm16k = Array.from({ length: 16000 * 2 }, (_, i) => 0.25 * Math.sin((2 * Math.PI * 190 * i) / 16000));
    const verdict = await classifyAudioDeepfake({ pcm16k });
    assert.equal(verdict.evaluated, false);
    assert.match(verdict.verdict, /^INCONCLUSIVE/);
    assert.equal(verdict.fakeProbability, null);
    assert.equal(verdict.realProbability, null);
  } finally {
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    await fs.rm(tmpCache, { recursive: true, force: true }).catch(() => {});
  }
});

test('Devanagari UTF-8 PDF uses HarfBuzz OpenType shaping (reordering, conjuncts, Marathi locl, ActualText) and PII redaction', () => {
  const hiDigital = shapeDevanagariText('डिजिटल क्षत्रिय', 'hi');
  assert.equal(hiDigital.shaped, true, 'HarfBuzz shaper must be active for complex Devanagari shaping');
  // 'डिजिटल' = 6 chars + space + 'क्षत्रिय' = 8 chars -> 15 codepoints shaped down to fewer glyphs via conjuncts क्ष & त्र
  assert.ok(hiDigital.glyphs.length < 15, 'Conjunct ligatures (क्ष, त्र) must compress raw codepoint count');
  // In 'डिजिटल' (ड + ि ...), short i matra (GID 540) reorders BEFORE ड (GID 68)
  assert.equal(hiDigital.glyphs[0].gid, 540);
  assert.equal(hiDigital.glyphs[1].gid, 68);

  // Marathi OpenType 'locl' alternate shaping for ल vs Hindi ल
  const hiLa = shapeDevanagariText('ल', 'hi').glyphs[0].gid;
  const mrLa = shapeDevanagariText('ल', 'mr').glyphs[0].gid;
  assert.notEqual(hiLa, mrLa, 'Marathi lang="mr" must engage distinct OpenType locl glyph variant for ल');

  const pdf = buildIncidentPdf(
    {
      referenceId: 'KVC-1930-MR99',
      generatedAt: '2026-12-12T10:00:00.000Z',
      lang: 'mr',
      category: 'डिजिटल अटक वॉरंट / क्षत्रिय टेस्ट',
      riskScore: 94,
      suspectIdentifiers: ['9876543210', 'fraud99@okicici'],
      evidenceSummary: 'कृपया OTP आणि PIN शेअर करू नका. तुरंत 1930 वर कॉल करा.',
      immediateSteps: ['1930 वर कॉल करा.']
    },
    { redact: true }
  );
  const text = pdf.toString('latin1');
  assert.ok(text.startsWith('%PDF-1.4'));
  assert.ok(text.includes('/Subtype /Type0'), 'Unicode PDF must embed Type0 CID font');
  assert.ok(text.includes('/Encoding /Identity-H'));
  assert.ok(text.includes('/FontFile2'));
  assert.ok(text.includes('/ToUnicode'));
  assert.ok(text.includes('/Span << /ActualText <FEFF'), 'Complex shaped Devanagari runs must include UTF-16BE ActualText spans');
  assert.doesNotMatch(text, /9876543210/);
  assert.doesNotMatch(text, /fraud99@okicici/);
});

test('Browser-local screening module matches multilingual threats & CSP locks script-src self + SRI hashes', async () => {
  const hi = screenMessageLocally('तुरंत OTP बताएं और AnyDesk डाउनलोड करें वरना बिजली कटेगी');
  assert.equal(hi.verdict, 'CRITICAL');
  assert.equal(hi.processingMode, 'browser-local');
  assert.match(hi.limitations.join(' '), /without.*external APIs/i);

  const mr = screenMessageLocally('डिजिटल अटक वॉरंट निघाले आहे, तात्काळ पैसे ट्रान्सफर करा');
  assert.equal(mr.verdict, 'CRITICAL');

  const safe = screenMessageLocally('Reminder: Tomorrow project demo at 10 AM in Lab 3.');
  assert.equal(safe.verdict, 'LOW RISK — No Known Threat Signals Detected');

  const upi = screenUpiLocally('upi://collect?pa=refund@okaxis&am=5000&tn=cashback%20prize');
  assert.equal(upi.verdict, 'CRITICAL');

  assert.match(buildPageCsp(), /script-src 'self'/);
  const html = await fs.readFile(path.join(ROOT, 'public', 'index.html'), 'utf8');
  const scripts = [...html.matchAll(/src="(\/vendor\/[^"]+)"[^>]*integrity="(sha384-[^"]+)"/g)];
  assert.ok(scripts.length >= 3);
  for (const [, relPath, expectedSri] of scripts) {
    const buf = await fs.readFile(path.join(ROOT, 'public', relPath.replace(/^\/+/, '')));
    const actual = 'sha384-' + crypto.createHash('sha384').update(buf).digest('base64');
    assert.equal(actual, expectedSri);
  }
});

test('HTTP Server: MFA enrollment session binding, replacement re-auth, session rotation, minimal health & /api/diagnostics', async () => {
  const server = createAppServer({ dbPath: ':memory:', encryptionKey: TEST_ENC_KEY, auditStdout: false });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    const h = await fetch(`${baseUrl}/api/health`);
    assert.equal(h.status, 200);
    assert.deepEqual(await h.json(), { status: 'ok' }, 'Public /api/health must return minimal { status: "ok" } only');
    assert.equal(extractCookies(h).kavach_session, undefined, '/api/health must never create session cookies');

    const hz = await fetch(`${baseUrl}/healthz`);
    assert.equal(hz.status, 200);
    assert.deepEqual(await hz.json(), { status: 'ok' });

    const makeClient = async () => {
      const res = await fetch(`${baseUrl}/api/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: baseUrl },
        body: '{}'
      });
      const st = await res.json();
      return { sid: extractCookies(res).kavach_session, csrf: st.csrfToken };
    };
    const postJson = async (client, pathname, body) => {
      const res = await fetch(`${baseUrl}${pathname}`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: baseUrl,
          Cookie: `kavach_session=${client.sid}`,
          'X-CSRF-Token': client.csrf
        },
        body: JSON.stringify(body)
      });
      const cookies = extractCookies(res);
      if (cookies.kavach_session) client.sid = cookies.kavach_session;
      const json = await res.json().catch(() => ({}));
      if (json.csrfToken) client.csrf = json.csrfToken;
      return { status: res.status, json, cookies };
    };

    const guest = await makeClient();
    const diagGuest = await fetch(`${baseUrl}/api/diagnostics`, { headers: { Cookie: `kavach_session=${guest.sid}` } });
    assert.equal(diagGuest.status, 401, '/api/diagnostics must reject unauthenticated guests');

    const reg = await postJson(guest, '/api/auth/register', {
      username: 'mfa_hardener',
      displayName: 'Hardened User',
      password: 'VeryStrong!Pass99'
    });
    assert.equal(reg.status, 201);
    const clientA = guest;

    const clientB = await makeClient();
    const loginB = await postJson(clientB, '/api/auth/login', {
      username: 'mfa_hardener',
      password: 'VeryStrong!Pass99'
    });
    assert.equal(loginB.status, 200);

    const diagAuth = await fetch(`${baseUrl}/api/diagnostics`, { headers: { Cookie: `kavach_session=${clientA.sid}` } });
    assert.equal(diagAuth.status, 200);
    const diagData = await diagAuth.json();
    assert.ok(diagData.pools && diagData.audioIntegrity && diagData.geminiQuota && diagData.mfa);

    // Start MFA setup on Session A -> attempt verify from Session B (same user!) MUST FAIL!
    const setupA = await postJson(clientA, '/api/auth/mfa/enroll/start', { password: 'VeryStrong!Pass99' });
    assert.equal(setupA.status, 200);
    const secretA = setupA.json.secret;
    const codeA1 = totpForSecret(secretA);

    const hijackVerifyB = await postJson(clientB, '/api/auth/mfa/enroll/verify', { code: codeA1 });
    assert.equal(hijackVerifyB.status, 400, 'Session B must not finalize MFA enrollment initiated in Session A');

    // Finalize from Session A -> rotates Session A cookie AND revokes Session B!
    const sidABeforeMfa = clientA.sid;
    const verifyA = await postJson(clientA, '/api/auth/mfa/enroll/verify', { code: codeA1 });
    assert.equal(verifyA.status, 200);
    assert.equal(verifyA.json.enabled, true);
    assert.ok(Array.isArray(verifyA.json.recoveryCodes) && verifyA.json.recoveryCodes.length === 8);
    assert.notEqual(clientA.sid, sidABeforeMfa, 'Enabling MFA must rotate current session cookie');

    const oldStatusA = await (await fetch(`${baseUrl}/api/status`, { headers: { Cookie: `kavach_session=${sidABeforeMfa}` } })).json();
    const statusB = await (await fetch(`${baseUrl}/api/status`, { headers: { Cookie: `kavach_session=${clientB.sid}` } })).json();
    assert.equal(oldStatusA.authenticated, false);
    assert.equal(statusB.authenticated, false);

    // Replacing ALREADY-ENABLED MFA requires valid existing TOTP/recovery code!
    const replaceMissing = await postJson(clientA, '/api/auth/mfa/enroll/start', { password: 'VeryStrong!Pass99' });
    assert.equal(replaceMissing.status, 403, 'Replacing enabled MFA without currentCode must return 403');

    const rc1 = verifyA.json.recoveryCodes[0];
    const replaceOk = await postJson(clientA, '/api/auth/mfa/enroll/start', { password: 'VeryStrong!Pass99', currentCode: rc1 });
    assert.equal(replaceOk.status, 200);
    assert.notEqual(replaceOk.json.secret, secretA);

    const replayReplace = await postJson(clientA, '/api/auth/mfa/enroll/start', { password: 'VeryStrong!Pass99', currentCode: rc1 });
    assert.equal(replayReplace.status, 403, 'Consumed recovery code cannot authorize another MFA replacement');

    const newCode = totpForSecret(replaceOk.json.secret);
    const finishReplace = await postJson(clientA, '/api/auth/mfa/enroll/verify', { code: newCode });
    assert.equal(finishReplace.status, 200);
    assert.equal(finishReplace.json.enabled, true);

    // Multilingual HTTP /api/incident-1930/pdf check with strictEnum lang='hi'
    const pdfRes = await fetch(`${baseUrl}/api/incident-1930/pdf`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Origin: baseUrl,
        Cookie: `kavach_session=${clientA.sid}`,
        'X-CSRF-Token': clientA.csrf
      },
      body: JSON.stringify({
        category: 'डिजिटल अरेस्ट',
        riskScore: 95,
        identifiers: ['9876543210'],
        summary: 'तुरंत OTP मांगा गया',
        lang: 'hi'
      })
    });
    assert.equal(pdfRes.status, 200);
    const pdfBuf = Buffer.from(await pdfRes.arrayBuffer());
    assert.ok(pdfBuf.toString('latin1').startsWith('%PDF-1.4'));
    assert.doesNotMatch(pdfBuf.toString('latin1'), /9876543210/);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
