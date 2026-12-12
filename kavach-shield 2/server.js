import './config/loadEnv.js';
import http from 'node:http';
import fsSync from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import { analyzeMessage } from './engine/scamAnalyzer.js';
import { checkUpiPayment, isVpa } from './engine/upiGuard.js';
import { inspectVoiceDeepfake, inspectPaymentReceipt } from './engine/deepfakeInspector.js';
import { FRAUD_GYM_SCENARIOS, evaluateGymMove } from './engine/fraudGym.js';
import { runReceiptOcr, getOcrCapabilities } from './engine/ocrInspector.js';
import { classifyAudioDeepfake, getAudioModelStatus } from './engine/audioDeepfakeModel.js';
import { optionalGeminiAnalyze } from './engine/geminiClient.js';
import { optionalSafeBrowsingCheck } from './engine/urlInspector.js';
import { buildIncidentPdf } from './engine/pdfReport.js';
import { redactSensitiveData } from './db/privacy.js';
import { createStore } from './db/sqliteStore.js';

const root = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.join(root, 'public');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.pdf': 'application/pdf',
  '.png': 'image/png',
  '.svg': 'image/svg+xml'
};

const PAGE_CSP = [
  "default-src 'self'",
  "script-src 'self' https://cdnjs.cloudflare.com https://cdn.jsdelivr.net",
  "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data: blob:",
  "media-src 'self' blob:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "frame-ancestors 'none'",
  "form-action 'self'"
].join('; ');

const MAX_BODY = 10 * 1024 * 1024;
const fail = (status, message) => Object.assign(new Error(message), { status });

function applySecurityHeaders(res, isHtml = false) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), geolocation=(), payment=(), usb=(), microphone=(self)');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (isHtml) {
    res.setHeader('Content-Security-Policy', PAGE_CSP);
  }
}

function json(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  res.end(JSON.stringify(data));
}

function setSessionCookie(res, req, sid, maxAgeSec = 7200) {
  const isSecure = Boolean(req.socket.encrypted || req.headers['x-forwarded-proto'] === 'https');
  res.setHeader(
    'Set-Cookie',
    `kavach_session=${sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${isSecure ? '; Secure' : ''}`
  );
}

function stripDangerousKeys(value) {
  if (Array.isArray(value)) return value.map(stripDangerousKeys);
  if (!value || typeof value !== 'object') return value;
  const clean = {};
  for (const [k, v] of Object.entries(value)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    clean[k] = stripDangerousKeys(v);
  }
  return clean;
}

async function body(req) {
  if (!/^application\/json(?:;|$)/i.test(req.headers['content-type'] || '')) {
    throw fail(415, 'Expected application/json');
  }
  if (Number(req.headers['content-length']) > MAX_BODY) {
    throw fail(413, 'Request too large');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) {
      req.destroy();
      throw fail(413, 'Request too large');
    }
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) return {};
  let result;
  try {
    result = JSON.parse(raw);
  } catch {
    throw fail(400, 'Invalid JSON');
  }
  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    throw fail(400, 'Expected JSON object');
  }
  return stripDangerousKeys(result);
}

function text(b, k, max = 500, required = false) {
  const v = b[k];
  if (v === undefined && !required) return '';
  if (typeof v !== 'string' || v.length > max || (required && !v.trim())) {
    throw fail(400, `Invalid ${k}`);
  }
  return v.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim();
}

function num(b, k, min, max) {
  if (b[k] == null || b[k] === '') return null;
  if (typeof b[k] !== 'number' || !Number.isFinite(b[k]) || b[k] < min || b[k] > max) {
    throw fail(400, `Invalid ${k}`);
  }
  return b[k];
}

export function createAppServer(options = {}) {
  const seedRadarPromise = fs.readFile(path.join(root, 'data', 'seed-radar.json'), 'utf8').then(JSON.parse);
  const examplesPromise = fs.readFile(path.join(root, 'data', 'threat-examples.json'), 'utf8').then(JSON.parse);
  const volumeMount = process.env.RAILWAY_VOLUME_MOUNT_PATH || (fsSync.existsSync('/data') ? '/data' : '');
  const defaultDbPath = volumeMount ? path.join(volumeMount, 'kavach.db') : path.join(root, 'data', 'kavach.db');
  const dbPath =
    options.dbPath !== undefined
      ? options.dbPath
      : process.env.KAVACH_DB_PATH || defaultDbPath;
  const sessionTtlMs = options.sessionTtlMs || 2 * 60 * 60 * 1000;
  const maxHeavyConcurrency = options.maxHeavyConcurrency || 2;
  const maxSsePerSession = 5;

  let storePromise = null;
  async function getStore() {
    if (!storePromise) {
      storePromise = seedRadarPromise.then((seed) => createStore({ dbPath, seedRadar: seed, sessionTtlMs }));
    }
    return storePromise;
  }

  const rateBuckets = new Map();
  const sseClients = new Map(); // internal routing only; never serialized
  let activeHeavyOps = 0;

  function broadcastSse(targets, eventName, safePayload) {
    const sids = Array.isArray(targets) ? targets : [targets];
    const msg = `event: ${eventName}\ndata: ${JSON.stringify(safePayload)}\n\n`;
    for (const targetSid of sids) {
      const clients = sseClients.get(targetSid);
      if (!clients || clients.size === 0) continue;
      for (const clientRes of clients) {
        try {
          clientRes.write(msg);
        } catch {
          clients.delete(clientRes);
        }
      }
    }
  }

  function checkRateLimit(sid, ip, bucket, sessionLimit = 180, ipLimit = 360) {
    const now = Date.now();
    if (rateBuckets.size > 6000) rateBuckets.clear();
    const checkKey = (k, lim) => {
      const list = (rateBuckets.get(k) || []).filter((t) => now - t < 60000);
      if (list.length >= lim) throw fail(429, 'Too many requests; retry shortly');
      list.push(now);
      rateBuckets.set(k, list);
    };
    if (sid) checkKey(`s:${sid}:${bucket}`, sessionLimit);
    checkKey(`ip:${ip}:${bucket}`, ipLimit);
  }

  async function withHeavySlot(fn) {
    if (activeHeavyOps >= maxHeavyConcurrency) {
      throw fail(429, 'Local OCR/AI processor busy; retry in a few seconds');
    }
    activeHeavyOps++;
    try {
      return await fn();
    } finally {
      activeHeavyOps--;
    }
  }

  function verifySameOrigin(req) {
    if (req.headers['sec-fetch-site'] === 'cross-site') {
      throw fail(403, 'Cross-origin request rejected');
    }
    const rawHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
    if (req.headers.origin && rawHost) {
      let originHost = '';
      try {
        originHost = new URL(req.headers.origin).host;
      } catch {
        throw fail(403, 'Invalid Origin');
      }
      if (originHost !== rawHost) throw fail(403, 'Cross-origin request rejected');
    }
  }

  function getClientIp(req) {
    if (process.env.TRUST_PROXY !== 'false' && req.headers['x-forwarded-for']) {
      const first = String(req.headers['x-forwarded-for']).split(',')[0].trim();
      if (first) return first;
    }
    return req.socket?.remoteAddress || '127.0.0.1';
  }

  const server = http.createServer(async (req, res) => {
    applySecurityHeaders(res, false);
    try {
      const rawUrl = String(req.url || '/');
      if (rawUrl.includes('\0') || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(rawUrl)) {
        throw fail(403, 'Forbidden');
      }

      let u;
      try {
        u = new URL(rawUrl, `http://${String(req.headers.host || 'localhost').replace(/[\r\n]/g, '')}`);
      } catch {
        throw fail(400, 'Invalid request URL');
      }

      const p = u.pathname;
      const m = req.method;
      const clientIp = getClientIp(req);

      if (p.startsWith('/api/')) {
        if (!['GET', 'POST', 'DELETE'].includes(m)) throw fail(405, 'Method not allowed');
        verifySameOrigin(req);

        const store = await getStore();
        const cookieSid = req.headers.cookie?.match(/(?:^|;\s*)kavach_session=([a-f0-9]{64})(?:;|$)/)?.[1] || null;
        let session = cookieSid ? store.getSessionIfValid(cookieSid) : null;
        const hadExpiredCookie = Boolean(cookieSid && !session);

        if (!session) {
          session = store.createSession({ ttlMs: sessionTtlMs });
          setSessionCookie(res, req, session.sid, Math.max(1, Math.floor(sessionTtlMs / 1000)));
        }
        checkRateLimit(session.sid, clientIp, 'general', 180, 360);

        // --- GET routes ---
        if (p === '/api/health' && m === 'GET') {
          return json(res, 200, {
            status: 'ok',
            service: 'kavach-shield',
            version: '3.0.0',
            mode: 'local-demo',
            storage: store.backend,
            authenticated: session.isAuthenticated,
            sessionExpiredRotated: hadExpiredCookie
          });
        }

        if (p === '/api/auth/me' && m === 'GET') {
          return json(res, 200, {
            authenticated: session.isAuthenticated,
            user: session.user,
            sessionExpiredRotated: hadExpiredCookie
          });
        }

        if (p === '/api/status' && m === 'GET') {
          const [ocrCap, audioModel] = await Promise.all([getOcrCapabilities(), getAudioModelStatus()]);
          return json(res, 200, {
            version: '3.0.0',
            mode: 'Hackathon Local Demo',
            storage: store.backend,
            authenticated: session.isAuthenticated,
            user: session.user,
            ocr: ocrCap,
            audioModel,
            integrations: {
              geminiConfigured: Boolean(process.env.GEMINI_API_KEY),
              safeBrowsingConfigured: Boolean(process.env.SAFE_BROWSING_API_KEY)
            },
            privacy: {
              consentExternalAi: session.consentExternalAi,
              consentSafeBrowsing: session.consentSafeBrowsing,
              saveHistory: session.saveHistory
            }
          });
        }

        if (p === '/api/examples' && m === 'GET') {
          const examples = await examplesPromise;
          return json(res, 200, { count: examples.length, examples });
        }

        if (p === '/api/privacy' && m === 'GET') {
          return json(res, 200, {
            consentExternalAi: session.consentExternalAi,
            consentSafeBrowsing: session.consentSafeBrowsing,
            saveHistory: session.saveHistory
          });
        }

        if (p === '/api/history' && m === 'GET') {
          if (!session.isAuthenticated) {
            throw fail(401, 'Sign in required for persistent scan history');
          }
          return json(res, 200, { records: store.getScanHistory(session) || [] });
        }

        if (p === '/api/history' && m === 'DELETE') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          store.clearScanHistory(session);
          return json(res, 200, { cleared: true });
        }

        if (p === '/api/radar' && m === 'GET') {
          const q = u.searchParams.get('q') || '';
          const type = u.searchParams.get('type') || 'all';
          const records = store.getRadarRecords(session, { q, type });
          return json(res, 200, { count: records.length, records });
        }

        if (p === '/api/guardian/state' && m === 'GET') {
          return json(res, 200, store.getGuardianState(session));
        }

        if (p === '/api/guardian/events' && m === 'GET') {
          let set = sseClients.get(session.sid);
          if (!set) {
            set = new Set();
            sseClients.set(session.sid, set);
          }
          if (set.size >= maxSsePerSession) {
            throw fail(429, 'Too many open event streams for session');
          }
          res.writeHead(200, {
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache',
            Connection: 'keep-alive'
          });
          set.add(res);
          res.write(`event: connected\ndata: ${JSON.stringify({ status: 'listening', demo: true })}\n\n`);
          const heartbeat = setInterval(() => {
            try {
              res.write(': keepalive\n\n');
            } catch {}
          }, 25000);
          req.on('close', () => {
            clearInterval(heartbeat);
            sseClients.get(session.sid)?.delete(res);
          });
          return;
        }

        if (p === '/api/gym/scenarios' && m === 'GET') {
          const gym = store.getGymState(session);
          return json(res, 200, {
            scenarios: Object.values(FRAUD_GYM_SCENARIOS),
            score: gym.score,
            completed: gym.completed
          });
        }

        if (m !== 'POST') throw fail(404, 'API route not found');

        const b = p === '/api/demo/reset' ? {} : await body(req);

        // --- Authentication POST routes (with session rotation & scrypt) ---
        if (p === '/api/auth/register') {
          checkRateLimit(session.sid, clientIp, 'auth', 20, 40);
          const username = text(b, 'username', 32, true);
          const displayName = text(b, 'displayName', 60) || username;
          const password = text(b, 'password', 128, true);
          const created = await store.registerUser({ username, displayName, password });
          if (created.error) throw fail(400, created.error);
          const rotated = store.rotateSession(session.sid, { userId: created.user.id, preservePrefs: false, ttlMs: sessionTtlMs });
          setSessionCookie(res, req, rotated.sid, Math.max(1, Math.floor(sessionTtlMs / 1000)));
          return json(res, 201, { authenticated: true, user: rotated.user });
        }

        if (p === '/api/auth/login') {
          checkRateLimit(session.sid, clientIp, 'auth', 20, 40);
          const username = text(b, 'username', 32, true);
          const password = text(b, 'password', 128, true);
          const authed = await store.authenticateUser({ username, password });
          if (authed.error) throw fail(401, authed.error);
          const rotated = store.rotateSession(session.sid, { userId: authed.user.id, preservePrefs: false, ttlMs: sessionTtlMs });
          setSessionCookie(res, req, rotated.sid, Math.max(1, Math.floor(sessionTtlMs / 1000)));
          return json(res, 200, { authenticated: true, user: rotated.user });
        }

        if (p === '/api/auth/logout') {
          const rotated = store.rotateSession(session.sid, { userId: null, preservePrefs: false, ttlMs: sessionTtlMs });
          sseClients.get(session.sid)?.forEach((c) => { try { c.end(); } catch {} });
          sseClients.delete(session.sid);
          setSessionCookie(res, req, rotated.sid, Math.max(1, Math.floor(sessionTtlMs / 1000)));
          return json(res, 200, { authenticated: false, user: null });
        }

        if (p === '/api/auth/delete') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          const password = text(b, 'password', 128, true);
          const del = await store.deleteUserAccount({ userId: session.userId, password });
          if (del.error) throw fail(403, del.error);
          store.invalidateSession(session.sid);
          const fresh = store.createSession({ ttlMs: sessionTtlMs });
          setSessionCookie(res, req, fresh.sid, Math.max(1, Math.floor(sessionTtlMs / 1000)));
          return json(res, 200, { deleted: true, authenticated: false, user: null });
        }

        // --- Privacy & History POST routes ---
        if (p === '/api/privacy') {
          if (b.clearHistory && session.isAuthenticated) store.clearScanHistory(session);
          if (b.clearSession) {
            store.resetSessionData(session);
            return json(res, 200, { cleared: true, consentExternalAi: false, consentSafeBrowsing: false, saveHistory: false });
          }
          if (typeof b.saveHistory === 'boolean' && b.saveHistory === true && !session.isAuthenticated) {
            throw fail(401, 'Sign in to enable persistent scan history');
          }
          const updated = store.updatePrivacy(session, {
            consentExternalAi: typeof b.consentExternalAi === 'boolean' ? b.consentExternalAi : undefined,
            consentSafeBrowsing: typeof b.consentSafeBrowsing === 'boolean' ? b.consentSafeBrowsing : undefined,
            saveHistory: typeof b.saveHistory === 'boolean' ? b.saveHistory : undefined
          });
          return json(res, 200, {
            consentExternalAi: updated.consentExternalAi,
            consentSafeBrowsing: updated.consentSafeBrowsing,
            saveHistory: updated.saveHistory
          });
        }

        if (p === '/api/history/clear') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          store.clearScanHistory(session);
          return json(res, 200, { cleared: true });
        }

        // --- Analysis & Threat Engines ---
        if (p === '/api/analyze') {
          const t = text(b, 'text', 12000, true);
          const records = store.getRadarRecords(session);
          const result = analyzeMessage(t, records);
          const guardianState = store.getGuardianState(session);
          const threshold = guardianState.guardian?.autoFreezeThreshold ?? 75;

          let aiOutcome = { used: false, reason: 'Local-only privacy mode active', insight: null };
          if (session.consentExternalAi && b.useExternalAi !== false) {
            checkRateLimit(session.sid, clientIp, 'ai', 30, 60);
            aiOutcome = await optionalGeminiAnalyze(t, result.verdict, true);
          }

          let safeBrowsing = { checked: false, matches: [] };
          if (session.consentSafeBrowsing && result.entities.urls.length > 0) {
            safeBrowsing = await optionalSafeBrowsingCheck(result.entities.urls, true);
            if (safeBrowsing.matches?.length > 0) {
              result.riskScore = Math.max(result.riskScore, 92);
              result.verdict = 'CRITICAL';
              result.triggers.unshift({
                id: 'safe_browsing',
                category: 'Google Safe Browsing Match',
                weight: 92,
                reason: 'Reputation API flagged an extracted URL.'
              });
            }
          }

          // Recalculate Guardian eligibility AFTER reputation/AI risk updates
          const shouldAlert = result.riskScore >= threshold;
          let guardianUpdate = null;
          if (shouldAlert && b.autoAlert !== false) {
            const alertOut = store.addGuardianAlert(session, {
              source: text(b, 'source', 100) || 'Message analysis',
              riskScore: result.riskScore,
              verdict: result.verdict,
              target: result.entities.upis[0] || result.entities.phones[0] || result.entities.urls[0] || 'Message',
              reason: result.triggers[0]?.category || result.scamType,
              autoFreeze: result.riskScore >= Math.max(threshold, 85)
            });
            guardianUpdate = {
              newAlert: alertOut.newAlert,
              deduped: alertOut.deduped,
              state: alertOut.state
            };
            if (!alertOut.deduped) {
              broadcastSse(alertOut.recipients, 'guardian-alert', { alert: alertOut.newAlert, state: alertOut.state });
            }
          }

          store.addScanHistory(session, {
            scanType: 'Message / URL',
            target: redactSensitiveData(result.entities.upis[0] || result.entities.phones[0] || result.entities.urls[0] || 'Message'),
            summary: result.scamType,
            verdict: result.verdict,
            riskScore: result.riskScore
          });

          return json(res, 200, {
            ...result,
            shouldAlertGuardian: shouldAlert,
            guardianUpdate,
            aiInsight: aiOutcome.insight,
            aiMeta: { used: aiOutcome.used, reason: aiOutcome.reason },
            safeBrowsing: { checked: safeBrowsing.checked, matchCount: safeBrowsing.matches?.length || 0 }
          });
        }

        if (p === '/api/upi-check') {
          const records = store.getRadarRecords(session);
          const result = checkUpiPayment(
            {
              payload: text(b, 'payload', 4096, true),
              claimedReason: text(b, 'claimedReason', 1000),
              flowType: text(b, 'flowType', 20) || 'pay'
            },
            records
          );

          const guardianState = store.getGuardianState(session);
          const threshold = guardianState.guardian?.autoFreezeThreshold ?? 75;
          const shouldAlert = result.riskScore >= threshold;

          let guardianUpdate = null;
          if (shouldAlert && b.autoAlert !== false) {
            const alertOut = store.addGuardianAlert(session, {
              source: 'UPI risk screen',
              riskScore: result.riskScore,
              verdict: result.verdict,
              target: result.parsed.vpa,
              reason: result.flags[0]?.title || 'High-risk UPI signal',
              autoFreeze: true
            });
            guardianUpdate = {
              newAlert: alertOut.newAlert,
              deduped: alertOut.deduped,
              state: alertOut.state
            };
            if (!alertOut.deduped) {
              broadcastSse(alertOut.recipients, 'guardian-alert', { alert: alertOut.newAlert, state: alertOut.state });
            }
          }

          store.addScanHistory(session, {
            scanType: 'UPI Guard',
            target: redactSensitiveData(result.parsed.vpa),
            summary: result.flags[0]?.title || result.parsed.flow,
            verdict: result.verdict,
            riskScore: result.riskScore
          });

          return json(res, 200, { ...result, shouldAlertGuardian: shouldAlert, guardianUpdate });
        }

        if (p === '/api/deepfake/inspect') {
          if (b.mode === 'voice-deepfake') {
            return json(
              res,
              200,
              inspectVoiceDeepfake({
                transcript: text(b, 'transcript', 12000),
                durationSeconds: num(b, 'durationSeconds', 0, 3600),
                rmsDb: num(b, 'rmsDb', -200, 0),
                clippingRatio: num(b, 'clippingRatio', 0, 1)
              })
            );
          }
          if (b.mode === 'receipt-tamper') {
            return json(
              res,
              200,
              inspectPaymentReceipt({
                utr: text(b, 'utr', 100),
                metadataEditor: text(b, 'metadataEditor', 200),
                claimedAmount: num(b, 'claimedAmount', 0, 1e10),
                timestampText: text(b, 'timestampText', 100),
                paymentStatus: text(b, 'paymentStatus', 40),
                payeeName: text(b, 'payeeName', 100),
                payeeVpa: text(b, 'payeeVpa', 120),
                blurVariance: num(b, 'blurVariance', 0, 100000),
                ocrConfidence: num(b, 'ocrConfidence', 0, 100),
                ocrEngine: text(b, 'ocrEngine', 40),
                ocrStatus: text(b, 'ocrStatus', 40)
              })
            );
          }
          throw fail(400, 'Invalid inspection mode');
        }

        if (p === '/api/deepfake/audio-classify') {
          checkRateLimit(session.sid, clientIp, 'heavy', 30, 60);
          const transcript = text(b, 'transcript', 12000);
          const durationSeconds = num(b, 'durationSeconds', 0, 300);
          const rmsDb = num(b, 'rmsDb', -200, 0);
          const clippingRatio = num(b, 'clippingRatio', 0, 1) ?? 0;

          if (b.pcm16k !== undefined && !Array.isArray(b.pcm16k)) {
            throw fail(400, 'pcm16k must be a numeric array');
          }
          if (Array.isArray(b.pcm16k) && b.pcm16k.length > 260000) {
            throw fail(413, 'Audio inference window capped at 15 seconds (240k samples)');
          }

          return await withHeavySlot(async () => {
            const modelResult = await classifyAudioDeepfake({
              pcm16k: b.pcm16k || null,
              durationSeconds,
              rmsDb,
              clippingRatio
            });
            if (modelResult.verdict === 'INCONCLUSIVE — INVALID WAVEFORM DATA') {
              throw fail(400, modelResult.reason);
            }
            const inspection = inspectVoiceDeepfake({
              transcript,
              durationSeconds: modelResult.measuredMetrics?.durationSeconds ?? durationSeconds,
              rmsDb: modelResult.measuredMetrics?.rmsDb ?? rmsDb,
              clippingRatio: modelResult.measuredMetrics?.clippingRatio ?? clippingRatio,
              modelResult
            });

            store.addScanHistory(session, {
              scanType: 'Voice Audit',
              target: modelResult.modelUsed || 'Audio signal check',
              summary: inspection.verdict,
              verdict: inspection.verdict,
              riskScore: inspection.riskScore
            });

            return json(res, 200, { ...inspection, modelResult });
          });
        }

        if (p === '/api/receipt/ocr') {
          checkRateLimit(session.sid, clientIp, 'heavy', 30, 60);
          const base64 = text(b, 'image', 7 * 1024 * 1024, true);
          if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) throw fail(400, 'Invalid image encoding');
          const bytes = Buffer.from(base64, 'base64');
          if (bytes.length > 5 * 1024 * 1024) throw fail(413, 'Image exceeds 5 MB');
          const isPng = bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
          const isJpg = bytes.subarray(0, 3).equals(Buffer.from([255, 216, 255]));
          if (!isPng && !isJpg) throw fail(400, 'Only PNG and JPEG images are supported');

          return await withHeavySlot(async () => {
            const ocrResult = await runReceiptOcr(bytes, isPng ? '.png' : '.jpg');
            return json(res, 200, ocrResult);
          });
        }

        if (p === '/api/radar/report') {
          const type = text(b, 'type', 10, true);
          let identifier = text(b, 'identifier', 250, true);
          if (type === 'upi') {
            if (!isVpa(identifier)) throw fail(400, 'Invalid UPI format');
            identifier = identifier.toLowerCase();
          } else if (type === 'phone') {
            identifier = identifier.replace(/[\s()-]/g, '');
            if (!/^(?:\+91)?[6-9]\d{9}$/.test(identifier)) throw fail(400, 'Invalid phone format');
            identifier = '+91' + identifier.slice(-10);
          } else if (type === 'url') {
            let url;
            try {
              url = new URL(/^https?:\/\//i.test(identifier) ? identifier : 'https://' + identifier);
            } catch {
              throw fail(400, 'Invalid URL');
            }
            if (!['http:', 'https:'].includes(url.protocol) || !url.hostname.includes('.') || url.username || url.password) {
              throw fail(400, 'Invalid URL');
            }
            identifier = url.hostname.toLowerCase() + url.pathname;
          } else {
            throw fail(400, 'Invalid type');
          }

          const out = store.addRadarReport(session, {
            type,
            identifier,
            claimedEntity: text(b, 'claimedEntity', 100),
            city: text(b, 'city', 80),
            summary: text(b, 'summary', 500) || 'Reported via local interface'
          });

          if (out.conflict) throw fail(409, 'Already listed in local radar');
          if (out.limitReached) throw fail(429, 'Local session report limit reached');
          return json(res, 201, { saved: true, record: out.record });
        }

        if (p === '/api/radar/moderate') {
          const id = text(b, 'id', 80, true);
          const action = text(b, 'action', 20, true);
          if (!['approve', 'flag', 'hide'].includes(action)) throw fail(400, 'Invalid moderation action');
          const mod = store.moderateRadarReport(session, id, action);
          if (!mod) throw fail(404, 'Report not found');
          return json(res, 200, mod);
        }

        // --- Family Guardian ---
        if (p === '/api/guardian/pair/create') {
          if (!session.isAuthenticated) throw fail(401, 'Sign in required for Family Guardian pairing');
          const ttlMs = num(b, 'ttlMs', 1000, 86400000) ?? 10 * 60 * 1000;
          const resPair = store.createPairingCode(session, text(b, 'protectedName', 80), ttlMs);
          if (resPair.error) throw fail(400, resPair.error);
          return json(res, 200, resPair);
        }

        if (p === '/api/guardian/pair/join') {
          if (!session.isAuthenticated) throw fail(401, 'Sign in required to pair as a Family Guardian');
          const joined = store.joinPairing(session, {
            pairCode: text(b, 'pairCode', 16, true),
            guardianName: text(b, 'guardianName', 80),
            consentAccepted: b.consentAccepted === true
          });
          if (joined.error) throw fail(400, joined.error);
          if (joined.notifySids?.length) {
            broadcastSse(joined.notifySids, 'guardian-paired', { paired: true });
          }
          return json(res, 200, {
            paired: true,
            crossAccount: Boolean(joined.crossAccount),
            guardianToken: joined.guardianToken,
            state: joined.state
          });
        }

        if (p === '/api/guardian/pair/revoke') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          const revoked = store.revokePairing(session);
          if (revoked.error) throw fail(400, revoked.error);
          broadcastSse(revoked.recipients, 'guardian-revoked', { revoked: true });
          return json(res, 200, { revoked: true, state: revoked.state });
        }

        if (p === '/api/guardian/threshold') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          const threshold = num(b, 'threshold', 40, 95);
          if (threshold === null) throw fail(400, 'Threshold must be between 40 and 95');
          const out = store.setGuardianThreshold(session, Math.round(threshold));
          if (out.forbidden) throw fail(403, 'Only the Protected Device can adjust the risk alert threshold');
          return json(res, 200, out.state);
        }

        if (p === '/api/guardian/alert') {
          const out = store.addGuardianAlert(session, {
            source: text(b, 'source', 100) || 'Manual demo alert',
            riskScore: num(b, 'riskScore', 0, 100) ?? 0,
            target: text(b, 'target', 300) || 'Not provided',
            reason: text(b, 'reason', 500) || 'User requested review',
            autoFreeze: b.autoFreeze === true
          });
          if (!out.deduped) broadcastSse(out.recipients, 'guardian-alert', { alert: out.newAlert, state: out.state });
          return json(res, 200, { newAlert: out.newAlert, deduped: out.deduped, state: out.state });
        }

        if (p === '/api/guardian/freeze') {
          if (typeof b.active !== 'boolean') throw fail(400, 'active must be boolean');
          const suppliedToken = req.headers['x-guardian-token'];
          const out = store.setGuardianFreeze(session, b.active, suppliedToken);
          if (out.forbidden) throw fail(403, out.error || 'Forbidden');
          broadcastSse(out.recipients, 'guardian-freeze', { active: b.active, state: out.state });
          return json(res, 200, out.state);
        }

        if (p === '/api/gym/evaluate') {
          const scenarioId = text(b, 'scenarioId', 80, true);
          const optionId = text(b, 'optionId', 20, true);
          if (!Object.hasOwn(FRAUD_GYM_SCENARIOS, scenarioId)) throw fail(400, 'Unknown scenario');
          const gym = store.getGymState(session);
          const result = evaluateGymMove(scenarioId, optionId, gym.score);
          if (result.error) throw fail(400, result.error);

          const recorded = store.recordGymMove(session, scenarioId, result.delta, result.immunityScore);
          if (recorded.alreadyCompleted) {
            return json(res, 200, {
              ...result,
              delta: 0,
              immunityScore: recorded.score,
              rank: recorded.score >= 750 ? 'Cyber Sentinel' : recorded.score >= 500 ? 'Scam Aware' : 'Needs Shielding',
              feedback: 'Scenario already scored. ' + result.feedback
            });
          }
          return json(res, 200, result);
        }

        if (p === '/api/demo/reset') {
          store.resetSessionData(session);
          const seedRows = await seedRadarPromise;
          return json(res, 200, { reset: true, radarCount: seedRows.length });
        }

        if (p === '/api/incident-1930' || p === '/api/incident-1930/pdf') {
          const ids = b.identifiers ?? [];
          if (!Array.isArray(ids) || ids.length > 10 || ids.some((v) => typeof v !== 'string' || v.length > 300)) {
            throw fail(400, 'Invalid identifiers');
          }
          const redact = b.includeRawIdentifiers !== true;
          const packet = {
            referenceId: 'KVC-1930-' + randomUUID().slice(0, 8).toUpperCase(),
            generatedAt: new Date().toISOString(),
            helpline: '1930 / cybercrime.gov.in',
            category: redactSensitiveData(text(b, 'category', 300) || 'Not supplied'),
            riskScore: num(b, 'riskScore', 0, 100),
            suspectIdentifiers: redact ? ids.map((id) => redactSensitiveData(id)) : ids,
            evidenceSummary: redact ? redactSensitiveData(text(b, 'summary', 2000) || 'No evidence supplied') : (text(b, 'summary', 2000) || 'No evidence supplied'),
            immediateSteps: [
              'Do not share OTP or UPI PIN or transfer more money.',
              'If money was lost, contact your bank and call 1930 promptly.',
              'Report at cybercrime.gov.in. This is a local preparation packet, not a submitted complaint.'
            ]
          };
          if (p === '/api/incident-1930/pdf') {
            const pdfBuf = buildIncidentPdf(packet, { redact });
            res.writeHead(200, {
              'Content-Type': 'application/pdf',
              'Content-Disposition': `attachment; filename="${packet.referenceId}.pdf"`,
              'Cache-Control': 'no-store'
            });
            res.end(pdfBuf);
            return;
          }
          return json(res, 200, packet);
        }

        throw fail(404, 'API route not found');
      }

      // --- Browser-independent QR vendor bundle ---
      if (p === '/vendor/jsqr.js' && (m === 'GET' || m === 'HEAD')) {
        const jsqrPath = path.join(root, 'node_modules', 'jsqr', 'dist', 'jsQR.js');
        let scriptBody = '/* optional jsqr package not installed; browser BarcodeDetector fallback active */';
        try {
          scriptBody = await fs.readFile(jsqrPath, 'utf8');
        } catch {}
        applySecurityHeaders(res, false);
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'public, max-age=300'
        });
        res.end(m === 'HEAD' ? undefined : scriptBody);
        return;
      }

      // --- Static Frontend Serving ---
      if (!['GET', 'HEAD'].includes(m)) throw fail(405, 'Method not allowed');

      let decodedPath;
      try {
        decodedPath = decodeURIComponent(p === '/' ? '/index.html' : p === '/login' || p === '/auth' ? '/auth.html' : p);
      } catch {
        throw fail(400, 'Malformed URL encoding');
      }
      if (decodedPath.includes('\0') || decodedPath.includes('\\')) throw fail(403, 'Forbidden');
      if (decodedPath.split('/').filter(Boolean).some((seg) => seg.startsWith('.'))) throw fail(403, 'Forbidden');

      const resolved = path.resolve(publicDir, '.' + decodedPath);
      const rel = path.relative(publicDir, resolved);
      if (rel.startsWith('..') || path.isAbsolute(rel)) throw fail(403, 'Forbidden');

      let data;
      try {
        const stat = await fs.stat(resolved);
        if (!stat.isFile()) throw fail(404, 'File not found');
        data = await fs.readFile(resolved);
      } catch (e) {
        if (e.status) throw e;
        throw fail(404, 'File not found');
      }

      const ext = path.extname(resolved).toLowerCase();
      applySecurityHeaders(res, ext === '.html');
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300'
      });
      res.end(m === 'HEAD' ? undefined : data);
    } catch (e) {
      if (!res.headersSent) {
        json(res, e.status || 500, { error: e.status ? e.message : 'Internal server error' });
      } else {
        res.end();
      }
    }
  });

  server.on('close', () => {
    for (const set of sseClients.values()) {
      for (const clientRes of set) {
        try { clientRes.end(); } catch {}
      }
    }
    sseClients.clear();
    storePromise?.then((st) => st.close?.()).catch(() => {});
  });

  return server;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 3456);
  const host = process.env.HOST || '0.0.0.0';
  const appServer = createAppServer();
  appServer.listen(port, host, () => {
    console.log(`KAVACH v3.0 Shield running at http://${host}:${port}`);
  });
  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.on(sig, () => {
      appServer.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 5000).unref();
    });
  }
}
