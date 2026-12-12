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
import { classifyAudioDeepfake, getAudioModelStatus, verifyAudioModelIntegrity } from './engine/audioDeepfakeModel.js';
import { optionalGeminiAnalyze, getGeminiQuotaStatus } from './engine/geminiClient.js';
import { optionalSafeBrowsingCheck } from './engine/urlInspector.js';
import { buildIncidentPdf } from './engine/pdfReport.js';
import { buildUnifiedRiskDecision } from './engine/riskPipeline.js';
import { redactSensitiveData } from './db/privacy.js';
import { createStore } from './db/sqliteStore.js';
import { createKeyRing } from './security/crypto.js';
import { parseProxyConfig, resolveRequestContext, isLoopbackIp } from './security/proxy.js';
import { BoundedRateLimiter } from './security/rateLimit.js';
import { ConcurrencyPool } from './security/concurrency.js';
import {
  httpError as fail,
  readJsonBody,
  assertAllowedKeys,
  safeText as text,
  exactSecret,
  boundedNumber as num,
  strictBoolean,
  strictEnum
} from './security/validation.js';
import { createAuditLogger } from './security/auditLog.js';
import {
  applySecurityHeaders,
  setSessionCookie,
  clearSessionCookie,
  extractSessionCookie,
  enforceOriginMiddleware,
  enforceCsrfMiddleware
} from './security/middleware.js';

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

const APP_VERSION = '4.0.0';

function json(res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(JSON.stringify(data));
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

  const proxyConfig = parseProxyConfig(options);
  const keyRing = createKeyRing({
    dbPath,
    encryptionKey: options.encryptionKey,
    previousEncryptionKeys: options.previousEncryptionKeys,
    allowEphemeralKey: Boolean(options.allowEphemeralKey),
    isProduction: proxyConfig.isProduction
  });

  const idleTtlMs = options.idleTtlMs ?? options.sessionTtlMs ?? 30 * 60 * 1000;
  const absTtlMs = options.absTtlMs ?? (options.sessionTtlMs !== undefined ? options.sessionTtlMs : 12 * 60 * 60 * 1000);
  const cookieMaxAgeSec = Math.max(1, Math.ceil(Math.min(idleTtlMs, absTtlMs) / 1000));

  const maxConnections = Number(options.maxConnections ?? (process.env.MAX_CONNECTIONS || 256));
  const headersTimeoutMs = Number(options.headersTimeoutMs ?? (process.env.HEADERS_TIMEOUT_MS || 10000));
  const requestTimeoutMs = Number(options.requestTimeoutMs ?? (process.env.REQUEST_TIMEOUT_MS || 30000));
  const maxConcurrentRequests = Number(options.maxConcurrentRequests ?? (process.env.MAX_CONCURRENT_REQUESTS || 256));
  const maxHeavyConcurrency = Number(options.maxHeavyConcurrency ?? (process.env.MAX_HEAVY_CONCURRENCY || 2));
  if (!Number.isFinite(maxConnections) || maxConnections < 10) {
    throw new Error('Invalid MAX_CONNECTIONS configuration');
  }
  if (!Number.isFinite(headersTimeoutMs) || headersTimeoutMs < 1000) {
    throw new Error('Invalid HEADERS_TIMEOUT_MS configuration');
  }
  if (!Number.isFinite(requestTimeoutMs) || requestTimeoutMs < 1000) {
    throw new Error('Invalid REQUEST_TIMEOUT_MS configuration');
  }
  if (!Number.isFinite(maxConcurrentRequests) || maxConcurrentRequests < 10) {
    throw new Error('Invalid MAX_CONCURRENT_REQUESTS configuration');
  }
  if (!Number.isFinite(maxHeavyConcurrency) || maxHeavyConcurrency < 1 || maxHeavyConcurrency > 32) {
    throw new Error('Invalid MAX_HEAVY_CONCURRENCY configuration');
  }

  const maxSsePerSession = options.maxSsePerSession ?? 5;
  const maxSsePerUser = options.maxSsePerUser ?? 10;
  const maxTotalSseClients = options.maxTotalSseClients ?? (Number(process.env.MAX_TOTAL_SSE_CLIENTS) || 500);
  const sseCheckIntervalMs = options.sseCheckIntervalMs ?? 10000;

  const authPool = new ConcurrencyPool({
    name: 'auth-scrypt',
    maxConcurrent: options.maxAuthConcurrency ?? 4,
    busyMessage: 'Authentication service busy; retry shortly'
  });
  const heavyPool = new ConcurrencyPool({
    name: 'heavy-ocr-audio',
    maxConcurrent: maxHeavyConcurrency,
    busyMessage: 'Local OCR/AI processor busy; retry in a few seconds'
  });
  const aiPool = new ConcurrencyPool({
    name: 'external-ai',
    maxConcurrent: options.maxAiConcurrency ?? 4,
    busyMessage: 'External AI queue busy; retry shortly'
  });

  let currentStore = null;
  let storePromise = null;
  async function getStore() {
    if (!storePromise) {
      storePromise = seedRadarPromise.then(async (seed) => {
        const st = await createStore({
          dbPath,
          seedRadar: seed,
          sessionTtlMs: options.sessionTtlMs,
          idleTtlMs,
          absTtlMs,
          keyRing,
          isProduction: proxyConfig.isProduction,
          loginMaxFailures: options.loginMaxFailures,
          loginWindowMs: options.loginWindowMs,
          loginLockoutMs: options.loginLockoutMs,
          authPool
        });
        currentStore = st;
        return st;
      });
    }
    return storePromise;
  }

  const retentionTimer = setInterval(() => {
    try {
      currentStore?.cleanupRetentionData?.();
    } catch {}
  }, options.retentionIntervalMs ?? 15 * 60 * 1000);
  retentionTimer.unref();

  const auditLog = createAuditLogger({
    keyRing,
    getStore: () => currentStore,
    emitStdout: options.auditStdout !== undefined ? options.auditStdout : undefined
  });

  const rateLimiter = new BoundedRateLimiter({
    maxEntries: options.rateLimiterMaxEntries || 10000,
    windowMs: options.rateWindowMs || 60000
  });

  // SSE registry keyed by internal non-secret sessionId (`session.id`), never raw cookie SID
  const sseClients = new Map(); // sessionId -> Set<{ res, sessionId, userId, timer, backpressureCount }>
  let totalSseCount = 0;
  let inFlightRequests = 0;

  function syncSessionCookie(res, sid, sess, ctx) {
    if (!sid || !sess) return;
    const remainingSec = Math.max(1, Math.ceil((sess.expiresAt - Date.now()) / 1000));
    setSessionCookie(res, {
      sid,
      maxAgeSec: remainingSec,
      isHttps: ctx.isHttps,
      isProduction: proxyConfig.isProduction
    });
  }

  function attachRequestAbort(req, res) {
    const ac = new AbortController();
    const onAbort = () => {
      if (!res.writableEnded) ac.abort(new Error('Client aborted request'));
    };
    req.on('aborted', onAbort);
    res.on('close', onAbort);
    return {
      signal: ac.signal,
      cleanup: () => {
        req.off('aborted', onAbort);
        res.off('close', onAbort);
      }
    };
  }

  function removeSseClient(clientEntry) {
    if (!clientEntry || clientEntry.closed) return;
    clientEntry.closed = true;
    clearInterval(clientEntry.timer);
    const set = sseClients.get(clientEntry.sessionId);
    if (set) {
      set.delete(clientEntry);
      if (set.size === 0) sseClients.delete(clientEntry.sessionId);
    }
    totalSseCount = Math.max(0, totalSseCount - 1);
  }

  function terminateSseClient(clientEntry, reason = 'terminated') {
    if (!clientEntry || clientEntry.closed) return;
    try {
      clientEntry.res.write(`event: session-ended\ndata: ${JSON.stringify({ reason })}\n\n`);
    } catch {}
    try {
      clientEntry.res.end();
    } catch {}
    removeSseClient(clientEntry);
    auditLog.record({
      eventType: 'sse.terminated',
      outcome: 'info',
      actorUserId: clientEntry.userId,
      sessionId: clientEntry.sessionId,
      metadata: { reason }
    });
  }

  function terminateSseForSessionIds(sessionIds = [], reason = 'session_revoked') {
    for (const sid of sessionIds) {
      const set = sseClients.get(sid);
      if (!set) continue;
      for (const entry of [...set]) {
        terminateSseClient(entry, reason);
      }
    }
  }

  function terminateSseForUserIds(userIds = [], eventBeforeClose = null, reason = 'relationship_revoked') {
    const targetSet = new Set(userIds.filter(Boolean));
    if (targetSet.size === 0) return;
    for (const set of [...sseClients.values()]) {
      for (const entry of [...set]) {
        if (!targetSet.has(entry.userId)) continue;
        if (eventBeforeClose) {
          try {
            entry.res.write(`event: ${eventBeforeClose.name}\ndata: ${JSON.stringify(eventBeforeClose.data)}\n\n`);
          } catch {}
        }
        terminateSseClient(entry, reason);
      }
    }
  }

  function writeSseChunk(entry, chunk) {
    if (entry.closed || entry.res.writableEnded || entry.res.destroyed) {
      removeSseClient(entry);
      return false;
    }
    if ((entry.res.writableLength || 0) > 65536) {
      terminateSseClient(entry, 'slow_consumer');
      return false;
    }
    try {
      const ok = entry.res.write(chunk);
      if (!ok) {
        entry.backpressureCount = (entry.backpressureCount || 0) + 1;
        if (entry.backpressureCount >= 3 || (entry.res.writableLength || 0) > 65536) {
          terminateSseClient(entry, 'slow_consumer');
          return false;
        }
      } else {
        entry.backpressureCount = 0;
      }
      return true;
    } catch {
      removeSseClient(entry);
      return false;
    }
  }

  function broadcastAuthorizedSse(store, protectedUserId, eventName, buildPayload) {
    if (!protectedUserId) return;
    for (const set of [...sseClients.values()]) {
      for (const entry of [...set]) {
        // Re-verify active session AND active relationship authorization on every send
        if (!store.isSessionIdActive(entry.sessionId)) {
          terminateSseClient(entry, 'session_expired');
          continue;
        }
        if (!store.isUserAuthorizedForProtected(entry.userId, protectedUserId)) {
          continue;
        }
        const role = entry.userId === protectedUserId ? 'protected' : 'guardian';
        const payload = buildPayload({ role, userId: entry.userId });
        if (!payload) continue;
        writeSseChunk(entry, `event: ${eventName}\ndata: ${JSON.stringify(payload)}\n\n`);
      }
    }
  }

  function checkRateLimit(sessionId, clientIp, bucket, sessionLimit = 180, ipLimit = 360) {
    const ipRes = rateLimiter.consume(`ip:${clientIp}:${bucket}`, ipLimit);
    if (!ipRes.allowed) {
      auditLog.record({
        eventType: 'security.rate_limited',
        outcome: 'denied',
        sessionId,
        clientIp,
        metadata: { bucket, scope: 'ip' }
      });
      throw fail(429, 'Too many requests; retry shortly', { retryAfterSec: ipRes.retryAfterSec });
    }
    if (sessionId) {
      const sRes = rateLimiter.consume(`s:${sessionId}:${bucket}`, sessionLimit);
      if (!sRes.allowed) {
        auditLog.record({
          eventType: 'security.rate_limited',
          outcome: 'denied',
          sessionId,
          clientIp,
          metadata: { bucket, scope: 'session' }
        });
        throw fail(429, 'Too many requests; retry shortly', { retryAfterSec: sRes.retryAfterSec });
      }
    }
  }

  const server = http.createServer(async (req, res) => {
    let ctx = { clientIp: '127.0.0.1', isHttps: false, effectiveHost: 'localhost', effectiveProto: 'http', peerIp: '127.0.0.1' };
    let requestSlotHeld = false;
    const releaseInFlight = () => {
      if (requestSlotHeld) {
        requestSlotHeld = false;
        inFlightRequests = Math.max(0, inFlightRequests - 1);
      }
    };
    const abortCtx = attachRequestAbort(req, res);
    res.once('close', releaseInFlight);
    try {
      if (inFlightRequests >= maxConcurrentRequests) {
        applySecurityHeaders(res, { isHtml: false, isHttps: false, isProduction: proxyConfig.isProduction });
        throw fail(503, 'Server busy; retry shortly', { retryAfterSec: 2 });
      }
      inFlightRequests++;
      requestSlotHeld = true;

      const rawUrl = String(req.url || '/');
      if (rawUrl.length > 4096) {
        applySecurityHeaders(res, { isHtml: false, isHttps: false, isProduction: proxyConfig.isProduction });
        throw fail(414, 'Request URL too long');
      }
      if (rawUrl.includes('\0') || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(rawUrl)) {
        applySecurityHeaders(res, { isHtml: false, isHttps: false, isProduction: proxyConfig.isProduction });
        throw fail(403, 'Forbidden');
      }

      const rawPathOnlyPre = rawUrl.split('?')[0];
      const isHealthRoutePre =
        (rawPathOnlyPre === '/api/health' || rawPathOnlyPre === '/healthz') &&
        (req.method === 'GET' || req.method === 'HEAD');

      const resolvedCtx = resolveRequestContext(req, proxyConfig, { isHealthRoute: isHealthRoutePre });
      if (!resolvedCtx.valid) {
        applySecurityHeaders(res, { isHtml: false, isHttps: false, isProduction: proxyConfig.isProduction });
        auditLog.record({
          eventType: 'security.proxy_rejected',
          outcome: 'denied',
          clientIp: req.socket?.remoteAddress || '',
          metadata: { reason: resolvedCtx.error }
        });
        throw fail(resolvedCtx.status || 400, resolvedCtx.error);
      }
      ctx = resolvedCtx;

      if (ctx.spoofedProxyAttempt) {
        auditLog.record({
          eventType: 'security.proxy_rejected',
          outcome: 'ignored_untrusted_proxy',
          clientIp: ctx.clientIp,
          metadata: { path: rawUrl.split('?')[0] }
        });
      }

      applySecurityHeaders(res, { isHtml: false, isHttps: ctx.isHttps, isProduction: proxyConfig.isProduction });

      let u;
      try {
        u = new URL(rawUrl, `${ctx.effectiveProto}://${ctx.effectiveHost}`);
      } catch {
        throw fail(400, 'Invalid request URL');
      }

      const p = u.pathname;
      const m = req.method;
      const isHealthRoute = (p === '/api/health' || p === '/healthz') && (m === 'GET' || m === 'HEAD');

      // HTTPS enforcement in production (exempt internal healthcheck probes only)
      if (proxyConfig.enforceHttps && !ctx.isHttps && !isHealthRoute) {
        auditLog.record({
          eventType: 'security.https_rejected',
          outcome: 'denied',
          clientIp: ctx.clientIp,
          metadata: { path: p, method: m }
        });
        if ((m === 'GET' || m === 'HEAD') && !p.startsWith('/api/')) {
          res.writeHead(308, {
            Location: `https://${ctx.effectiveHost}${u.pathname}${u.search}`,
            'Cache-Control': 'no-store'
          });
          res.end();
          return;
        }
        throw fail(403, 'HTTPS is required in production');
      }

      // Stateless minimal healthcheck endpoints — NEVER create sessions, set cookies, or leak internal config
      if (isHealthRoute) {
        checkRateLimit(null, ctx.clientIp, 'health', 300, 600);
        await getStore();
        if (m === 'HEAD') {
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
          res.end();
          return;
        }
        return json(res, 200, { status: 'ok' });
      }

      if (p.startsWith('/api/')) {
        if (!['GET', 'POST', 'DELETE'].includes(m)) throw fail(405, 'Method not allowed');

        enforceOriginMiddleware(req, ctx, proxyConfig, auditLog, null);
        const store = await getStore();

        const rawCookieSid = extractSessionCookie(req);
        let session = rawCookieSid ? store.getSessionIfValid(rawCookieSid, { touch: p !== '/api/auth/logout' }) : null;
        const hadExpiredCookie = Boolean(rawCookieSid && !session);

        if (hadExpiredCookie && p !== '/api/session') {
          clearSessionCookie(res, { isHttps: ctx.isHttps, isProduction: proxyConfig.isProduction });
          auditLog.record({
            eventType: 'auth.session.expired',
            outcome: 'info',
            clientIp: ctx.clientIp,
            metadata: { path: p }
          });
        }

        checkRateLimit(session?.id || null, ctx.clientIp, 'general', 180, 360);

        // --- Explicit Session Bootstrap (establishes guest session + CSRF token without touching /api/health) ---
        if (p === '/api/session' && m === 'POST') {
          checkRateLimit(session?.id || null, ctx.clientIp, 'session', 60, 120);
          const b = await readJsonBody(req, { maxBytes: 4096, allowEmpty: true });
          assertAllowedKeys(b, []);
          if (session && rawCookieSid) {
            syncSessionCookie(res, rawCookieSid, session, ctx);
            return json(res, 200, {
              authenticated: session.isAuthenticated,
              mfaPending: Boolean(session.mfaPending),
              user: session.user,
              csrfToken: keyRing.deriveCsrfToken(rawCookieSid),
              sessionExpiredRotated: false
            });
          }
          const created = store.createSession({ userAgent: req.headers['user-agent'] || '' });
          syncSessionCookie(res, created.newCookieSid, created, ctx);
          return json(res, 200, {
            authenticated: false,
            mfaPending: false,
            user: null,
            csrfToken: keyRing.deriveCsrfToken(created.newCookieSid),
            sessionExpiredRotated: hadExpiredCookie
          });
        }

        // --- Read-Only GET Routes ---
        if (p === '/api/auth/me' && m === 'GET') {
          if (session && rawCookieSid) {
            syncSessionCookie(res, rawCookieSid, session, ctx);
          }
          return json(res, 200, {
            authenticated: Boolean(session?.isAuthenticated),
            mfaPending: Boolean(session?.mfaPending),
            user: session?.user || null,
            csrfToken: session && rawCookieSid ? keyRing.deriveCsrfToken(rawCookieSid) : null,
            sessionExpiredRotated: hadExpiredCookie
          });
        }

        if (p === '/api/auth/mfa/status' && m === 'GET') {
          if (!session?.isAuthenticated) throw fail(401, 'Authentication required');
          return json(res, 200, store.getMfaStatus(session));
        }

        if (p === '/api/auth/sessions' && m === 'GET') {
          if (!session?.isAuthenticated) throw fail(401, 'Authentication required');
          return json(res, 200, { sessions: store.listUserSessions(session) });
        }

        if (p === '/api/status' && m === 'GET') {
          const [ocrCap, audioModel] = await Promise.all([getOcrCapabilities(), getAudioModelStatus()]);
          return json(res, 200, {
            version: APP_VERSION,
            mode: proxyConfig.isProduction ? 'Production' : 'Local Demo',
            storage: session?.isAuthenticated ? store.backend : store.backend.startsWith('sqlite') ? 'sqlite' : 'memory',
            authenticated: Boolean(session?.isAuthenticated),
            mfaPending: Boolean(session?.mfaPending),
            user: session?.user || null,
            ocr: ocrCap,
            audioModel,
            integrations: {
              geminiConfigured: Boolean(process.env.GEMINI_API_KEY),
              safeBrowsingConfigured: Boolean(process.env.SAFE_BROWSING_API_KEY)
            },
            privacy: {
              consentExternalAi: Boolean(session?.consentExternalAi),
              consentSafeBrowsing: Boolean(session?.consentSafeBrowsing),
              saveHistory: Boolean(session?.saveHistory),
              historyRetentionDays: session?.user?.historyRetentionDays || 30
            }
          });
        }

        if (p === '/api/diagnostics' && m === 'GET') {
          if (!session?.isAuthenticated) {
            throw fail(401, 'Authentication required for operational diagnostics');
          }
          const [ocrCap, audioModel, audioIntegrity] = await Promise.all([
            getOcrCapabilities(),
            getAudioModelStatus(),
            verifyAudioModelIntegrity().catch(() => ({ cached: false, ok: false }))
          ]);
          const dbDiag = store.getDiagnostics ? store.getDiagnostics() : { backend: store.backend };
          return json(res, 200, {
            version: APP_VERSION,
            nodeVersion: process.version,
            isProduction: proxyConfig.isProduction,
            isRailway: proxyConfig.isRailway,
            trustMode: proxyConfig.trustMode,
            enforceHttps: proxyConfig.enforceHttps,
            store: dbDiag,
            pools: {
              authActive: authPool.active,
              heavyActive: heavyPool.active,
              aiActive: aiPool.active,
              inFlightRequests,
              totalSseCount
            },
            ocr: ocrCap,
            audioModel,
            audioIntegrity: {
              cached: Boolean(audioIntegrity.cached),
              ok: Boolean(audioIntegrity.ok),
              reason: audioIntegrity.reason || ''
            },
            geminiQuota: getGeminiQuotaStatus(),
            mfa: store.getMfaStatus(session),
            auditRecentCount: store.getAuditLogs ? store.getAuditLogs(25).length : 0
          });
        }

        if (p === '/api/examples' && m === 'GET') {
          const examples = await examplesPromise;
          return json(res, 200, { count: examples.length, examples });
        }

        if (p === '/api/privacy' && m === 'GET') {
          return json(res, 200, {
            consentExternalAi: Boolean(session?.consentExternalAi),
            consentSafeBrowsing: Boolean(session?.consentSafeBrowsing),
            saveHistory: Boolean(session?.saveHistory),
            historyRetentionDays: session?.user?.historyRetentionDays || 30
          });
        }

        if (p === '/api/privacy/export' && m === 'GET') {
          if (!session?.isAuthenticated) {
            throw fail(401, 'Sign in required to export personal account data');
          }
          const exported = store.exportUserData(session);
          auditLog.record({
            eventType: 'privacy.exported',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, exported, {
            'Content-Disposition': 'attachment; filename="kavach-privacy-export.json"',
            'X-Export-Scope': 'personal-account-data'
          });
        }

        if (p === '/api/history' && m === 'GET') {
          if (!session?.isAuthenticated) {
            throw fail(401, 'Sign in required for persistent scan history');
          }
          return json(res, 200, { records: store.getScanHistory(session) || [] });
        }

        if (p === '/api/history' && m === 'DELETE') {
          enforceCsrfMiddleware(req, rawCookieSid, session, keyRing, ctx, auditLog);
          if (!session?.isAuthenticated) throw fail(401, 'Authentication required');
          store.clearScanHistory(session);
          auditLog.record({
            eventType: 'privacy.history_cleared',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, { cleared: true });
        }

        if (p === '/api/radar' && m === 'GET') {
          const q = (u.searchParams.get('q') || '').slice(0, 100);
          const type = u.searchParams.get('type') || 'all';
          if (!['all', 'upi', 'phone', 'url'].includes(type)) throw fail(400, 'Invalid radar filter type');
          const records = store.getRadarRecords(session, { q, type });
          return json(res, 200, { count: records.length, records });
        }

        if (p === '/api/guardian/state' && m === 'GET') {
          return json(res, 200, store.getGuardianState(session));
        }

        if (p === '/api/guardian/events' && m === 'GET') {
          if (!session?.isAuthenticated) {
            throw fail(401, 'Authentication required for live Family Guardian event stream');
          }
          if (totalSseCount >= maxTotalSseClients) {
            throw fail(429, 'Global event stream limit reached; retry shortly');
          }
          let userSseCount = 0;
          for (const set of sseClients.values()) {
            for (const entry of set) {
              if (entry.userId === session.userId) userSseCount++;
            }
          }
          if (userSseCount >= maxSsePerUser) {
            throw fail(429, 'Too many open event streams for account');
          }

          let set = sseClients.get(session.id);
          if (!set) {
            set = new Set();
            sseClients.set(session.id, set);
          }
          if (set.size >= maxSsePerSession) {
            throw fail(429, 'Too many open event streams for session');
          }

          res.writeHead(200, {
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache, no-store',
            Connection: 'keep-alive',
            'X-Accel-Buffering': 'no'
          });
          // Transfer long-lived SSE connection out of short-lived RPC request slot
          releaseInFlight();

          const clientEntry = {
            res,
            sessionId: session.id,
            userId: session.userId,
            closed: false,
            backpressureCount: 0,
            timer: null
          };
          set.add(clientEntry);
          totalSseCount++;

          writeSseChunk(clientEntry, `event: connected\ndata: ${JSON.stringify({ status: 'listening', demo: true })}\n\n`);
          auditLog.record({
            eventType: 'sse.connected',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp
          });

          res.on('drain', () => {
            clientEntry.backpressureCount = 0;
          });

          clientEntry.timer = setInterval(() => {
            if (!store.isSessionIdActive(clientEntry.sessionId)) {
              terminateSseClient(clientEntry, 'session_expired');
              return;
            }
            writeSseChunk(clientEntry, ': keepalive\n\n');
          }, sseCheckIntervalMs);

          req.on('close', () => {
            removeSseClient(clientEntry);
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

        // Centralized CSRF enforcement for ALL remaining POST mutations
        enforceCsrfMiddleware(req, rawCookieSid, session, keyRing, ctx, auditLog);

        // Per-route strict body limits
        const routeMaxBytes =
          p === '/api/receipt/ocr'
            ? 7.5 * 1024 * 1024
            : p === '/api/deepfake/audio-classify'
            ? 4.5 * 1024 * 1024
            : p === '/api/analyze' || p === '/api/deepfake/inspect'
            ? 64 * 1024
            : 24 * 1024;

        const b = await readJsonBody(req, { maxBytes: routeMaxBytes, allowEmpty: true });

        // --- Authentication & Session Management POST routes ---
        if (p === '/api/auth/register') {
          assertAllowedKeys(b, ['username', 'displayName', 'password']);
          checkRateLimit(session.id, ctx.clientIp, 'auth', 15, 30);
          const username = text(b, 'username', 32, true);
          const displayName = text(b, 'displayName', 60) || username;
          const password = exactSecret(b, 'password', { min: 8, max: 128 });
          const created = await store.registerUser({ username, displayName, password });
          if (created.error) {
            auditLog.record({
              eventType: 'auth.register.failure',
              outcome: 'denied',
              sessionId: session.id,
              clientIp: ctx.clientIp
            });
            throw fail(400, created.error);
          }
          if (!store.isSessionIdActive(session.id)) {
            throw fail(401, 'Session expired or revoked during registration');
          }
          const rotated = store.rotateSession(rawCookieSid, {
            userId: created.user.id,
            preservePrefs: false,
            userAgent: req.headers['user-agent'] || ''
          });
          syncSessionCookie(res, rotated.newCookieSid, rotated, ctx);
          auditLog.record({
            eventType: 'auth.register.success',
            outcome: 'success',
            actorUserId: created.user.id,
            sessionId: rotated.id,
            clientIp: ctx.clientIp
          });
          return json(res, 201, {
            authenticated: true,
            user: rotated.user,
            csrfToken: keyRing.deriveCsrfToken(rotated.newCookieSid)
          });
        }

        if (p === '/api/auth/login') {
          assertAllowedKeys(b, ['username', 'password']);
          checkRateLimit(session.id, ctx.clientIp, 'auth', 15, 30);
          const username = text(b, 'username', 32, true);
          const password = exactSecret(b, 'password', { min: 1, max: 128 });
          const authed = await store.authenticateUser({ username, password });
          if (authed.throttled) {
            auditLog.record({
              eventType: 'auth.login.throttled',
              outcome: 'denied',
              sessionId: session.id,
              clientIp: ctx.clientIp,
              metadata: { retryAfterSec: authed.retryAfterSec }
            });
            throw fail(429, authed.error, { retryAfterSec: authed.retryAfterSec });
          }
          if (authed.error) {
            auditLog.record({
              eventType: 'auth.login.failure',
              outcome: 'denied',
              sessionId: session.id,
              clientIp: ctx.clientIp
            });
            throw fail(401, authed.error);
          }
          if (!store.isSessionIdActive(session.id)) {
            throw fail(401, 'Session expired or revoked during sign-in');
          }
          if (authed.mfaRequired) {
            const rotated = store.rotateSession(rawCookieSid, {
              userId: null,
              mfaPendingUserId: authed.user.id,
              mfaChallengeExpiresAt: Date.now() + 5 * 60 * 1000,
              preservePrefs: false,
              userAgent: req.headers['user-agent'] || ''
            });
            syncSessionCookie(res, rotated.newCookieSid, rotated, ctx);
            auditLog.record({
              eventType: 'auth.mfa.challenge_issued',
              outcome: 'pending',
              actorUserId: authed.user.id,
              sessionId: rotated.id,
              clientIp: ctx.clientIp
            });
            return json(res, 200, {
              authenticated: false,
              mfaRequired: true,
              user: { username: authed.user.username, displayName: authed.user.displayName },
              csrfToken: keyRing.deriveCsrfToken(rotated.newCookieSid)
            });
          }
          const rotated = store.rotateSession(rawCookieSid, {
            userId: authed.user.id,
            mfaPendingUserId: null,
            preservePrefs: false,
            userAgent: req.headers['user-agent'] || ''
          });
          syncSessionCookie(res, rotated.newCookieSid, rotated, ctx);
          auditLog.record({
            eventType: 'auth.login.success',
            outcome: 'success',
            actorUserId: authed.user.id,
            sessionId: rotated.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, {
            authenticated: true,
            user: rotated.user,
            csrfToken: keyRing.deriveCsrfToken(rotated.newCookieSid)
          });
        }

        if (p === '/api/auth/mfa/verify') {
          checkRateLimit(session.id, ctx.clientIp, 'mfa', 10, 20);
          assertAllowedKeys(b, ['code']);
          const code = text(b, 'code', 32, true);
          const verified = store.verifyMfaChallenge(session, code);
          if (verified.throttled) {
            auditLog.record({
              eventType: 'auth.mfa.throttled',
              outcome: 'denied',
              actorUserId: session.mfaPendingUserId || null,
              sessionId: session.id,
              clientIp: ctx.clientIp,
              metadata: { retryAfterSec: verified.retryAfterSec }
            });
            throw fail(429, verified.error, { retryAfterSec: verified.retryAfterSec });
          }
          if (verified.error) {
            auditLog.record({
              eventType: 'auth.mfa.failure',
              outcome: 'denied',
              actorUserId: session.mfaPendingUserId || null,
              sessionId: session.id,
              clientIp: ctx.clientIp
            });
            throw fail(401, verified.error);
          }
          const rotated = store.rotateSession(rawCookieSid, {
            userId: verified.user.id,
            mfaPendingUserId: null,
            mfaVerifiedAt: Date.now(),
            preservePrefs: false,
            userAgent: req.headers['user-agent'] || ''
          });
          syncSessionCookie(res, rotated.newCookieSid, rotated, ctx);
          auditLog.record({
            eventType: 'auth.mfa.success',
            outcome: 'success',
            actorUserId: verified.user.id,
            sessionId: rotated.id,
            clientIp: ctx.clientIp,
            metadata: { usedRecoveryCode: Boolean(verified.usedRecoveryCode) }
          });
          return json(res, 200, {
            authenticated: true,
            mfaRequired: false,
            usedRecoveryCode: Boolean(verified.usedRecoveryCode),
            user: rotated.user,
            csrfToken: keyRing.deriveCsrfToken(rotated.newCookieSid)
          });
        }

        if (p === '/api/auth/mfa/enroll/start') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          checkRateLimit(session.id, ctx.clientIp, 'mfa', 10, 20);
          assertAllowedKeys(b, ['password', 'currentCode']);
          const password = exactSecret(b, 'password', { min: 1, max: 128 });
          const currentCode = b.currentCode !== undefined ? text(b, 'currentCode', 32) : '';
          const out = await store.startMfaEnrollment(session, { password, currentCode });
          if (out.unauthenticated || !store.isSessionIdActive(session.id)) {
            throw fail(401, out.error || 'Session expired or revoked');
          }
          if (out.forbidden) throw fail(403, out.error);
          if (out.error) throw fail(400, out.error);
          auditLog.record({
            eventType: 'auth.mfa.enroll_started',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, out);
        }

        if (p === '/api/auth/mfa/enroll/verify') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          checkRateLimit(session.id, ctx.clientIp, 'mfa', 10, 20);
          assertAllowedKeys(b, ['code']);
          const code = text(b, 'code', 16, true);
          const out = store.verifyMfaEnrollment(session, code);
          if (out.error) {
            auditLog.record({
              eventType: 'auth.mfa.enroll_failed',
              outcome: 'denied',
              actorUserId: session.userId,
              sessionId: session.id,
              clientIp: ctx.clientIp
            });
            throw fail(400, out.error);
          }
          terminateSseForSessionIds(out.revokedOtherSessionIds || [], 'mfa_changed');
          const rotated = store.rotateSession(rawCookieSid, {
            userId: session.userId,
            mfaVerifiedAt: Date.now(),
            preservePrefs: true,
            userAgent: req.headers['user-agent'] || ''
          });
          syncSessionCookie(res, rotated.newCookieSid, rotated, ctx);
          auditLog.record({
            eventType: 'auth.mfa.enabled',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: rotated.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, {
            enabled: true,
            recoveryCodes: out.recoveryCodes,
            revokedOtherSessions: (out.revokedOtherSessionIds || []).length,
            csrfToken: keyRing.deriveCsrfToken(rotated.newCookieSid)
          });
        }

        if (p === '/api/auth/mfa/disable') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          checkRateLimit(session.id, ctx.clientIp, 'mfa', 10, 20);
          assertAllowedKeys(b, ['password', 'code']);
          const password = exactSecret(b, 'password', { min: 1, max: 128 });
          const code = text(b, 'code', 32, true);
          const out = await store.disableMfa(session, { password, code });
          if (out.forbidden) throw fail(403, out.error);
          if (out.error) throw fail(400, out.error);
          if (!store.isSessionIdActive(session.id)) throw fail(401, 'Session expired or revoked');
          terminateSseForSessionIds(out.revokedOtherSessionIds || [], 'mfa_changed');
          const rotated = store.rotateSession(rawCookieSid, {
            userId: session.userId,
            mfaVerifiedAt: 0,
            preservePrefs: true,
            userAgent: req.headers['user-agent'] || ''
          });
          syncSessionCookie(res, rotated.newCookieSid, rotated, ctx);
          auditLog.record({
            eventType: 'auth.mfa.disabled',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: rotated.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, {
            disabled: true,
            revokedOtherSessions: (out.revokedOtherSessionIds || []).length,
            csrfToken: keyRing.deriveCsrfToken(rotated.newCookieSid)
          });
        }

        if (p === '/api/auth/mfa/recovery/regenerate') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          checkRateLimit(session.id, ctx.clientIp, 'mfa', 10, 20);
          assertAllowedKeys(b, ['password', 'code']);
          const password = exactSecret(b, 'password', { min: 1, max: 128 });
          const code = text(b, 'code', 32, true);
          const out = await store.regenerateMfaRecoveryCodes(session, { password, code });
          if (out.forbidden) throw fail(403, out.error);
          if (out.error) throw fail(400, out.error);
          if (!store.isSessionIdActive(session.id)) throw fail(401, 'Session expired or revoked');
          auditLog.record({
            eventType: 'auth.mfa.recovery_regenerated',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, { recoveryCodes: out.recoveryCodes });
        }

        if (p === '/api/auth/password/change') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          checkRateLimit(session.id, ctx.clientIp, 'auth', 10, 20);
          assertAllowedKeys(b, ['currentPassword', 'newPassword', 'mfaCode']);
          const currentPassword = exactSecret(b, 'currentPassword', { min: 1, max: 128 });
          const newPassword = exactSecret(b, 'newPassword', { min: 8, max: 128 });
          const mfaCode = b.mfaCode !== undefined ? text(b, 'mfaCode', 32) : '';
          const out = await store.changePassword(session, { currentPassword, newPassword, mfaCode });
          if (out.forbidden) throw fail(403, out.error);
          if (out.error) throw fail(400, out.error);
          if (!store.isSessionIdActive(session.id)) throw fail(401, 'Session expired or revoked');
          terminateSseForSessionIds(out.revokedOtherSessionIds || [], 'password_changed');
          const rotated = store.rotateSession(rawCookieSid, {
            userId: session.userId,
            mfaVerifiedAt: Date.now(),
            preservePrefs: true,
            userAgent: req.headers['user-agent'] || ''
          });
          syncSessionCookie(res, rotated.newCookieSid, rotated, ctx);
          auditLog.record({
            eventType: 'auth.password_changed',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: rotated.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, {
            changed: true,
            revokedOtherSessions: (out.revokedOtherSessionIds || []).length,
            csrfToken: keyRing.deriveCsrfToken(rotated.newCookieSid)
          });
        }

        if (p === '/api/auth/logout') {
          assertAllowedKeys(b, []);
          const prevUserId = session.userId;
          const prevSessionId = session.id;
          terminateSseForSessionIds([prevSessionId], 'logout');
          const rotated = store.rotateSession(rawCookieSid, {
            userId: null,
            mfaPendingUserId: null,
            preservePrefs: false,
            userAgent: req.headers['user-agent'] || ''
          });
          syncSessionCookie(res, rotated.newCookieSid, rotated, ctx);
          auditLog.record({
            eventType: 'auth.logout',
            outcome: 'success',
            actorUserId: prevUserId,
            sessionId: prevSessionId,
            clientIp: ctx.clientIp
          });
          return json(res, 200, {
            authenticated: false,
            user: null,
            csrfToken: keyRing.deriveCsrfToken(rotated.newCookieSid)
          });
        }

        if (p === '/api/auth/sessions/revoke') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          assertAllowedKeys(b, ['sessionId', 'allOthers', 'all']);
          const sessionId = b.sessionId !== undefined ? text(b, 'sessionId', 64, true) : null;
          const allOthers = strictBoolean(b, 'allOthers', { defaultValue: false });
          const all = strictBoolean(b, 'all', { defaultValue: false });
          if (!sessionId && !allOthers && !all) throw fail(400, 'Specify sessionId, allOthers, or all');

          const out = store.revokeUserSession(session, { sessionId, allOthers, all });
          if (out.notFound) throw fail(404, 'Session not found');
          terminateSseForSessionIds(out.revokedIds, 'session_revoked');
          auditLog.record({
            eventType: 'auth.session.revoked',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp,
            metadata: { count: out.revokedIds.length, allOthers, all }
          });

          if (out.revokedIds.includes(session.id)) {
            const fresh = store.createSession({ userAgent: req.headers['user-agent'] || '' });
            syncSessionCookie(res, fresh.newCookieSid, fresh, ctx);
            return json(res, 200, {
              revokedCount: out.revokedIds.length,
              authenticated: false,
              user: null,
              csrfToken: keyRing.deriveCsrfToken(fresh.newCookieSid)
            });
          }

          return json(res, 200, {
            revokedCount: out.revokedIds.length,
            sessions: store.listUserSessions(session)
          });
        }

        if (p === '/api/auth/delete') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          assertAllowedKeys(b, ['password']);
          const password = exactSecret(b, 'password', { min: 1, max: 128 });
          const del = await store.deleteUserAccount({ userId: session.userId, password, sessionId: session.id });
          if (del.unauthenticated) throw fail(401, del.error);
          if (del.error) {
            auditLog.record({
              eventType: 'auth.account_deleted',
              outcome: 'denied',
              actorUserId: session.userId,
              sessionId: session.id,
              clientIp: ctx.clientIp
            });
            throw fail(403, del.error);
          }

          terminateSseForSessionIds(del.affectedSessionIds || [], 'account_deleted');
          terminateSseForUserIds(
            del.affectedGuardianUserIds || [],
            { name: 'guardian-revoked', data: { revoked: true } },
            'relationship_revoked'
          );

          const fresh = store.createSession({ userAgent: req.headers['user-agent'] || '' });
          syncSessionCookie(res, fresh.newCookieSid, fresh, ctx);
          auditLog.record({
            eventType: 'auth.account_deleted',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, {
            deleted: true,
            authenticated: false,
            user: null,
            csrfToken: keyRing.deriveCsrfToken(fresh.newCookieSid)
          });
        }

        // --- Privacy & History POST routes ---
        if (p === '/api/privacy') {
          assertAllowedKeys(b, ['clearHistory', 'clearSession', 'consentExternalAi', 'consentSafeBrowsing', 'saveHistory', 'historyRetentionDays']);
          const clearHistory = strictBoolean(b, 'clearHistory', { defaultValue: false });
          const clearSession = strictBoolean(b, 'clearSession', { defaultValue: false });
          const consentExternalAi = strictBoolean(b, 'consentExternalAi');
          const consentSafeBrowsing = strictBoolean(b, 'consentSafeBrowsing');
          const saveHistory = strictBoolean(b, 'saveHistory');
          const rawRetention = b.historyRetentionDays !== undefined ? num(b, 'historyRetentionDays', 7, 90) : undefined;
          if (rawRetention !== undefined && ![7, 30, 90].includes(Math.round(rawRetention))) {
            throw fail(400, 'historyRetentionDays must be 7, 30, or 90');
          }
          const historyRetentionDays = rawRetention !== undefined ? Math.round(rawRetention) : undefined;

          if (clearHistory && session.isAuthenticated) {
            store.clearScanHistory(session);
            auditLog.record({
              eventType: 'privacy.history_cleared',
              outcome: 'success',
              actorUserId: session.userId,
              sessionId: session.id,
              clientIp: ctx.clientIp
            });
          }
          if (clearSession) {
            store.resetSessionData(session);
            auditLog.record({
              eventType: 'privacy.session_wiped',
              outcome: 'success',
              actorUserId: session.userId,
              sessionId: session.id,
              clientIp: ctx.clientIp
            });
            return json(res, 200, { cleared: true, consentExternalAi: false, consentSafeBrowsing: false, saveHistory: false });
          }
          if (saveHistory === true && !session.isAuthenticated) {
            throw fail(401, 'Sign in to enable persistent scan history');
          }
          if (historyRetentionDays !== undefined && !session.isAuthenticated) {
            throw fail(401, 'Sign in to customize persistent history retention');
          }
          const updated = store.updatePrivacy(session, {
            consentExternalAi,
            consentSafeBrowsing,
            saveHistory,
            historyRetentionDays
          });
          if (historyRetentionDays !== undefined) {
            store.cleanupRetentionData();
          }
          auditLog.record({
            eventType: 'privacy.updated',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, {
            consentExternalAi: updated.consentExternalAi,
            consentSafeBrowsing: updated.consentSafeBrowsing,
            saveHistory: updated.saveHistory,
            historyRetentionDays: updated.historyRetentionDays || 30
          });
        }

        if (p === '/api/history/clear') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          assertAllowedKeys(b, []);
          store.clearScanHistory(session);
          auditLog.record({
            eventType: 'privacy.history_cleared',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, { cleared: true });
        }

        // --- Analysis & Threat Engines ---
        if (p === '/api/analyze') {
          assertAllowedKeys(b, ['text', 'source', 'autoAlert', 'useExternalAi']);
          const t = text(b, 'text', 12000, true);
          const source = text(b, 'source', 100) || 'Message analysis';
          const autoAlert = strictBoolean(b, 'autoAlert', { defaultValue: true });
          const useExternalAi = strictBoolean(b, 'useExternalAi', { defaultValue: true });

          const records = store.getRadarRecords(session);
          let result = analyzeMessage(t, records);
          const guardianState = store.getGuardianState(session);
          const threshold = guardianState.guardian?.autoFreezeThreshold ?? 75;

          let aiOutcome = { used: false, reason: 'Local-only privacy mode active', insight: null };
          if (session.consentExternalAi && useExternalAi !== false) {
            checkRateLimit(session.id, ctx.clientIp, 'ai', 30, 60);
            try {
              aiOutcome = await aiPool.run(
                (signal) => optionalGeminiAnalyze(t, result.verdict, true, { signal, sessionId: session.id }),
                { timeoutMs: 12000, parentSignal: abortCtx.signal }
              );
            } catch (aiErr) {
              if (abortCtx.signal.aborted) throw fail(499, 'Request aborted by client');
              aiOutcome = { used: false, reason: aiErr.message || 'External AI unavailable; local result returned', insight: null };
            }
          }

          let safeBrowsing = { checked: false, matches: [] };
          // Revalidate session + Safe Browsing consent right before starting the next external operation
          const preSbSession = store.getSessionIfValid(rawCookieSid, { touch: false });
          if (!preSbSession || preSbSession.id !== session.id) {
            throw fail(401, 'Session expired or rotated during analysis');
          }
          if (preSbSession.consentSafeBrowsing && result.entities.urls.length > 0) {
            try {
              safeBrowsing = await aiPool.run(
                (signal) => optionalSafeBrowsingCheck(result.entities.urls, true, { signal }),
                { timeoutMs: 10000, parentSignal: abortCtx.signal }
              );
            } catch (sbErr) {
              if (abortCtx.signal.aborted) throw fail(499, 'Request aborted by client');
              safeBrowsing = { checked: false, matches: [], reason: sbErr.message || 'Safe Browsing check timed out' };
            }
          }

          // Revalidate session authorization AND privacy consent after async calls before any write/alert
          const freshSession = store.getSessionIfValid(rawCookieSid, { touch: false });
          if (!freshSession || freshSession.id !== session.id) {
            throw fail(401, 'Session expired or rotated during analysis');
          }
          if (!freshSession.consentExternalAi) {
            aiOutcome = { used: false, reason: 'External AI consent withdrawn before completion', insight: null };
          }
          if (!freshSession.consentSafeBrowsing) {
            safeBrowsing = { checked: false, matches: [], reason: 'Safe Browsing consent withdrawn before completion' };
          }

          if (safeBrowsing.matches?.length > 0) {
            const sbTriggers = [
              {
                id: 'safe_browsing',
                category: 'Google Safe Browsing Match',
                weight: 92,
                reason: 'Reputation API flagged an extracted URL.'
              },
              ...result.triggers
            ];
            const unified = buildUnifiedRiskDecision({
              heuristicScore: Math.max(result.riskScore, 92),
              triggers: sbTriggers,
              entities: result.entities,
              scamType: result.scamType,
              processingMode: aiOutcome.used ? 'hosted+external-ai+reputation' : 'hosted-reputation',
              limitations: result.limitations
            });
            result = {
              ...result,
              ...unified,
              triggers: sbTriggers,
              flags: sbTriggers
            };
          } else if (aiOutcome.used) {
            result.processingMode = 'hosted+external-ai';
          }

          const freshGuardianState = store.getGuardianState(freshSession);
          const effectiveThreshold = freshGuardianState.guardian?.autoFreezeThreshold ?? threshold;
          const shouldAlert = result.riskScore >= effectiveThreshold;
          let guardianUpdate = null;
          if (shouldAlert && autoAlert && freshSession.isAuthenticated) {
            const alertOut = store.addGuardianAlert(freshSession, {
              source,
              riskScore: result.riskScore,
              verdict: result.verdict,
              target: result.entities.upis[0] || result.entities.phones[0] || result.entities.urls[0] || 'Message',
              reason: result.triggers[0]?.category || result.scamType
            });
            if (!alertOut.forbidden && !alertOut.unauthenticated) {
              guardianUpdate = {
                newAlert: alertOut.newAlert,
                deduped: alertOut.deduped,
                state: alertOut.state
              };
              if (!alertOut.deduped) {
                broadcastAuthorizedSse(store, alertOut.protectedUserId, 'guardian-alert', () => ({
                  alert: alertOut.newAlert
                }));
              }
            }
          }

          store.addScanHistory(freshSession, {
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
          assertAllowedKeys(b, ['payload', 'claimedReason', 'flowType', 'autoAlert']);
          const autoAlert = strictBoolean(b, 'autoAlert', { defaultValue: true });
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
          if (shouldAlert && autoAlert && session.isAuthenticated) {
            const alertOut = store.addGuardianAlert(session, {
              source: 'UPI risk screen',
              riskScore: result.riskScore,
              verdict: result.verdict,
              target: result.parsed.vpa,
              reason: result.flags[0]?.title || 'High-risk UPI signal'
            });
            if (!alertOut.forbidden && !alertOut.unauthenticated) {
              guardianUpdate = {
                newAlert: alertOut.newAlert,
                deduped: alertOut.deduped,
                state: alertOut.state
              };
              if (!alertOut.deduped) {
                broadcastAuthorizedSse(store, alertOut.protectedUserId, 'guardian-alert', () => ({
                  alert: alertOut.newAlert
                }));
              }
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
          const mode = strictEnum(b, 'mode', ['voice-deepfake', 'receipt-tamper'], { required: true });
          if (mode === 'voice-deepfake') {
            assertAllowedKeys(b, ['mode', 'transcript', 'durationSeconds', 'rmsDb', 'clippingRatio']);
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
          assertAllowedKeys(b, [
            'mode',
            'utr',
            'metadataEditor',
            'claimedAmount',
            'timestampText',
            'paymentStatus',
            'payeeName',
            'payeeVpa',
            'blurVariance',
            'ocrConfidence',
            'ocrEngine',
            'ocrStatus',
            'dateText',
            'timeText',
            'rawSnippet',
            'ocrExtractedAmount'
          ]);
          return json(
            res,
            200,
            inspectPaymentReceipt({
              utr: text(b, 'utr', 100),
              metadataEditor: text(b, 'metadataEditor', 200),
              claimedAmount: num(b, 'claimedAmount', 0, 1e10),
              ocrExtractedAmount: num(b, 'ocrExtractedAmount', 0, 1e10),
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

        if (p === '/api/deepfake/audio-classify') {
          checkRateLimit(session.id, ctx.clientIp, 'heavy', 30, 60);
          assertAllowedKeys(b, ['transcript', 'durationSeconds', 'rmsDb', 'clippingRatio', 'pcm16k']);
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

          return await heavyPool.run(
            async (signal) => {
              const modelResult = await classifyAudioDeepfake({
                pcm16k: b.pcm16k || null,
                durationSeconds,
                rmsDb,
                clippingRatio,
                signal
              });
              if (modelResult.verdict === 'INCONCLUSIVE — INVALID WAVEFORM DATA') {
                throw fail(400, modelResult.reason);
              }
              const freshSession = store.getSessionIfValid(rawCookieSid, { touch: false });
              if (!freshSession || freshSession.id !== session.id) {
                throw fail(401, 'Session expired or rotated during audio analysis');
              }

              const inspection = inspectVoiceDeepfake({
                transcript,
                durationSeconds: modelResult.measuredMetrics?.durationSeconds ?? durationSeconds,
                rmsDb: modelResult.measuredMetrics?.rmsDb ?? rmsDb,
                clippingRatio: modelResult.measuredMetrics?.clippingRatio ?? clippingRatio,
                modelResult
              });

              store.addScanHistory(freshSession, {
                scanType: 'Voice Audit',
                target: modelResult.modelUsed || 'Audio signal check',
                summary: inspection.verdict,
                verdict: inspection.verdict,
                riskScore: inspection.riskScore
              });

              return json(res, 200, { ...inspection, modelResult });
            },
            { timeoutMs: 18000, parentSignal: abortCtx.signal, retryAfterSec: 3 }
          );
        }

        if (p === '/api/receipt/ocr') {
          checkRateLimit(session.id, ctx.clientIp, 'heavy', 30, 60);
          assertAllowedKeys(b, ['image']);
          const base64 = text(b, 'image', 7 * 1024 * 1024, true);
          if (!/^[A-Za-z0-9+/]+={0,2}$/.test(base64)) throw fail(400, 'Invalid image encoding');
          const bytes = Buffer.from(base64, 'base64');
          if (bytes.length > 5 * 1024 * 1024) throw fail(413, 'Image exceeds 5 MB');
          const isPng = bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
          const isJpg = bytes.subarray(0, 3).equals(Buffer.from([255, 216, 255]));
          if (!isPng && !isJpg) throw fail(400, 'Only PNG and JPEG images are supported');

          return await heavyPool.run(
            async (signal) => {
              const ocrResult = await runReceiptOcr(bytes, isPng ? '.png' : '.jpg', { signal });
              return json(res, 200, ocrResult);
            },
            { timeoutMs: 18000, parentSignal: abortCtx.signal, retryAfterSec: 3 }
          );
        }

        if (p === '/api/radar/report') {
          assertAllowedKeys(b, ['type', 'identifier', 'claimedEntity', 'city', 'summary']);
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
          assertAllowedKeys(b, ['id', 'action']);
          const id = text(b, 'id', 80, true);
          const action = strictEnum(b, 'action', ['approve', 'flag', 'hide'], { required: true });
          const mod = store.moderateRadarReport(session, id, action);
          if (!mod) throw fail(404, 'Report not found');
          return json(res, 200, mod);
        }

        // --- Family Guardian (Authenticated + Strict Authorization + Separated Alerts vs Hold) ---
        if (p === '/api/guardian/pair/create') {
          if (!session.isAuthenticated) throw fail(401, 'Sign in required for Family Guardian pairing');
          assertAllowedKeys(b, ['protectedName', 'ttlMs']);
          const ttlMs = num(b, 'ttlMs', 60000, 15 * 60 * 1000) ?? 10 * 60 * 1000;
          const resPair = store.createPairingCode(session, text(b, 'protectedName', 80), ttlMs);
          if (resPair.forbidden) throw fail(403, resPair.error);
          if (resPair.error) throw fail(400, resPair.error);
          auditLog.record({
            eventType: 'guardian.pair.created',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, resPair);
        }

        if (p === '/api/guardian/pair/join') {
          if (!session.isAuthenticated) throw fail(401, 'Sign in required to pair as a Family Guardian');
          checkRateLimit(session.id, ctx.clientIp, 'pair_join', 5, 15);
          assertAllowedKeys(b, ['pairCode', 'guardianName', 'consentAccepted']);
          const pairCode = text(b, 'pairCode', 32, true);
          const guardianName = text(b, 'guardianName', 80);
          const consentAccepted = strictBoolean(b, 'consentAccepted', { defaultValue: false });
          const joined = store.joinPairing(session, { pairCode, guardianName, consentAccepted });
          if (joined.error) {
            auditLog.record({
              eventType: 'guardian.pair.join_failed',
              outcome: 'denied',
              actorUserId: session.userId,
              sessionId: session.id,
              clientIp: ctx.clientIp
            });
            throw fail(400, joined.error);
          }
          broadcastAuthorizedSse(store, joined.protectedUserId, 'guardian-paired', () => ({ paired: true }));
          auditLog.record({
            eventType: 'guardian.pair.joined',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp,
            metadata: { protectedUserId: joined.protectedUserId }
          });
          return json(res, 200, {
            paired: true,
            crossAccount: Boolean(joined.crossAccount),
            guardianToken: joined.guardianToken,
            state: joined.state
          });
        }

        if (p === '/api/guardian/pair/revoke') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          assertAllowedKeys(b, []);
          const revoked = store.revokePairing(session);
          if (revoked.error) throw fail(400, revoked.error);

          // Notify authorized Protected Device and terminate revoked Guardians' cross-account SSE streams
          broadcastAuthorizedSse(store, revoked.protectedUserId, 'guardian-revoked', () => ({ revoked: true }));
          terminateSseForUserIds(
            revoked.revokedGuardianUserIds || [],
            { name: 'guardian-revoked', data: { revoked: true } },
            'relationship_revoked'
          );
          auditLog.record({
            eventType: 'guardian.pair.revoked',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp
          });
          return json(res, 200, { revoked: true, state: revoked.state });
        }

        if (p === '/api/guardian/threshold') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          assertAllowedKeys(b, ['threshold']);
          const threshold = num(b, 'threshold', 40, 95, { required: true });
          const out = store.setGuardianThreshold(session, Math.round(threshold));
          if (out.unauthenticated) throw fail(401, 'Authentication required');
          if (out.forbidden) throw fail(403, 'Only the Protected Device can adjust the risk alert threshold');
          auditLog.record({
            eventType: 'guardian.threshold.updated',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp,
            metadata: { threshold: Math.round(threshold) }
          });
          return json(res, 200, out.state);
        }

        if (p === '/api/guardian/alert') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          assertAllowedKeys(b, ['source', 'riskScore', 'target', 'reason', 'autoFreeze']);
          const out = store.addGuardianAlert(session, {
            source: text(b, 'source', 100) || 'Manual demo alert',
            riskScore: num(b, 'riskScore', 0, 100) ?? 0,
            target: text(b, 'target', 300) || 'Not provided',
            reason: text(b, 'reason', 500) || 'User requested review'
          });
          if (out.unauthenticated) throw fail(401, out.error || 'Authentication required');
          if (out.forbidden) throw fail(403, out.error || 'Forbidden');
          if (!out.deduped) {
            broadcastAuthorizedSse(store, out.protectedUserId, 'guardian-alert', () => ({ alert: out.newAlert }));
          }
          auditLog.record({
            eventType: 'guardian.alert.recorded',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp,
            metadata: { riskScore: out.newAlert?.riskScore }
          });
          return json(res, 200, { newAlert: out.newAlert, deduped: out.deduped, state: out.state });
        }

        if (p === '/api/guardian/freeze') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          assertAllowedKeys(b, ['active']);
          const active = strictBoolean(b, 'active', { required: true });
          const rawSuppliedToken = req.headers['x-guardian-token'];
          if (Array.isArray(rawSuppliedToken)) throw fail(403, 'Invalid guardian authentication token');
          const out = store.setGuardianFreeze(session, active, rawSuppliedToken);
          if (out.unauthenticated) throw fail(401, out.error || 'Authentication required');
          if (out.forbidden) {
            auditLog.record({
              eventType: 'guardian.freeze.denied',
              outcome: 'denied',
              actorUserId: session.userId,
              sessionId: session.id,
              clientIp: ctx.clientIp
            });
            throw fail(403, out.error || 'Forbidden');
          }
          broadcastAuthorizedSse(store, out.protectedUserId, 'guardian-freeze', () => ({
            active,
            paymentFreezeActive: active
          }));
          auditLog.record({
            eventType: 'guardian.freeze.changed',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp,
            metadata: { active, actorRole: out.actorRole, targetUserId: out.protectedUserId }
          });
          return json(res, 200, out.state);
        }

        if (p === '/api/guardian/authorize') {
          if (!session.isAuthenticated) throw fail(401, 'Authentication required');
          assertAllowedKeys(b, []);
          const authCap = store.issueGuardianCapability(session);
          if (authCap.unauthenticated) throw fail(401, 'Authentication required');
          if (authCap.forbidden) throw fail(403, authCap.error || 'Not authorized for a linked Guardian relationship');
          auditLog.record({
            eventType: 'guardian.capability.issued',
            outcome: 'success',
            actorUserId: session.userId,
            sessionId: session.id,
            clientIp: ctx.clientIp,
            metadata: { protectedUserId: authCap.protectedUserId }
          });
          return json(res, 200, {
            guardianToken: authCap.capability,
            protectedUserId: authCap.protectedUserId
          });
        }

        if (p === '/api/gym/evaluate') {
          assertAllowedKeys(b, ['scenarioId', 'optionId', 'currentScore']);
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
          assertAllowedKeys(b, []);
          store.resetSessionData(session);
          const seedRows = await seedRadarPromise;
          return json(res, 200, { reset: true, radarCount: seedRows.length });
        }

        if (p === '/api/incident-1930' || p === '/api/incident-1930/pdf') {
          assertAllowedKeys(b, ['category', 'riskScore', 'identifiers', 'summary', 'includeRawIdentifiers', 'lang']);
          const ids = b.identifiers ?? [];
          if (!Array.isArray(ids) || ids.length > 10 || ids.some((v) => typeof v !== 'string' || v.length > 300)) {
            throw fail(400, 'Invalid identifiers');
          }
          const lang = strictEnum(b, 'lang', ['en', 'hi', 'mr'], { defaultValue: 'en' });
          const redact = strictBoolean(b, 'includeRawIdentifiers', { defaultValue: false }) !== true;
          const summaryVal = text(b, 'summary', 2000) || 'No evidence supplied';
          const packet = {
            referenceId: 'KVC-1930-' + randomUUID().slice(0, 8).toUpperCase(),
            generatedAt: new Date().toISOString(),
            lang,
            helpline: '1930 / cybercrime.gov.in',
            category: redactSensitiveData(text(b, 'category', 300) || 'Not supplied'),
            riskScore: num(b, 'riskScore', 0, 100),
            suspectIdentifiers: redact ? ids.map((id) => redactSensitiveData(id)) : ids,
            evidenceSummary: redact ? redactSensitiveData(summaryVal) : summaryVal,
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
        applySecurityHeaders(res, { isHtml: false, isHttps: ctx.isHttps, isProduction: proxyConfig.isProduction });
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
      applySecurityHeaders(res, { isHtml: ext === '.html', isHttps: ctx.isHttps, isProduction: proxyConfig.isProduction });
      res.writeHead(200, {
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300'
      });
      res.end(m === 'HEAD' ? undefined : data);
    } catch (e) {
      if (!res.headersSent) {
        const status = e.status || 500;
        if (status === 400 && e.message && /Invalid|Expected|Unexpected|Forbidden JSON/i.test(e.message)) {
          auditLog.record({
            eventType: 'security.validation_failed',
            outcome: 'denied',
            clientIp: ctx.clientIp,
            metadata: { path: String(req.url || '').split('?')[0], reason: e.message }
          });
        }
        const extra = e.retryAfterSec ? { 'Retry-After': String(e.retryAfterSec) } : {};
        json(res, status, { error: e.status ? e.message : 'Internal server error' }, extra);
      } else {
        res.end();
      }
    } finally {
      abortCtx.cleanup();
      releaseInFlight();
    }
  });

  // Global connection & timeout hardening
  server.maxConnections = maxConnections;
  server.headersTimeout = headersTimeoutMs;
  server.requestTimeout = requestTimeoutMs;
  server.keepAliveTimeout = 5000;
  server.maxHeadersCount = 64;

  server.on('close', () => {
    clearInterval(retentionTimer);
    for (const set of [...sseClients.values()]) {
      for (const clientEntry of [...set]) {
        removeSseClient(clientEntry);
        try {
          clientEntry.res.end();
        } catch {}
      }
    }
    sseClients.clear();
    if (currentStore) {
      try {
        currentStore.close?.();
      } catch {}
    } else {
      storePromise?.then((st) => st.close?.()).catch(() => {});
    }
  });

  server.getAuditLogs = async (limit = 100) => {
    const st = await getStore();
    return st.getAuditLogs ? st.getAuditLogs(limit) : auditLog.getRecent();
  };

  return server;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 3456);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid PORT configuration');
  }
  const inContainer = Boolean(
    process.env.HOST ||
    process.env.RAILWAY_ENVIRONMENT ||
    process.env.RAILWAY_PROJECT_ID ||
    process.env.CONTAINER ||
    process.env.NODE_ENV === 'production'
  );
  const host = process.env.HOST || (inContainer ? '0.0.0.0' : '127.0.0.1');
  const appServer = createAppServer();
  appServer.listen(port, host, () => {
    console.log(`KAVACH v${APP_VERSION} Shield running at http://${host}:${port}`);
  });
  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.on(sig, () => {
      appServer.close(() => process.exit(0));
      setTimeout(() => process.exit(0), 5000).unref();
    });
  }
}
