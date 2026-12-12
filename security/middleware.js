/**
 * Centralized Security Headers, Session Cookie Management,
 * CSRF Enforcement, and Request Context Middleware for KAVACH v4.0.
 */

import { httpError } from './validation.js';
import { verifyOriginAndFetchMetadata } from './proxy.js';

export const SESSION_COOKIE_NAME = 'kavach_session';

export function buildPageCsp({ isHttps = false } = {}) {
  const directives = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data: blob:",
    "media-src 'self' blob:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "form-action 'self'"
  ];
  if (isHttps) {
    directives.push('upgrade-insecure-requests');
  }
  return directives.join('; ');
}

export function applySecurityHeaders(res, { isHtml = false, isHttps = false, isProduction = false } = {}) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(), geolocation=(), payment=(), usb=(), microphone=(self)');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  if (isHttps || isProduction) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
  if (isHtml) {
    res.setHeader('Content-Security-Policy', buildPageCsp({ isHttps }));
  }
}

export function setSessionCookie(res, { sid, maxAgeSec = 1800, isHttps = false, isProduction = false } = {}) {
  const secure = Boolean(isHttps || isProduction);
  const ttl = Math.max(1, Math.floor(Number(maxAgeSec) || 1800));
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=${sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${ttl}${secure ? '; Secure' : ''}`
  );
}

export function clearSessionCookie(res, { isHttps = false, isProduction = false } = {}) {
  const secure = Boolean(isHttps || isProduction);
  res.setHeader(
    'Set-Cookie',
    `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${secure ? '; Secure' : ''}`
  );
}

export function extractSessionCookie(req) {
  const cookieHeader = req.headers.cookie;
  if (!cookieHeader || typeof cookieHeader !== 'string') return null;
  const match = cookieHeader.match(/(?:^|;\s*)kavach_session=([a-f0-9]{64})(?:;|$)/);
  return match ? match[1] : null;
}

export function enforceOriginMiddleware(req, ctx, proxyConfig, auditLog, session) {
  const check = verifyOriginAndFetchMetadata(req, ctx, proxyConfig);
  if (!check.ok) {
    auditLog?.record({
      eventType: 'security.origin_rejected',
      outcome: 'denied',
      actorUserId: session?.userId || null,
      sessionId: session?.id || null,
      clientIp: ctx.clientIp,
      metadata: { reason: check.reason, path: req.url?.split('?')[0] }
    });
    throw httpError(403, check.reason);
  }
}

export function enforceCsrfMiddleware(req, rawSid, session, keyRing, ctx, auditLog) {
  if (!rawSid || !session) {
    auditLog?.record({
      eventType: 'security.csrf_rejected',
      outcome: 'denied',
      clientIp: ctx.clientIp,
      metadata: { reason: 'Missing session cookie for state-changing request', path: req.url?.split('?')[0] }
    });
    throw httpError(403, 'Valid session and CSRF token required');
  }
  const supplied = req.headers['x-csrf-token'];
  if (!keyRing.verifyCsrfToken(rawSid, typeof supplied === 'string' ? supplied : '')) {
    auditLog?.record({
      eventType: 'security.csrf_rejected',
      outcome: 'denied',
      actorUserId: session.userId || null,
      sessionId: session.id || null,
      clientIp: ctx.clientIp,
      metadata: { reason: 'Invalid or missing X-CSRF-Token', path: req.url?.split('?')[0] }
    });
    throw httpError(403, 'Invalid or missing CSRF token');
  }
}
