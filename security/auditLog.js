/**
 * Structured Security Audit Logger for KAVACH v4.0.
 * Never records passwords, raw session IDs, tokens, pairing codes, raw PII, or secrets.
 */

import { randomUUID } from 'node:crypto';
import { redactSensitiveData } from '../db/privacy.js';

const SENSITIVE_KEY_PATTERN =
  /(password|pass|secret|token|cookie|sid|csrf|pair_?code|authorization|api_?key|encryption_?key|image|pcm16k|raw_?text)/i;

export function sanitizeAuditMetadata(input, depth = 0) {
  if (depth > 3 || input === null || input === undefined) return {};
  if (typeof input !== 'object' || Array.isArray(input)) {
    return { value: redactSensitiveData(String(input)).slice(0, 160) };
  }
  const clean = {};
  let count = 0;
  for (const [k, v] of Object.entries(input)) {
    if (count >= 20) break;
    if (SENSITIVE_KEY_PATTERN.test(k)) {
      clean[k] = '[REDACTED]';
      count++;
      continue;
    }
    if (typeof v === 'string') {
      clean[k] = redactSensitiveData(v).slice(0, 180);
    } else if (typeof v === 'number' || typeof v === 'boolean') {
      clean[k] = v;
    } else if (v && typeof v === 'object' && !Array.isArray(v)) {
      clean[k] = sanitizeAuditMetadata(v, depth + 1);
    }
    count++;
  }
  return clean;
}

export function createAuditLogger({
  keyRing,
  getStore,
  emitStdout = process.env.KAVACH_AUDIT_STDOUT !== 'false' && process.env.NODE_ENV !== 'test',
  maxRecent = 500
} = {}) {
  const recent = [];

  function record({
    eventType,
    outcome = 'info',
    actorUserId = null,
    sessionId = null,
    clientIp = '',
    metadata = {}
  }) {
    const entry = {
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      eventType: String(eventType || 'unknown').slice(0, 80),
      outcome: String(outcome || 'info').slice(0, 48),
      actorUserId: actorUserId ? String(actorUserId).slice(0, 64) : null,
      sessionId: sessionId ? String(sessionId).slice(0, 64) : null,
      ipHash: clientIp && keyRing ? keyRing.pseudonymize(clientIp) : null,
      metadata: sanitizeAuditMetadata(metadata)
    };

    recent.push(entry);
    if (recent.length > maxRecent) {
      recent.shift();
    }

    if (emitStdout) {
      try {
        process.stdout.write(JSON.stringify({ audit: entry }) + '\n');
      } catch {}
    }

    if (typeof getStore === 'function') {
      try {
        const store = getStore();
        store?.writeAuditLog?.(entry);
      } catch {}
    }

    return entry;
  }

  return {
    record,
    getRecent: () => recent.slice(-100)
  };
}
