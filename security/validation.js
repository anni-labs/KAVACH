/**
 * Centralized Request Validation, Prototype-Pollution Guard,
 * Streaming Body Cap & Exact Password Preservation.
 */

export const httpError = (status, message, extra = {}) =>
  Object.assign(new Error(message), { status, ...extra });

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

export function sanitizeJsonObject(value, depth = 0, stats = { objectKeys: 0 }) {
  if (depth > 8) {
    throw httpError(400, 'JSON nesting depth exceeded');
  }
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    if (value.length > 260000) {
      throw httpError(413, 'Array length exceeds maximum allowed bound');
    }
    // Fast-path numeric PCM arrays without deep recursion overhead
    let allPrimitives = true;
    for (let i = 0; i < value.length; i++) {
      const item = value[i];
      if (item !== null && typeof item === 'object') {
        allPrimitives = false;
        break;
      }
    }
    if (allPrimitives) return value;
    return value.map((item) => sanitizeJsonObject(item, depth + 1, stats));
  }

  const clean = {};
  for (const key of Object.keys(value)) {
    if (DANGEROUS_KEYS.has(key)) {
      throw httpError(400, 'Forbidden JSON key');
    }
    stats.objectKeys += 1;
    if (stats.objectKeys > 2000) {
      throw httpError(400, 'JSON object key count exceeded');
    }
    clean[key] = sanitizeJsonObject(value[key], depth + 1, stats);
  }
  return clean;
}

export async function readJsonBody(req, { maxBytes = 65536, timeoutMs = 10000, allowEmpty = true } = {}) {
  const ct = String(req.headers['content-type'] || '');
  if (!/^application\/json(?:;|\s*$)/i.test(ct)) {
    throw httpError(415, 'Expected application/json');
  }

  const rawLen = req.headers['content-length'];
  if (rawLen !== undefined) {
    const declared = Number(rawLen);
    if (!Number.isFinite(declared) || declared < 0) {
      throw httpError(400, 'Invalid Content-Length');
    }
    if (declared > maxBytes) {
      throw httpError(413, 'Request too large');
    }
  }

  const chunks = [];
  let size = 0;
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    try {
      req.destroy(httpError(408, 'Request body read timeout'));
    } catch {}
  }, timeoutMs);

  try {
    for await (const chunk of req) {
      size += chunk.length;
      if (size > maxBytes) {
        req.destroy();
        throw httpError(413, 'Request too large');
      }
      chunks.push(chunk);
    }
  } catch (err) {
    if (timedOut) throw httpError(408, 'Request body read timeout');
    if (err?.status) throw err;
    throw httpError(400, 'Failed to read request body');
  } finally {
    clearTimeout(timer);
  }

  const raw = Buffer.concat(chunks).toString('utf8');
  if (!raw.trim()) {
    if (allowEmpty) return {};
    throw httpError(400, 'Request body required');
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw httpError(400, 'Invalid JSON');
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw httpError(400, 'Expected JSON object');
  }
  return sanitizeJsonObject(parsed);
}

export function assertAllowedKeys(body, allowedKeys) {
  const allowed = allowedKeys instanceof Set ? allowedKeys : new Set(allowedKeys);
  for (const key of Object.keys(body)) {
    if (!allowed.has(key)) {
      throw httpError(400, `Unexpected parameter: ${key}`);
    }
  }
}

export function safeText(body, key, max = 500, required = false) {
  const v = body[key];
  if (v === undefined && !required) return '';
  if (typeof v !== 'string' || v.length > max || (required && !v.trim())) {
    throw httpError(400, `Invalid ${key}`);
  }
  return v.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '').trim();
}

/**
 * Exact secret validator for passwords & tokens:
 * NEVER trims leading/trailing whitespace and NEVER strips or alters characters.
 */
export function exactSecret(body, key, { min = 1, max = 128 } = {}) {
  const v = body[key];
  if (typeof v !== 'string' || v.includes('\0') || v.length < min || v.length > max) {
    throw httpError(400, `Invalid ${key}`);
  }
  return v;
}

export function boundedNumber(body, key, min, max, { integer = false, required = false } = {}) {
  const v = body[key];
  if (v === undefined || v === null || v === '') {
    if (required) throw httpError(400, `Invalid ${key}`);
    return null;
  }
  if (typeof v !== 'number' || !Number.isFinite(v) || v < min || v > max) {
    throw httpError(400, `Invalid ${key}`);
  }
  if (integer && !Number.isInteger(v)) {
    throw httpError(400, `Invalid ${key}`);
  }
  return v;
}

export function strictBoolean(body, key, { required = false, defaultValue = undefined } = {}) {
  const v = body[key];
  if (v === undefined) {
    if (required) throw httpError(400, `${key} must be boolean`);
    return defaultValue;
  }
  if (typeof v !== 'boolean') {
    throw httpError(400, `${key} must be boolean`);
  }
  return v;
}

export function strictEnum(body, key, allowedValues, { required = false, defaultValue = undefined } = {}) {
  const allowed = allowedValues instanceof Set ? allowedValues : new Set(allowedValues);
  const v = body[key];
  if (v === undefined) {
    if (required) throw httpError(400, `Invalid ${key}`);
    return defaultValue;
  }
  if (typeof v !== 'string' || !allowed.has(v)) {
    throw httpError(400, `Invalid ${key}`);
  }
  return v;
}
