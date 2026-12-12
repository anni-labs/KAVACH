/**
 * Cryptographic Primitives, External Key Management, AEAD Field Encryption,
 * Digest Storage & Strengthened Scrypt Password Hashing for KAVACH v4.0.
 */

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
  scrypt as scryptCb,
  timingSafeEqual
} from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCb);

export const SCRYPT_PARAMS = Object.freeze({
  N: 32768,
  r: 8,
  p: 1,
  keylen: 64,
  maxmem: 64 * 1024 * 1024
});

const COMMON_WEAK_PASSWORDS = new Set([
  'password',
  'password1',
  'password123',
  '12345678',
  '123456789',
  '1234567890',
  'qwerty123',
  'qwertyuiop',
  'admin123',
  'administrator',
  'welcome1',
  'welcome123',
  'letmein123',
  'kavach123',
  'iloveyou',
  '00000000',
  '11111111'
]);

export function sha256Hex(input) {
  return createHash('sha256').update(input).digest('hex');
}

export function hmacHex(key, input) {
  return createHmac('sha256', key).update(input).digest('hex');
}

export function constantTimeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  if (a.length === 0 || a.length !== b.length || a.length % 2 !== 0) return false;
  if (!/^[0-9a-f]+$/i.test(a) || !/^[0-9a-f]+$/i.test(b)) return false;
  const bufA = Buffer.from(a, 'hex');
  const bufB = Buffer.from(b, 'hex');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function constantTimeEqualUtf8(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

export function isWeakPassword(password, username = '') {
  if (typeof password !== 'string') return true;
  const trimmedLower = password.trim().toLowerCase();
  if (COMMON_WEAK_PASSWORDS.has(trimmedLower)) return true;
  if (username && trimmedLower === String(username).trim().toLowerCase()) return true;
  if (/^(.)\1+$/.test(password)) return true;
  return false;
}

export async function hashPassword(password) {
  if (typeof password !== 'string') throw new TypeError('Password must be a string');
  const salt = randomBytes(16).toString('hex');
  const derived = await scrypt(
    Buffer.from(password, 'utf8'),
    salt,
    SCRYPT_PARAMS.keylen,
    { N: SCRYPT_PARAMS.N, r: SCRYPT_PARAMS.r, p: SCRYPT_PARAMS.p, maxmem: SCRYPT_PARAMS.maxmem }
  );
  return `scrypt$N=${SCRYPT_PARAMS.N},r=${SCRYPT_PARAMS.r},p=${SCRYPT_PARAMS.p}$${salt}$${Buffer.from(derived).toString('hex')}`;
}

export function needsPasswordRehash(storedHash) {
  const parts = String(storedHash || '').split('$');
  if (parts.length === 3 && parts[0] === 'scrypt') return true;
  if (parts.length !== 4 || parts[0] !== 'scrypt') return true;
  const m = parts[1].match(/^N=(\d+),r=(\d+),p=(\d+)$/);
  if (!m) return true;
  return Number(m[1]) < SCRYPT_PARAMS.N || Number(m[2]) < SCRYPT_PARAMS.r || Number(m[3]) < SCRYPT_PARAMS.p;
}

export async function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  let opts = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
  let salt = '';
  let hexKey = '';

  if (parts.length === 3 && parts[0] === 'scrypt') {
    [, salt, hexKey] = parts;
  } else if (parts.length === 4 && parts[0] === 'scrypt') {
    const match = parts[1].match(/^N=(\d+),r=(\d+),p=(\d+)$/);
    if (!match) return false;
    const N = Number(match[1]);
    const r = Number(match[2]);
    const p = Number(match[3]);
    if (
      !Number.isInteger(N) ||
      N < 16384 ||
      N > 131072 ||
      (N & (N - 1)) !== 0 ||
      !Number.isInteger(r) ||
      r < 1 ||
      r > 16 ||
      !Number.isInteger(p) ||
      p < 1 ||
      p > 8
    ) {
      return false;
    }
    opts = { N, r, p, maxmem: 128 * 1024 * 1024 };
    salt = parts[2];
    hexKey = parts[3];
  } else {
    return false;
  }

  if (!salt || !/^[0-9a-f]{16,128}$/i.test(salt) || !/^[0-9a-f]{64,256}$/i.test(hexKey)) {
    return false;
  }

  const expectedBuf = Buffer.from(hexKey, 'hex');
  const actualBuf = Buffer.from(await scrypt(Buffer.from(password, 'utf8'), salt, expectedBuf.length, opts));
  if (expectedBuf.length !== actualBuf.length) return false;
  return timingSafeEqual(expectedBuf, actualBuf);
}

// Precomputed valid dummy scrypt hash (random password) for constant-time missing-user login checks
let dummyHashPromise = null;
export async function dummyVerifyPassword(password) {
  if (!dummyHashPromise) {
    dummyHashPromise = hashPassword(randomBytes(24).toString('hex'));
  }
  const dummyHash = await dummyHashPromise;
  await verifyPassword(typeof password === 'string' ? password : '', dummyHash);
}

export function parseEncryptionKey(rawKey) {
  if (Buffer.isBuffer(rawKey)) {
    if (rawKey.length !== 32) {
      throw new Error('Encryption key buffer must be exactly 32 bytes (256 bits).');
    }
    validateKeyEntropy(rawKey);
    return Buffer.from(rawKey);
  }
  if (typeof rawKey !== 'string' || !rawKey.trim()) {
    throw new Error('Encryption key must be a non-empty 32-byte hex or base64 string.');
  }
  const trimmed = rawKey.trim();
  let buf;
  if (/^[0-9a-f]{64}$/i.test(trimmed)) {
    buf = Buffer.from(trimmed, 'hex');
  } else {
    const b64 = trimmed.startsWith('base64:') ? trimmed.slice(7) : trimmed;
    buf = Buffer.from(b64, 'base64');
  }
  if (buf.length !== 32) {
    throw new Error('KAVACH_ENCRYPTION_KEY must decode to exactly 32 bytes (64 hex chars or 44-char base64).');
  }
  validateKeyEntropy(buf);
  return buf;
}

function validateKeyEntropy(buf) {
  if (buf.every((b) => b === 0)) {
    throw new Error('Encryption key cannot be all zeros.');
  }
  if (new Set(buf).size < 8) {
    throw new Error('Encryption key entropy is too low.');
  }
}

function deriveSubkeys(masterKey) {
  const kid = sha256Hex(masterKey).slice(0, 8);
  const salt = Buffer.from('kavach-shield-v4-hkdf-salt', 'utf8');
  return {
    kid,
    fieldKey: Buffer.from(hkdfSync('sha256', masterKey, salt, Buffer.from('db-field-encryption', 'utf8'), 32)),
    blindIndexKey: Buffer.from(hkdfSync('sha256', masterKey, salt, Buffer.from('blind-index-hmac', 'utf8'), 32)),
    csrfKey: Buffer.from(hkdfSync('sha256', masterKey, salt, Buffer.from('csrf-synchronizer', 'utf8'), 32)),
    auditKey: Buffer.from(hkdfSync('sha256', masterKey, salt, Buffer.from('audit-pseudonym', 'utf8'), 32)),
    guardianKey: Buffer.from(hkdfSync('sha256', masterKey, salt, Buffer.from('guardian-session-proof', 'utf8'), 32))
  };
}

export function createKeyRing({
  dbPath = '',
  encryptionKey = undefined,
  previousEncryptionKeys = undefined,
  allowEphemeralKey = false,
  isProduction = process.env.NODE_ENV === 'production'
} = {}) {
  const rawPrimary = encryptionKey !== undefined ? encryptionKey : process.env.KAVACH_ENCRYPTION_KEY;
  let primaryMaster;

  if (rawPrimary !== undefined && rawPrimary !== null && String(rawPrimary).trim() !== '') {
    primaryMaster = parseEncryptionKey(rawPrimary);
  } else if (isProduction) {
    throw new Error(
      'KAVACH_ENCRYPTION_KEY is required when NODE_ENV=production. Provide a 32-byte hex (64 chars) or base64 key.'
    );
  } else if (
    dbPath &&
    dbPath !== ':memory:' &&
    !allowEphemeralKey &&
    process.env.KAVACH_ALLOW_EPHEMERAL_KEY !== 'true'
  ) {
    throw new Error(
      `KAVACH_ENCRYPTION_KEY is required for persistent SQLite storage (${dbPath}). ` +
        `Generate one with: node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
    );
  } else {
    primaryMaster = randomBytes(32);
  }

  const primary = deriveSubkeys(primaryMaster);
  const keyMap = new Map([[primary.kid, primary]]);

  const rawPrev =
    previousEncryptionKeys !== undefined
      ? previousEncryptionKeys
      : process.env.KAVACH_ENCRYPTION_PREVIOUS_KEYS;

  const prevList = Array.isArray(rawPrev)
    ? rawPrev
    : typeof rawPrev === 'string' && rawPrev.trim()
    ? rawPrev.split(',').map((s) => s.trim()).filter(Boolean)
    : [];

  for (const prevRaw of prevList) {
    const parsed = parseEncryptionKey(prevRaw);
    const derived = deriveSubkeys(parsed);
    if (!keyMap.has(derived.kid)) {
      keyMap.set(derived.kid, derived);
    }
  }

  function isEncrypted(value) {
    return typeof value === 'string' && /^enc:[0-9a-f]{8}:v1:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]*$/.test(value);
  }

  function needsReencryption(value) {
    if (typeof value !== 'string' || !value.startsWith('enc:')) return true;
    const parts = value.split(':');
    return parts.length !== 6 || parts[1] !== primary.kid;
  }

  function encryptField(plaintext, aadContext = '') {
    const text = String(plaintext ?? '');
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', primary.fieldKey, iv);
    if (aadContext) {
      cipher.setAAD(Buffer.from(aadContext, 'utf8'));
    }
    const encrypted = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `enc:${primary.kid}:v1:${iv.toString('base64url')}:${tag.toString('base64url')}:${encrypted.toString('base64url')}`;
  }

  function decryptField(stored, aadContext = '', { allowPlaintextFallback = false } = {}) {
    if (stored === null || stored === undefined) return '';
    const str = String(stored);
    if (!str.startsWith('enc:')) {
      if (allowPlaintextFallback) return str;
      throw new Error('Refusing unencrypted database field where encrypted ciphertext is required');
    }
    const parts = str.split(':');
    if (parts.length !== 6 || parts[0] !== 'enc' || parts[2] !== 'v1') {
      throw new Error('Malformed encrypted field envelope');
    }
    const [, kid, , ivB64, tagB64, ctB64] = parts;
    const keyEntry = keyMap.get(kid);
    if (!keyEntry) {
      throw new Error(`Unknown encryption key ID "${kid}" for decryption`);
    }
    const iv = Buffer.from(ivB64, 'base64url');
    const tag = Buffer.from(tagB64, 'base64url');
    const ct = Buffer.from(ctB64, 'base64url');
    if (iv.length !== 12 || tag.length !== 16) {
      throw new Error('Invalid AES-GCM IV or authentication tag length');
    }
    const decipher = createDecipheriv('aes-256-gcm', keyEntry.fieldKey, iv);
    if (aadContext) {
      decipher.setAAD(Buffer.from(aadContext, 'utf8'));
    }
    decipher.setAuthTag(tag);
    const out = Buffer.concat([decipher.update(ct), decipher.final()]);
    return out.toString('utf8');
  }

  function blindIndex(value) {
    return hmacHex(primary.blindIndexKey, String(value ?? ''));
  }

  function deriveCsrfToken(rawSid) {
    return hmacHex(primary.csrfKey, String(rawSid || ''));
  }

  function verifyCsrfToken(rawSid, suppliedToken) {
    if (!rawSid || typeof suppliedToken !== 'string') return false;
    const expected = deriveCsrfToken(rawSid);
    return constantTimeEqualHex(expected, suppliedToken.trim());
  }

  function pseudonymize(value) {
    return hmacHex(primary.auditKey, String(value ?? '')).slice(0, 16);
  }

  function deriveGuardianSessionProof(sessionId, guardianUserId, protectedUserId, linkCreatedAt) {
    return hmacHex(
      primary.guardianKey,
      `${sessionId}:${guardianUserId}:${protectedUserId}:${Number(linkCreatedAt || 0)}`
    );
  }

  function verifyGuardianSessionProof(supplied, sessionId, guardianUserId, protectedUserId, linkCreatedAt) {
    if (typeof supplied !== 'string' || !supplied) return false;
    const expected = deriveGuardianSessionProof(sessionId, guardianUserId, protectedUserId, linkCreatedAt);
    return constantTimeEqualHex(expected, supplied.trim());
  }

  return {
    primaryKid: primary.kid,
    isEncrypted,
    needsReencryption,
    encryptField,
    decryptField,
    blindIndex,
    deriveCsrfToken,
    verifyCsrfToken,
    pseudonymize,
    deriveGuardianSessionProof,
    verifyGuardianSessionProof
  };
}

export function generateHighEntropyCode(bytes = 6) {
  return randomBytes(bytes).toString('hex').toUpperCase();
}

// --- RFC 6238 TOTP & Recovery Codes (Zero External Dependencies) ---
const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0;
  let value = 0;
  const bytes = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx < 0) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(bytes);
}

export function generateTotpSecret(bytes = 20) {
  return base32Encode(randomBytes(bytes));
}

export function buildOtpAuthUri({ secret, username, issuer = 'KAVACH' }) {
  const label = encodeURIComponent(`${issuer}:${username}`);
  return `otpauth://totp/${label}?secret=${encodeURIComponent(secret)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
}

export function generateTotpCode(secretBase32, timestampMs = Date.now(), stepSec = 30) {
  const key = base32Decode(secretBase32);
  const counter = Math.floor(timestampMs / 1000 / stepSec);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac('sha1', key).update(msg).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const bin =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return { code: String(bin % 1000000).padStart(6, '0'), step: counter };
}

export function verifyTotpCode(secretBase32, suppliedCode, { nowMs = Date.now(), lastUsedStep = -1, windowSteps = 1 } = {}) {
  const clean = String(suppliedCode || '').trim();
  if (!/^\d{6}$/.test(clean)) return { valid: false, step: -1 };
  const stepSec = 30;
  const currentStep = Math.floor(nowMs / 1000 / stepSec);
  for (let delta = -windowSteps; delta <= windowSteps; delta++) {
    const candidateStep = currentStep + delta;
    if (candidateStep <= Number(lastUsedStep)) continue; // Replay protection
    const { code } = generateTotpCode(secretBase32, candidateStep * stepSec * 1000, stepSec);
    if (constantTimeEqualUtf8(code, clean)) {
      return { valid: true, step: candidateStep };
    }
  }
  return { valid: false, step: -1 };
}

export function generateRecoveryCodes(count = 8) {
  const codes = [];
  for (let i = 0; i < count; i++) {
    const hex = randomBytes(6).toString('hex').toUpperCase();
    codes.push(`${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}`);
  }
  return codes;
}
