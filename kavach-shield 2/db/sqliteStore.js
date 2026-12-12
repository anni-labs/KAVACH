/**
 * SQLite Persistence Layer using Node's built-in `node:sqlite` (Node >= 22.5)
 * with full relational schema, user authentication (`scrypt` + `timingSafeEqual`),
 * session expiration/rotation/invalidation, cross-account Family Guardian pairing,
 * moderated radar reports, capped redacted user history (max 20), and in-memory fallback.
 * Never exposes internal session IDs, user IDs, or password hashes to API responses.
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID, randomBytes, scrypt as scryptCb, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { redactSensitiveData } from './privacy.js';

const scrypt = promisify(scryptCb);
const DEFAULT_SESSION_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
const MAX_HISTORY_RECORDS = 20;

export async function hashPassword(password) {
  const salt = randomBytes(16).toString('hex');
  const derived = await scrypt(String(password), salt, 64);
  return `scrypt$${salt}$${Buffer.from(derived).toString('hex')}`;
}

export async function verifyPassword(password, storedHash) {
  const parts = String(storedHash || '').split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, hexKey] = parts;
  if (!salt || !hexKey) return false;
  const expectedBuf = Buffer.from(hexKey, 'hex');
  const actualBuf = Buffer.from(await scrypt(String(password), salt, 64));
  if (expectedBuf.length !== actualBuf.length) return false;
  return timingSafeEqual(expectedBuf, actualBuf);
}

export async function createStore({ dbPath, seedRadar = [], sessionTtlMs = DEFAULT_SESSION_TTL_MS } = {}) {
  let DatabaseSync = null;
  try {
    const mod = await import('node:sqlite');
    DatabaseSync = mod.DatabaseSync;
  } catch {
    DatabaseSync = null;
  }

  if (!DatabaseSync) {
    return createMemoryFallbackStore({ seedRadar, sessionTtlMs });
  }

  if (dbPath && dbPath !== ':memory:') {
    await fs.mkdir(path.dirname(dbPath), { recursive: true });
  }

  const db = new DatabaseSync(dbPath || ':memory:');
  db.exec(`
    PRAGMA busy_timeout = 5000;
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      display_name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS sessions (
      sid TEXT PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
      consent_external_ai INTEGER NOT NULL DEFAULT 0,
      consent_safe_browsing INTEGER NOT NULL DEFAULT 0,
      save_history INTEGER NOT NULL DEFAULT 0,
      preferred_lang TEXT NOT NULL DEFAULT 'en',
      gym_score INTEGER NOT NULL DEFAULT 500,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS guardian_pairings (
      owner_key TEXT PRIMARY KEY,
      user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
      pair_code TEXT NOT NULL,
      pair_expires_at INTEGER NOT NULL DEFAULT 0,
      protected_name TEXT NOT NULL DEFAULT 'Meera Sharma (Demo)',
      guardian_name TEXT NOT NULL DEFAULT 'Aarav Sharma (Demo)',
      paired INTEGER NOT NULL DEFAULT 0,
      consent_accepted INTEGER NOT NULL DEFAULT 0,
      alert_threshold INTEGER NOT NULL DEFAULT 75,
      payment_freeze_active INTEGER NOT NULL DEFAULT 0,
      guardian_token TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS guardian_links (
      guardian_user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
      protected_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      guardian_name TEXT NOT NULL,
      guardian_token TEXT NOT NULL,
      consent_accepted INTEGER NOT NULL DEFAULT 1,
      revoked INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS guardian_alerts (
      id TEXT PRIMARY KEY,
      owner_key TEXT NOT NULL,
      source TEXT NOT NULL,
      risk_score REAL NOT NULL,
      verdict TEXT NOT NULL,
      target TEXT NOT NULL,
      reason TEXT NOT NULL,
      action_taken TEXT NOT NULL,
      timestamp TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS radar_reports (
      id TEXT PRIMARY KEY,
      owner_key TEXT NOT NULL,
      type TEXT NOT NULL,
      identifier TEXT NOT NULL,
      claimed_entity TEXT NOT NULL,
      actual_payee TEXT NOT NULL,
      category TEXT NOT NULL,
      risk_score INTEGER NOT NULL,
      reports_24h INTEGER NOT NULL DEFAULT 1,
      total_reports INTEGER NOT NULL DEFAULT 1,
      city TEXT NOT NULL,
      summary TEXT NOT NULL,
      last_reported TEXT NOT NULL,
      status TEXT NOT NULL,
      moderation_status TEXT NOT NULL DEFAULT 'unverified',
      is_demo INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS scan_history (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      scan_type TEXT NOT NULL,
      target_redacted TEXT NOT NULL,
      summary_redacted TEXT NOT NULL,
      verdict TEXT NOT NULL,
      risk_score REAL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS gym_completed (
      owner_key TEXT NOT NULL,
      scenario_id TEXT NOT NULL,
      completed_at INTEGER NOT NULL,
      PRIMARY KEY (owner_key, scenario_id)
    );
  `);

  const normalizeSeed = seedRadar.map((r) => ({
    ...r,
    demo: true,
    status: r.status || 'Illustrative demo record',
    moderationStatus: 'demo'
  }));

  function ownerKeyFor(sessionRow) {
    return sessionRow.user_id ? `user:${sessionRow.user_id}` : `guest:${sessionRow.sid}`;
  }

  function pruneExpiredSessions() {
    const now = Date.now();
    const expired = db.prepare('SELECT sid, user_id FROM sessions WHERE expires_at <= ? OR revoked = 1').all(now);
    for (const s of expired) {
      if (!s.user_id) {
        deleteGuestData(`guest:${s.sid}`);
      }
      db.prepare('DELETE FROM sessions WHERE sid = ?').run(s.sid);
    }
  }

  function deleteGuestData(guestOwnerKey) {
    db.prepare('DELETE FROM guardian_alerts WHERE owner_key = ?').run(guestOwnerKey);
    db.prepare('DELETE FROM guardian_pairings WHERE owner_key = ?').run(guestOwnerKey);
    db.prepare('DELETE FROM radar_reports WHERE owner_key = ?').run(guestOwnerKey);
    db.prepare('DELETE FROM gym_completed WHERE owner_key = ?').run(guestOwnerKey);
  }

  function ensureOwnerPairing(ownerKey, userId = null, protectedName = null) {
    const existing = db.prepare('SELECT * FROM guardian_pairings WHERE owner_key = ?').get(ownerKey);
    if (existing) return existing;
    const now = Date.now();
    db.prepare(
      'INSERT INTO guardian_pairings (owner_key, user_id, pair_code, pair_expires_at, protected_name, guardian_token) VALUES (?, ?, ?, ?, ?, ?)'
    ).run(
      ownerKey,
      userId,
      randomBytes(4).toString('hex').toUpperCase(),
      now + 10 * 60 * 1000,
      protectedName || 'Meera Sharma (Demo)',
      randomBytes(16).toString('hex')
    );
    return db.prepare('SELECT * FROM guardian_pairings WHERE owner_key = ?').get(ownerKey);
  }

  function formatSessionView(row, userRow = null) {
    const oKey = ownerKeyFor(row);
    ensureOwnerPairing(oKey, row.user_id || null, userRow?.display_name || null);
    return {
      sid: row.sid,
      ownerKey: oKey,
      userId: row.user_id || null,
      user: userRow
        ? { username: userRow.username, displayName: userRow.display_name }
        : null,
      isAuthenticated: Boolean(row.user_id && userRow),
      consentExternalAi: Boolean(row.consent_external_ai),
      consentSafeBrowsing: Boolean(row.consent_safe_browsing),
      saveHistory: Boolean(row.user_id && row.save_history),
      preferredLang: row.preferred_lang,
      gymScore: row.gym_score,
      expiresAt: row.expires_at
    };
  }

  function getSessionIfValid(sid, { ttlOverrideMs = null } = {}) {
    pruneExpiredSessions();
    if (!sid) return null;
    const row = db.prepare('SELECT * FROM sessions WHERE sid = ? AND revoked = 0').get(sid);
    if (!row || Date.now() >= row.expires_at) {
      if (row) db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
      return null;
    }
    const nextUpdate = Date.now();
    const effectiveTtl = ttlOverrideMs || sessionTtlMs;
    const nextExpiry = row.expires_at > nextUpdate ? Math.min(row.expires_at, nextUpdate + effectiveTtl) : nextUpdate + effectiveTtl;
    db.prepare('UPDATE sessions SET updated_at = ?, expires_at = ? WHERE sid = ?').run(nextUpdate, nextExpiry, sid);
    row.updated_at = nextUpdate;
    row.expires_at = nextExpiry;

    const userRow = row.user_id ? db.prepare('SELECT id, username, display_name FROM users WHERE id = ?').get(row.user_id) : null;
    if (row.user_id && !userRow) {
      db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
      return null;
    }
    return formatSessionView(row, userRow);
  }

  function createSession({ userId = null, ttlMs = sessionTtlMs } = {}) {
    pruneExpiredSessions();
    const sid = randomBytes(32).toString('hex');
    const now = Date.now();
    const expiresAt = now + Math.max(50, Number(ttlMs) || sessionTtlMs);
    db.prepare(
      'INSERT INTO sessions (sid, user_id, consent_external_ai, consent_safe_browsing, save_history, preferred_lang, gym_score, created_at, updated_at, expires_at, revoked) VALUES (?, ?, 0, 0, 0, ?, 500, ?, ?, ?, 0)'
    ).run(sid, userId || null, 'en', now, now, expiresAt);
    const row = db.prepare('SELECT * FROM sessions WHERE sid = ?').get(sid);
    const userRow = userId ? db.prepare('SELECT id, username, display_name FROM users WHERE id = ?').get(userId) : null;
    return formatSessionView(row, userRow);
  }

  function rotateSession(oldSid, { userId = null, preservePrefs = false, ttlMs = sessionTtlMs } = {}) {
    const prev = oldSid ? db.prepare('SELECT * FROM sessions WHERE sid = ?').get(oldSid) : null;
    if (oldSid) {
      if (prev && !prev.user_id && !preservePrefs) {
        deleteGuestData(`guest:${oldSid}`);
      }
      db.prepare('UPDATE sessions SET revoked = 1 WHERE sid = ?').run(oldSid);
      db.prepare('DELETE FROM sessions WHERE sid = ?').run(oldSid);
    }
    const created = createSession({ userId, ttlMs });
    if (preservePrefs && prev) {
      db.prepare(
        'UPDATE sessions SET consent_external_ai = ?, consent_safe_browsing = ?, save_history = ? WHERE sid = ?'
      ).run(
        prev.consent_external_ai,
        prev.consent_safe_browsing,
        userId ? prev.save_history : 0,
        created.sid
      );
      return getSessionIfValid(created.sid);
    }
    return created;
  }

  function invalidateSession(sid) {
    if (!sid) return;
    const prev = db.prepare('SELECT user_id FROM sessions WHERE sid = ?').get(sid);
    if (prev && !prev.user_id) deleteGuestData(`guest:${sid}`);
    db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
  }

  // --- Auth Operations ---
  async function registerUser({ username, displayName, password }) {
    const normUser = String(username || '').trim().toLowerCase();
    if (!/^[a-z0-9._-]{3,32}$/.test(normUser)) {
      return { error: 'Username must be 3-32 characters (letters, digits, ., _, -).' };
    }
    if (String(password || '').length < 8 || String(password).length > 128) {
      return { error: 'Password must be 8-128 characters.' };
    }
    const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(normUser);
    if (existing) return { error: 'Username already registered.' };

    const id = randomUUID();
    const cleanDisplay = String(displayName || normUser).trim().slice(0, 60) || normUser;
    const passwordHash = await hashPassword(password);
    db.prepare('INSERT INTO users (id, username, display_name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)').run(
      id,
      normUser,
      cleanDisplay,
      passwordHash,
      Date.now()
    );
    ensureOwnerPairing(`user:${id}`, id, cleanDisplay);
    return { user: { id, username: normUser, displayName: cleanDisplay } };
  }

  async function authenticateUser({ username, password }) {
    const normUser = String(username || '').trim().toLowerCase();
    const userRow = db.prepare('SELECT * FROM users WHERE username = ?').get(normUser);
    if (!userRow) return { error: 'Invalid username or password.' };
    const ok = await verifyPassword(password, userRow.password_hash);
    if (!ok) return { error: 'Invalid username or password.' };
    ensureOwnerPairing(`user:${userRow.id}`, userRow.id, userRow.display_name);
    return { user: { id: userRow.id, username: userRow.username, displayName: userRow.display_name } };
  }

  async function deleteUserAccount({ userId, password }) {
    const userRow = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    if (!userRow) return { error: 'Account not found.' };
    const ok = await verifyPassword(password, userRow.password_hash);
    if (!ok) return { error: 'Incorrect password confirmation.' };

    const ownerKey = `user:${userId}`;
    db.prepare('DELETE FROM guardian_alerts WHERE owner_key = ?').run(ownerKey);
    db.prepare('DELETE FROM radar_reports WHERE owner_key = ?').run(ownerKey);
    db.prepare('DELETE FROM gym_completed WHERE owner_key = ?').run(ownerKey);
    db.prepare('DELETE FROM guardian_pairings WHERE owner_key = ? OR user_id = ?').run(ownerKey, userId);
    db.prepare('DELETE FROM guardian_links WHERE protected_user_id = ? OR guardian_user_id = ?').run(userId, userId);
    db.prepare('DELETE FROM scan_history WHERE user_id = ?').run(userId);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
    db.prepare('DELETE FROM users WHERE id = ?').run(userId);
    return { deleted: true };
  }

  function resetSessionData(sess) {
    const oKey = sess.ownerKey;
    db.prepare('DELETE FROM guardian_alerts WHERE owner_key = ?').run(oKey);
    db.prepare('DELETE FROM radar_reports WHERE owner_key = ?').run(oKey);
    db.prepare('DELETE FROM gym_completed WHERE owner_key = ?').run(oKey);
    if (sess.userId) {
      db.prepare('DELETE FROM scan_history WHERE user_id = ?').run(sess.userId);
      db.prepare('DELETE FROM guardian_links WHERE protected_user_id = ? OR guardian_user_id = ?').run(sess.userId, sess.userId);
    }
    db.prepare(
      'UPDATE guardian_pairings SET paired = 0, consent_accepted = 0, payment_freeze_active = 0, alert_threshold = 75, pair_expires_at = ?, pair_code = ?, guardian_token = ? WHERE owner_key = ?'
    ).run(Date.now() + 10 * 60 * 1000, randomBytes(4).toString('hex').toUpperCase(), randomBytes(16).toString('hex'), oKey);
    db.prepare(
      'UPDATE sessions SET consent_external_ai = 0, consent_safe_browsing = 0, save_history = 0, gym_score = 500 WHERE sid = ?'
    ).run(sess.sid);
  }

  function updatePrivacy(sess, { consentExternalAi, consentSafeBrowsing, saveHistory }) {
    const cur = db.prepare('SELECT * FROM sessions WHERE sid = ?').get(sess.sid);
    const nextAi = typeof consentExternalAi === 'boolean' ? (consentExternalAi ? 1 : 0) : cur.consent_external_ai;
    const nextSb = typeof consentSafeBrowsing === 'boolean' ? (consentSafeBrowsing ? 1 : 0) : cur.consent_safe_browsing;
    const nextHist = sess.isAuthenticated && typeof saveHistory === 'boolean' ? (saveHistory ? 1 : 0) : cur.save_history;
    db.prepare('UPDATE sessions SET consent_external_ai = ?, consent_safe_browsing = ?, save_history = ? WHERE sid = ?').run(
      nextAi,
      nextSb,
      nextHist,
      sess.sid
    );
    return getSessionIfValid(sess.sid);
  }

  // --- Radar ---
  function getRadarRecords(sess, { q = '', type = 'all' } = {}) {
    const localRows = db
      .prepare("SELECT * FROM radar_reports WHERE owner_key = ? AND moderation_status != 'hidden' ORDER BY last_reported DESC")
      .all(sess.ownerKey)
      .map((r) => ({
        id: r.id,
        type: r.type,
        identifier: r.identifier,
        claimedEntity: r.claimed_entity,
        actualPayee: r.actual_payee,
        category: r.category,
        riskScore: r.risk_score,
        reports24h: r.reports_24h,
        totalReports: r.total_reports,
        city: r.city,
        summary: r.summary,
        lastReported: r.last_reported,
        status: r.status,
        moderationStatus: r.moderation_status,
        demo: Boolean(r.is_demo)
      }));

    const query = String(q || '').toLowerCase();
    return [...localRows, ...normalizeSeed].filter(
      (r) =>
        (type === 'all' || r.type === type) &&
        [r.identifier, r.claimedEntity, r.category, r.summary, r.city].some((v) =>
          String(v || '').toLowerCase().includes(query)
        )
    );
  }

  function addRadarReport(sess, { type, identifier, claimedEntity, city, summary }) {
    const existingLocal = db
      .prepare('SELECT id FROM radar_reports WHERE owner_key = ? AND type = ? AND lower(identifier) = lower(?)')
      .get(sess.ownerKey, type, identifier);
    const existingDemo = normalizeSeed.some(
      (r) => r.type === type && String(r.identifier || '').toLowerCase() === identifier.toLowerCase()
    );
    if (existingLocal || existingDemo) return { conflict: true };
    const count = db.prepare('SELECT COUNT(*) AS cnt FROM radar_reports WHERE owner_key = ?').get(sess.ownerKey).cnt;
    if (count >= 100) return { limitReached: true };

    const record = {
      id: randomUUID(),
      type,
      identifier,
      claimedEntity: redactSensitiveData(claimedEntity || 'Unknown'),
      actualPayee: 'Unverified reporter entry',
      category: 'Unverified local report',
      riskScore: 40,
      reports24h: 1,
      totalReports: 1,
      city: city || 'Not provided',
      summary: redactSensitiveData(summary),
      lastReported: new Date().toISOString(),
      status: 'Unverified local report',
      moderationStatus: 'unverified',
      demo: false
    };

    db.prepare(
      `INSERT INTO radar_reports
      (id, owner_key, type, identifier, claimed_entity, actual_payee, category, risk_score, reports_24h, total_reports, city, summary, last_reported, status, moderation_status, is_demo)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`
    ).run(
      record.id,
      sess.ownerKey,
      record.type,
      record.identifier,
      record.claimedEntity,
      record.actualPayee,
      record.category,
      record.riskScore,
      record.reports24h,
      record.totalReports,
      record.city,
      record.summary,
      record.lastReported,
      record.status,
      record.moderationStatus
    );
    return { record };
  }

  function moderateRadarReport(sess, id, action) {
    const row = db.prepare('SELECT * FROM radar_reports WHERE id = ? AND owner_key = ?').get(id, sess.ownerKey);
    if (!row) return null;
    const nextMod = action === 'approve' ? 'reviewed' : action === 'hide' ? 'hidden' : 'flagged';
    const nextStatus =
      action === 'approve' ? 'Locally reviewed (not global proof)' : action === 'hide' ? 'Hidden by user' : 'Flagged for review';
    db.prepare('UPDATE radar_reports SET moderation_status = ?, status = ? WHERE id = ? AND owner_key = ?').run(
      nextMod,
      nextStatus,
      id,
      sess.ownerKey
    );
    return { id, moderationStatus: nextMod, status: nextStatus };
  }

  // --- Family Guardian (Authenticated Cross-Account Pairing + Guest Local Demo Only) ---
  function getActiveGuardianLink(userId) {
    if (!userId) return null;
    return db.prepare('SELECT * FROM guardian_links WHERE guardian_user_id = ? AND revoked = 0').get(userId) || null;
  }

  function resolveSseSidsForOwnerKey(ownerKey) {
    const sids = new Set();
    const ownerSessions = db.prepare('SELECT sid FROM sessions WHERE (CASE WHEN user_id IS NOT NULL THEN (\'user:\' || user_id) ELSE (\'guest:\' || sid) END) = ? AND revoked = 0').all(ownerKey);
    for (const r of ownerSessions) sids.add(r.sid);
    if (ownerKey.startsWith('user:')) {
      const uid = ownerKey.slice(5);
      const links = db.prepare('SELECT guardian_user_id FROM guardian_links WHERE protected_user_id = ? AND revoked = 0').all(uid);
      for (const l of links) {
        const gSessions = db.prepare('SELECT sid FROM sessions WHERE user_id = ? AND revoked = 0').all(l.guardian_user_id);
        for (const r of gSessions) sids.add(r.sid);
      }
    }
    return [...sids];
  }

  function resolveSseSidsForUsers(userIds = []) {
    const sids = new Set();
    for (const uid of userIds) {
      if (!uid) continue;
      const rows = db.prepare('SELECT sid FROM sessions WHERE user_id = ? AND revoked = 0').all(uid);
      for (const r of rows) sids.add(r.sid);
    }
    return [...sids];
  }

  function getGuardianState(sess) {
    const activeLink = sess.isAuthenticated ? getActiveGuardianLink(sess.userId) : null;
    const targetOwnerKey = activeLink ? `user:${activeLink.protected_user_id}` : sess.ownerKey;
    const pair = ensureOwnerPairing(targetOwnerKey, activeLink ? activeLink.protected_user_id : sess.userId, sess.user?.displayName);
    const activeGuardians = targetOwnerKey.startsWith('user:')
      ? db.prepare('SELECT guardian_name, created_at FROM guardian_links WHERE protected_user_id = ? AND revoked = 0').all(targetOwnerKey.slice(5))
      : [];

    const alerts = db
      .prepare('SELECT * FROM guardian_alerts WHERE owner_key = ? ORDER BY timestamp DESC LIMIT 15')
      .all(targetOwnerKey)
      .map((a) => ({
        id: a.id,
        timestamp: a.timestamp,
        source: a.source,
        riskScore: a.risk_score,
        verdict: a.verdict,
        target: redactSensitiveData(a.target),
        reason: redactSensitiveData(a.reason),
        actionTaken: a.action_taken
      }));

    const isRemoteGuardian = Boolean(activeLink && activeLink.protected_user_id !== sess.userId);
    const codeExpired = !pair.pair_expires_at || Date.now() > pair.pair_expires_at;

    return {
      role: isRemoteGuardian ? 'guardian' : 'protected',
      authenticated: sess.isAuthenticated,
      protectedUser: {
        name: pair.protected_name,
        preferredLang: 'hi',
        paymentFreezeActive: Boolean(pair.payment_freeze_active)
      },
      guardian: {
        name: activeLink ? activeLink.guardian_name : pair.guardian_name,
        channel:
          !sess.isAuthenticated
            ? 'Guest local demo only'
            : pair.paired || activeGuardians.length > 0
            ? 'Authenticated live SSE stream'
            : 'Ready to pair (Account signed in)',
        autoFreezeThreshold: pair.alert_threshold,
        paired: Boolean(pair.paired || activeGuardians.length > 0),
        consentAccepted: Boolean(activeLink ? activeLink.consent_accepted : pair.consent_accepted),
        pairCode: sess.isAuthenticated && !isRemoteGuardian ? pair.pair_code : null,
        pairExpiresAt: sess.isAuthenticated && !isRemoteGuardian ? pair.pair_expires_at : null,
        pairCodeExpired: sess.isAuthenticated && !isRemoteGuardian ? codeExpired : false,
        activeLinksCount: activeGuardians.length
      },
      alerts
    };
  }

  function createPairingCode(sess, protectedName, ttlMs = 10 * 60 * 1000) {
    if (!sess.isAuthenticated) return { error: 'Authentication required for Family Guardian pairing.' };
    ensureOwnerPairing(sess.ownerKey, sess.userId, protectedName || sess.user?.displayName);
    const code = randomBytes(4).toString('hex').toUpperCase();
    const expiresAt = Date.now() + Math.max(1, Number(ttlMs) || 600000);
    db.prepare(
      'UPDATE guardian_pairings SET pair_code = ?, pair_expires_at = ?, protected_name = COALESCE(?, protected_name) WHERE owner_key = ?'
    ).run(code, expiresAt, protectedName || null, sess.ownerKey);
    return { pairCode: code, expiresAt };
  }

  function joinPairing(sess, { pairCode, guardianName, consentAccepted }) {
    if (!sess.isAuthenticated) return { error: 'Authentication required to pair as a Family Guardian.' };
    if (!consentAccepted) return { error: 'Explicit guardian consent is required to link devices.' };
    const cleanCode = String(pairCode || '').trim().toUpperCase();
    if (!cleanCode) return { error: 'Pairing code is required.' };

    const targetPair = db.prepare('SELECT * FROM guardian_pairings WHERE upper(pair_code) = ? AND user_id IS NOT NULL').get(cleanCode);
    if (!targetPair) return { error: 'Invalid pairing code.' };
    if (!targetPair.pair_expires_at || Date.now() > targetPair.pair_expires_at) {
      return { error: 'Pairing invitation expired. Generate a new code on the Protected Device.' };
    }
    if (targetPair.user_id === sess.userId) {
      return { error: 'Sign in with a separate Guardian account to pair across devices.' };
    }

    const token = randomBytes(24).toString('hex');
    const cleanGuardian = guardianName || sess.user?.displayName || 'Family Guardian';

    db.prepare(
      `INSERT INTO guardian_links (guardian_user_id, protected_user_id, guardian_name, guardian_token, consent_accepted, revoked, created_at)
       VALUES (?, ?, ?, ?, 1, 0, ?)
       ON CONFLICT(guardian_user_id) DO UPDATE SET
         protected_user_id = excluded.protected_user_id,
         guardian_name = excluded.guardian_name,
         guardian_token = excluded.guardian_token,
         consent_accepted = 1,
         revoked = 0,
         created_at = excluded.created_at`
    ).run(sess.userId, targetPair.user_id, cleanGuardian, token, Date.now());

    // Single-use invitation code: rotate immediately
    db.prepare(
      'UPDATE guardian_pairings SET paired = 1, consent_accepted = 1, guardian_name = ?, guardian_token = ?, pair_code = ?, pair_expires_at = 0 WHERE owner_key = ?'
    ).run(cleanGuardian, token, randomBytes(4).toString('hex').toUpperCase(), targetPair.owner_key);

    return {
      paired: true,
      crossAccount: true,
      guardianToken: token,
      notifySids: resolveSseSidsForUsers([targetPair.user_id]),
      state: getGuardianState(sess)
    };
  }

  function revokePairing(sess) {
    if (!sess.isAuthenticated) return { error: 'Authentication required to revoke pairing.' };
    const activeLink = getActiveGuardianLink(sess.userId);
    const recipients = activeLink
      ? resolveSseSidsForUsers([activeLink.protected_user_id, sess.userId])
      : resolveSseSidsForOwnerKey(sess.ownerKey);

    if (activeLink) {
      db.prepare('UPDATE guardian_links SET revoked = 1 WHERE guardian_user_id = ?').run(sess.userId);
      const remaining = db
        .prepare('SELECT COUNT(*) AS cnt FROM guardian_links WHERE protected_user_id = ? AND revoked = 0')
        .get(activeLink.protected_user_id).cnt;
      if (remaining === 0) {
        db.prepare('UPDATE guardian_pairings SET paired = 0, guardian_token = ? WHERE owner_key = ?').run(
          randomBytes(16).toString('hex'),
          `user:${activeLink.protected_user_id}`
        );
      }
    } else {
      db.prepare('UPDATE guardian_links SET revoked = 1 WHERE protected_user_id = ?').run(sess.userId);
      db.prepare('UPDATE guardian_pairings SET paired = 0, pair_expires_at = 0, guardian_token = ? WHERE owner_key = ?').run(
        randomBytes(16).toString('hex'),
        sess.ownerKey
      );
    }
    return { revoked: true, recipients, state: getGuardianState(sess) };
  }

  function authorizeGuardianFreeze(sess, suppliedToken) {
    const activeLink = sess.isAuthenticated ? getActiveGuardianLink(sess.userId) : null;
    if (activeLink) {
      if (!suppliedToken || suppliedToken !== activeLink.guardian_token) {
        return { allowed: false, reason: 'Linked Guardian requires valid X-Guardian-Token authorization.' };
      }
      return { allowed: true, targetOwnerKey: `user:${activeLink.protected_user_id}` };
    }
    const pair = ensureOwnerPairing(sess.ownerKey, sess.userId);
    if (suppliedToken !== undefined && suppliedToken !== pair.guardian_token) {
      return { allowed: false, reason: 'Invalid guardian authentication token.' };
    }
    return { allowed: true, targetOwnerKey: sess.ownerKey };
  }

  function setGuardianThreshold(sess, threshold) {
    const activeLink = sess.isAuthenticated ? getActiveGuardianLink(sess.userId) : null;
    if (activeLink) return { forbidden: true };
    ensureOwnerPairing(sess.ownerKey, sess.userId);
    db.prepare('UPDATE guardian_pairings SET alert_threshold = ? WHERE owner_key = ?').run(threshold, sess.ownerKey);
    return { state: getGuardianState(sess) };
  }

  function setGuardianFreeze(sess, active, suppliedToken) {
    const authz = authorizeGuardianFreeze(sess, suppliedToken);
    if (!authz.allowed) return { forbidden: true, error: authz.reason };
    db.prepare('UPDATE guardian_pairings SET payment_freeze_active = ? WHERE owner_key = ?').run(
      active ? 1 : 0,
      authz.targetOwnerKey
    );
    return {
      recipients: resolveSseSidsForOwnerKey(authz.targetOwnerKey),
      state: getGuardianState(sess)
    };
  }

  function addGuardianAlert(sess, { source, riskScore, target, reason, autoFreeze = false, verdict = 'CRITICAL' }) {
    const activeLink = sess.isAuthenticated ? getActiveGuardianLink(sess.userId) : null;
    const targetOwnerKey = activeLink ? `user:${activeLink.protected_user_id}` : sess.ownerKey;
    const cleanTarget = redactSensitiveData(target);
    const cleanReason = redactSensitiveData(reason);

    const recent = db
      .prepare('SELECT * FROM guardian_alerts WHERE owner_key = ? AND source = ? AND target = ? AND reason = ? ORDER BY timestamp DESC LIMIT 1')
      .get(targetOwnerKey, source, cleanTarget, cleanReason);

    if (recent && Date.now() - Date.parse(recent.timestamp) < 30000) {
      return {
        recipients: resolveSseSidsForOwnerKey(targetOwnerKey),
        state: getGuardianState(sess),
        newAlert: {
          id: recent.id,
          timestamp: recent.timestamp,
          source: recent.source,
          riskScore: recent.risk_score,
          verdict: recent.verdict,
          target: recent.target,
          reason: recent.reason,
          actionTaken: recent.action_taken
        },
        deduped: true
      };
    }

    const alertRow = {
      id: randomUUID(),
      timestamp: new Date().toISOString(),
      source,
      riskScore,
      verdict,
      target: cleanTarget,
      reason: cleanReason,
      actionTaken: autoFreeze ? 'Demo hold activated (No bank control)' : 'Local alert recorded'
    };

    db.prepare(
      'INSERT INTO guardian_alerts (id, owner_key, source, risk_score, verdict, target, reason, action_taken, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(
      alertRow.id,
      targetOwnerKey,
      alertRow.source,
      alertRow.riskScore,
      alertRow.verdict,
      alertRow.target,
      alertRow.reason,
      alertRow.actionTaken,
      alertRow.timestamp
    );

    if (autoFreeze) {
      db.prepare('UPDATE guardian_pairings SET payment_freeze_active = 1 WHERE owner_key = ?').run(targetOwnerKey);
    }

    return {
      recipients: resolveSseSidsForOwnerKey(targetOwnerKey),
      state: getGuardianState(sess),
      newAlert: alertRow,
      deduped: false
    };
  }

  // --- Fraud Gym ---
  function getGymState(sess) {
    const completed = db
      .prepare('SELECT scenario_id FROM gym_completed WHERE owner_key = ?')
      .all(sess.ownerKey)
      .map((r) => r.scenario_id);
    return { score: sess.gymScore, completed };
  }

  function recordGymMove(sess, scenarioId, delta, nextScore) {
    const already = db
      .prepare('SELECT 1 FROM gym_completed WHERE owner_key = ? AND scenario_id = ?')
      .get(sess.ownerKey, scenarioId);
    if (already) return { alreadyCompleted: true, score: getGymState(sess).score };
    db.prepare('INSERT INTO gym_completed (owner_key, scenario_id, completed_at) VALUES (?, ?, ?)').run(
      sess.ownerKey,
      scenarioId,
      Date.now()
    );
    db.prepare('UPDATE sessions SET gym_score = ? WHERE sid = ?').run(nextScore, sess.sid);
    return { alreadyCompleted: false, score: nextScore };
  }

  // --- Authenticated Persistent Redacted Scan History (Max 20 records) ---
  function addScanHistory(sess, { scanType, target, summary, verdict, riskScore }) {
    if (!sess.isAuthenticated || !sess.saveHistory || !sess.userId) return null;
    const item = {
      id: randomUUID(),
      scanType,
      targetRedacted: redactSensitiveData(target || '').slice(0, 120),
      summaryRedacted: redactSensitiveData(summary || '').slice(0, 200),
      verdict,
      riskScore,
      createdAt: new Date().toISOString()
    };
    db.prepare(
      'INSERT INTO scan_history (id, user_id, scan_type, target_redacted, summary_redacted, verdict, risk_score, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(item.id, sess.userId, item.scanType, item.targetRedacted, item.summaryRedacted, item.verdict, item.riskScore, item.createdAt);

    // Enforce retention cap of MAX_HISTORY_RECORDS
    db.prepare(
      `DELETE FROM scan_history WHERE user_id = ? AND id NOT IN (SELECT id FROM scan_history WHERE user_id = ? ORDER BY created_at DESC LIMIT ${MAX_HISTORY_RECORDS})`
    ).run(sess.userId, sess.userId);
    return item;
  }

  function getScanHistory(sess) {
    if (!sess.isAuthenticated || !sess.userId) return null;
    return db
      .prepare(`SELECT * FROM scan_history WHERE user_id = ? ORDER BY created_at DESC LIMIT ${MAX_HISTORY_RECORDS}`)
      .all(sess.userId)
      .map((r) => ({
        id: r.id,
        scanType: r.scan_type,
        targetRedacted: r.target_redacted,
        summaryRedacted: r.summary_redacted,
        verdict: r.verdict,
        riskScore: r.risk_score,
        createdAt: r.created_at
      }));
  }

  function clearScanHistory(sess) {
    if (!sess.isAuthenticated || !sess.userId) return;
    db.prepare('DELETE FROM scan_history WHERE user_id = ?').run(sess.userId);
  }

  return {
    backend: 'sqlite (node:sqlite)',
    getSessionIfValid,
    createSession,
    rotateSession,
    invalidateSession,
    registerUser,
    authenticateUser,
    deleteUserAccount,
    resetSessionData,
    updatePrivacy,
    getRadarRecords,
    addRadarReport,
    moderateRadarReport,
    getGuardianState,
    createPairingCode,
    joinPairing,
    revokePairing,
    setGuardianThreshold,
    setGuardianFreeze,
    addGuardianAlert,
    getGymState,
    recordGymMove,
    addScanHistory,
    getScanHistory,
    clearScanHistory,
    close: () => db.close()
  };
}

function createMemoryFallbackStore({ seedRadar = [], sessionTtlMs = DEFAULT_SESSION_TTL_MS } = {}) {
  const users = new Map(); // id -> user
  const usernames = new Map(); // username -> id
  const sessions = new Map(); // sid -> session
  const ownerData = new Map(); // ownerKey -> { radar, gymScore, completed, pairCode, pairExpiresAt, guardianToken, paired, consentAccepted, alertThreshold, protectedName, guardianName, paymentFreezeActive, alerts }
  const userHistory = new Map(); // userId -> []
  const links = new Map(); // guardianUserId -> { protectedUserId, guardianName, guardianToken, revoked }
  const normalizeSeed = seedRadar.map((r) => ({ ...r, demo: true, status: r.status || 'Illustrative demo record', moderationStatus: 'demo' }));

  const ensureOwner = (ownerKey, userId = null, name = null) => {
    let o = ownerData.get(ownerKey);
    if (!o) {
      o = {
        ownerKey,
        userId,
        radar: [],
        completed: new Set(),
        pairCode: randomBytes(4).toString('hex').toUpperCase(),
        pairExpiresAt: Date.now() + 10 * 60 * 1000,
        guardianToken: randomBytes(16).toString('hex'),
        paired: false,
        consentAccepted: false,
        alertThreshold: 75,
        protectedName: name || 'Meera Sharma (Demo)',
        guardianName: 'Aarav Sharma (Demo)',
        paymentFreezeActive: false,
        alerts: []
      };
      ownerData.set(ownerKey, o);
    }
    return o;
  };

  const formatSess = (s) => {
    const u = s.userId ? users.get(s.userId) : null;
    const oKey = s.userId ? `user:${s.userId}` : `guest:${s.sid}`;
    ensureOwner(oKey, s.userId, u?.displayName);
    return {
      sid: s.sid,
      ownerKey: oKey,
      userId: s.userId || null,
      user: u ? { username: u.username, displayName: u.displayName } : null,
      isAuthenticated: Boolean(u),
      consentExternalAi: s.consentExternalAi,
      consentSafeBrowsing: s.consentSafeBrowsing,
      saveHistory: Boolean(u && s.saveHistory),
      preferredLang: 'en',
      gymScore: s.gymScore,
      expiresAt: s.expiresAt
    };
  };

  const sidsForOwnerKey = (ownerKey) => {
    const out = new Set();
    for (const s of sessions.values()) {
      const k = s.userId ? `user:${s.userId}` : `guest:${s.sid}`;
      if (!s.revoked && k === ownerKey) out.add(s.sid);
    }
    if (ownerKey.startsWith('user:')) {
      const uid = ownerKey.slice(5);
      for (const [gUid, ln] of links.entries()) {
        if (!ln.revoked && ln.protectedUserId === uid) {
          for (const s of sessions.values()) {
            if (!s.revoked && s.userId === gUid) out.add(s.sid);
          }
        }
      }
    }
    return [...out];
  };

  const getSessionIfValid = (sid) => {
    const s = sid ? sessions.get(sid) : null;
    if (!s || s.revoked || Date.now() >= s.expiresAt) {
      if (s && !s.userId) ownerData.delete(`guest:${sid}`);
      sessions.delete(sid);
      return null;
    }
    if (s.userId && !users.has(s.userId)) {
      sessions.delete(sid);
      return null;
    }
    return formatSess(s);
  };

  const createSession = ({ userId = null, ttlMs = sessionTtlMs } = {}) => {
    const sid = randomBytes(32).toString('hex');
    const now = Date.now();
    const s = {
      sid,
      userId: userId || null,
      consentExternalAi: false,
      consentSafeBrowsing: false,
      saveHistory: false,
      gymScore: 500,
      expiresAt: now + Math.max(50, Number(ttlMs) || sessionTtlMs),
      revoked: false
    };
    sessions.set(sid, s);
    return formatSess(s);
  };

  const getGuardianState = (sess) => {
    const ln = sess.isAuthenticated ? links.get(sess.userId) : null;
    const activeLink = ln && !ln.revoked ? ln : null;
    const targetOwnerKey = activeLink ? `user:${activeLink.protectedUserId}` : sess.ownerKey;
    const pair = ensureOwner(targetOwnerKey);
    const activeLinksCount = targetOwnerKey.startsWith('user:')
      ? [...links.values()].filter((x) => !x.revoked && x.protectedUserId === targetOwnerKey.slice(5)).length
      : 0;
    const isRemote = Boolean(activeLink && activeLink.protectedUserId !== sess.userId);
    return {
      role: isRemote ? 'guardian' : 'protected',
      authenticated: sess.isAuthenticated,
      protectedUser: { name: pair.protectedName, preferredLang: 'hi', paymentFreezeActive: pair.paymentFreezeActive },
      guardian: {
        name: activeLink ? activeLink.guardianName : pair.guardianName,
        channel: !sess.isAuthenticated ? 'Guest local demo only' : pair.paired ? 'Authenticated live SSE stream' : 'Ready to pair (Account signed in)',
        autoFreezeThreshold: pair.alertThreshold,
        paired: Boolean(pair.paired || activeLinksCount > 0),
        consentAccepted: activeLink ? true : pair.consentAccepted,
        pairCode: sess.isAuthenticated && !isRemote ? pair.pairCode : null,
        pairExpiresAt: sess.isAuthenticated && !isRemote ? pair.pairExpiresAt : null,
        pairCodeExpired: sess.isAuthenticated && !isRemote ? !pair.pairExpiresAt || Date.now() > pair.pairExpiresAt : false,
        activeLinksCount
      },
      alerts: pair.alerts
    };
  };

  return {
    backend: 'memory-fallback',
    getSessionIfValid,
    createSession,
    rotateSession: (oldSid, { userId = null, preservePrefs = false, ttlMs = sessionTtlMs } = {}) => {
      const prev = oldSid ? sessions.get(oldSid) : null;
      if (oldSid) {
        if (prev && !prev.userId && !preservePrefs) ownerData.delete(`guest:${oldSid}`);
        sessions.delete(oldSid);
      }
      const next = createSession({ userId, ttlMs });
      if (preservePrefs && prev) {
        const s = sessions.get(next.sid);
        s.consentExternalAi = prev.consentExternalAi;
        s.consentSafeBrowsing = prev.consentSafeBrowsing;
        s.saveHistory = Boolean(userId && prev.saveHistory);
      }
      return getSessionIfValid(next.sid);
    },
    invalidateSession: (sid) => {
      const prev = sessions.get(sid);
      if (prev && !prev.userId) ownerData.delete(`guest:${sid}`);
      sessions.delete(sid);
    },
    registerUser: async ({ username, displayName, password }) => {
      const u = String(username || '').trim().toLowerCase();
      if (!/^[a-z0-9._-]{3,32}$/.test(u)) return { error: 'Username must be 3-32 chars.' };
      if (String(password || '').length < 8) return { error: 'Password must be >= 8 chars.' };
      if (usernames.has(u)) return { error: 'Username already registered.' };
      const id = randomUUID();
      const user = { id, username: u, displayName: displayName || u, passwordHash: await hashPassword(password) };
      users.set(id, user);
      usernames.set(u, id);
      ensureOwner(`user:${id}`, id, user.displayName);
      return { user: { id, username: user.username, displayName: user.displayName } };
    },
    authenticateUser: async ({ username, password }) => {
      const u = String(username || '').trim().toLowerCase();
      const id = usernames.get(u);
      const user = id ? users.get(id) : null;
      if (!user || !(await verifyPassword(password, user.passwordHash))) return { error: 'Invalid username or password.' };
      return { user: { id: user.id, username: user.username, displayName: user.displayName } };
    },
    deleteUserAccount: async ({ userId, password }) => {
      const user = users.get(userId);
      if (!user || !(await verifyPassword(password, user.passwordHash))) return { error: 'Incorrect password.' };
      ownerData.delete(`user:${userId}`);
      userHistory.delete(userId);
      links.delete(userId);
      for (const [g, l] of links.entries()) if (l.protectedUserId === userId) links.delete(g);
      for (const [sid, s] of sessions.entries()) if (s.userId === userId) sessions.delete(sid);
      usernames.delete(user.username);
      users.delete(userId);
      return { deleted: true };
    },
    resetSessionData: (sess) => {
      ownerData.delete(sess.ownerKey);
      if (sess.userId) {
        userHistory.delete(sess.userId);
        links.delete(sess.userId);
      }
      const s = sessions.get(sess.sid);
      if (s) {
        s.consentExternalAi = false;
        s.consentSafeBrowsing = false;
        s.saveHistory = false;
        s.gymScore = 500;
      }
    },
    updatePrivacy: (sess, p) => {
      const s = sessions.get(sess.sid);
      if (typeof p.consentExternalAi === 'boolean') s.consentExternalAi = p.consentExternalAi;
      if (typeof p.consentSafeBrowsing === 'boolean') s.consentSafeBrowsing = p.consentSafeBrowsing;
      if (sess.isAuthenticated && typeof p.saveHistory === 'boolean') s.saveHistory = p.saveHistory;
      return getSessionIfValid(sess.sid);
    },
    getRadarRecords: (sess, { q = '', type = 'all' } = {}) => {
      const o = ensureOwner(sess.ownerKey);
      const query = String(q || '').toLowerCase();
      return [...o.radar.filter((r) => r.moderationStatus !== 'hidden'), ...normalizeSeed].filter(
        (r) =>
          (type === 'all' || r.type === type) &&
          [r.identifier, r.claimedEntity, r.category, r.summary, r.city].some((v) => String(v || '').toLowerCase().includes(query))
      );
    },
    addRadarReport: (sess, { type, identifier, claimedEntity, city, summary }) => {
      const o = ensureOwner(sess.ownerKey);
      if ([...o.radar, ...normalizeSeed].some((r) => r.type === type && r.identifier.toLowerCase() === identifier.toLowerCase())) {
        return { conflict: true };
      }
      if (o.radar.length >= 100) return { limitReached: true };
      const record = {
        id: randomUUID(),
        type,
        identifier,
        claimedEntity: redactSensitiveData(claimedEntity || 'Unknown'),
        actualPayee: 'Unverified reporter entry',
        category: 'Unverified local report',
        riskScore: 40,
        reports24h: 1,
        totalReports: 1,
        city: city || 'Not provided',
        summary: redactSensitiveData(summary),
        lastReported: new Date().toISOString(),
        status: 'Unverified local report',
        moderationStatus: 'unverified',
        demo: false
      };
      o.radar.unshift(record);
      return { record };
    },
    moderateRadarReport: (sess, id, action) => {
      const o = ensureOwner(sess.ownerKey);
      const rec = o.radar.find((r) => r.id === id);
      if (!rec) return null;
      rec.moderationStatus = action === 'approve' ? 'reviewed' : action === 'hide' ? 'hidden' : 'flagged';
      rec.status = action === 'approve' ? 'Locally reviewed (not global proof)' : action === 'hide' ? 'Hidden by user' : 'Flagged for review';
      return { id, moderationStatus: rec.moderationStatus, status: rec.status };
    },
    getGuardianState,
    createPairingCode: (sess, name, ttlMs = 10 * 60 * 1000) => {
      if (!sess.isAuthenticated) return { error: 'Authentication required for Family Guardian pairing.' };
      const o = ensureOwner(sess.ownerKey);
      o.pairCode = randomBytes(4).toString('hex').toUpperCase();
      o.pairExpiresAt = Date.now() + Math.max(1, Number(ttlMs) || 600000);
      if (name) o.protectedName = name;
      return { pairCode: o.pairCode, expiresAt: o.pairExpiresAt };
    },
    joinPairing: (sess, { pairCode, guardianName, consentAccepted }) => {
      if (!sess.isAuthenticated) return { error: 'Authentication required to pair as a Family Guardian.' };
      if (!consentAccepted) return { error: 'Explicit guardian consent is required.' };
      const code = String(pairCode || '').trim().toUpperCase();
      const target = [...ownerData.values()].find((x) => x.userId && x.pairCode === code);
      if (!target) return { error: 'Invalid pairing code.' };
      if (!target.pairExpiresAt || Date.now() > target.pairExpiresAt) return { error: 'Pairing invitation expired.' };
      if (target.userId === sess.userId) return { error: 'Sign in with a separate Guardian account.' };
      const token = randomBytes(24).toString('hex');
      const gName = guardianName || sess.user?.displayName || 'Family Guardian';
      links.set(sess.userId, { protectedUserId: target.userId, guardianName: gName, guardianToken: token, revoked: false });
      target.paired = true;
      target.consentAccepted = true;
      target.guardianName = gName;
      target.guardianToken = token;
      target.pairCode = randomBytes(4).toString('hex').toUpperCase();
      target.pairExpiresAt = 0;
      return { paired: true, crossAccount: true, guardianToken: token, notifySids: sidsForOwnerKey(target.ownerKey), state: getGuardianState(sess) };
    },
    revokePairing: (sess) => {
      if (!sess.isAuthenticated) return { error: 'Authentication required.' };
      const ln = links.get(sess.userId);
      const recipients = ln && !ln.revoked ? sidsForOwnerKey(`user:${ln.protectedUserId}`) : sidsForOwnerKey(sess.ownerKey);
      if (ln && !ln.revoked) {
        ln.revoked = true;
        const t = ensureOwner(`user:${ln.protectedUserId}`);
        t.paired = false;
        t.guardianToken = randomBytes(16).toString('hex');
      } else {
        for (const l of links.values()) if (l.protectedUserId === sess.userId) l.revoked = true;
        const o = ensureOwner(sess.ownerKey);
        o.paired = false;
        o.pairExpiresAt = 0;
        o.guardianToken = randomBytes(16).toString('hex');
      }
      return { revoked: true, recipients, state: getGuardianState(sess) };
    },
    setGuardianThreshold: (sess, t) => {
      const ln = sess.isAuthenticated ? links.get(sess.userId) : null;
      if (ln && !ln.revoked) return { forbidden: true };
      ensureOwner(sess.ownerKey).alertThreshold = t;
      return { state: getGuardianState(sess) };
    },
    setGuardianFreeze: (sess, active, suppliedToken) => {
      const ln = sess.isAuthenticated ? links.get(sess.userId) : null;
      const activeLink = ln && !ln.revoked ? ln : null;
      if (activeLink) {
        if (!suppliedToken || suppliedToken !== activeLink.guardianToken) return { forbidden: true, error: 'Invalid token' };
        const t = ensureOwner(`user:${activeLink.protectedUserId}`);
        t.paymentFreezeActive = active;
        return { recipients: sidsForOwnerKey(t.ownerKey), state: getGuardianState(sess) };
      }
      const o = ensureOwner(sess.ownerKey);
      if (suppliedToken !== undefined && suppliedToken !== o.guardianToken) return { forbidden: true, error: 'Invalid token' };
      o.paymentFreezeActive = active;
      return { recipients: sidsForOwnerKey(sess.ownerKey), state: getGuardianState(sess) };
    },
    addGuardianAlert: (sess, { source, riskScore, target, reason, autoFreeze = false, verdict = 'CRITICAL' }) => {
      const ln = sess.isAuthenticated ? links.get(sess.userId) : null;
      const activeLink = ln && !ln.revoked ? ln : null;
      const targetOwnerKey = activeLink ? `user:${activeLink.protectedUserId}` : sess.ownerKey;
      const o = ensureOwner(targetOwnerKey);
      const cleanTarget = redactSensitiveData(target);
      const cleanReason = redactSensitiveData(reason);
      const dup = o.alerts.find((a) => a.source === source && a.target === cleanTarget && a.reason === cleanReason && Date.now() - Date.parse(a.timestamp) < 30000);
      if (dup) return { recipients: sidsForOwnerKey(targetOwnerKey), state: getGuardianState(sess), newAlert: dup, deduped: true };
      const newAlert = {
        id: randomUUID(),
        timestamp: new Date().toISOString(),
        source,
        riskScore,
        verdict,
        target: cleanTarget,
        reason: cleanReason,
        actionTaken: autoFreeze ? 'Demo hold activated (No bank control)' : 'Local alert recorded'
      };
      o.alerts = [newAlert, ...o.alerts].slice(0, 15);
      if (autoFreeze) o.paymentFreezeActive = true;
      return { recipients: sidsForOwnerKey(targetOwnerKey), state: getGuardianState(sess), newAlert, deduped: false };
    },
    getGymState: (sess) => ({ score: sess.gymScore, completed: [...ensureOwner(sess.ownerKey).completed] }),
    recordGymMove: (sess, scenarioId, delta, nextScore) => {
      const o = ensureOwner(sess.ownerKey);
      if (o.completed.has(scenarioId)) return { alreadyCompleted: true, score: sess.gymScore };
      o.completed.add(scenarioId);
      sessions.get(sess.sid).gymScore = nextScore;
      return { alreadyCompleted: false, score: nextScore };
    },
    addScanHistory: (sess, entry) => {
      if (!sess.isAuthenticated || !sess.saveHistory || !sess.userId) return null;
      const list = userHistory.get(sess.userId) || [];
      const item = {
        id: randomUUID(),
        scanType: entry.scanType,
        targetRedacted: redactSensitiveData(entry.target || '').slice(0, 120),
        summaryRedacted: redactSensitiveData(entry.summary || '').slice(0, 200),
        verdict: entry.verdict,
        riskScore: entry.riskScore,
        createdAt: new Date().toISOString()
      };
      userHistory.set(sess.userId, [item, ...list].slice(0, MAX_HISTORY_RECORDS));
      return item;
    },
    getScanHistory: (sess) => (sess.isAuthenticated ? userHistory.get(sess.userId) || [] : null),
    clearScanHistory: (sess) => {
      if (sess.isAuthenticated) userHistory.set(sess.userId, []);
    },
    close: () => {}
  };
}
