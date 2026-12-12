/**
 * SQLite Persistence Layer (node:sqlite) for KAVACH v4.0 (Phase 2)
 * - SHA-256 digests for session tokens, invitation codes, guardian tokens & MFA recovery codes
 * - AES-256-GCM field encryption + AAD + automated transactional key rotation & blind-index migration
 * - Idle + absolute session expiration, rotation, revocation & active-session management
 * - Atomic concurrency-safe login & MFA throttling + constant-time anti-enumeration
 * - Optional RFC 6238 TOTP MFA + single-use recovery codes + retention cleanup + data export
 * - Secure SQLite pragmas (secure_delete, WAL checkpointing, 0600 POSIX file permissions)
 */

import fs from 'node:fs/promises';
import path from 'node:path';
import { randomUUID, randomBytes } from 'node:crypto';
import { redactSensitiveData } from './privacy.js';
import {
  hashPassword,
  verifyPassword,
  needsPasswordRehash,
  dummyVerifyPassword,
  isWeakPassword,
  sha256Hex,
  constantTimeEqualHex,
  createKeyRing,
  generateHighEntropyCode,
  generateTotpSecret,
  buildOtpAuthUri,
  verifyTotpCode,
  generateRecoveryCodes
} from '../security/crypto.js';

export { hashPassword, verifyPassword };

const DEFAULT_IDLE_TTL_MS = 30 * 60 * 1000; // 30 minutes
const DEFAULT_ABS_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
const MFA_CHALLENGE_TTL_MS = 5 * 60 * 1000; // 5 minutes
const MFA_ENROLL_TTL_MS = 10 * 60 * 1000; // 10 minutes
const MAX_HISTORY_RECORDS = 20;
const MAX_ACTIVE_SESSIONS_PER_USER = 10;
const MAX_AUDIT_ROWS = 2000;
const DEFAULT_LOGIN_MAX_FAILS = 5;
const DEFAULT_LOGIN_WINDOW_MS = 15 * 60 * 1000;
const DEFAULT_LOGIN_LOCKOUT_MS = 5 * 60 * 1000;
const MAX_INVITATION_TTL_MS = 15 * 60 * 1000;
const ALLOWED_RETENTION_DAYS = new Set([7, 30, 90]);

async function protectDbFilesOnPosix(dbPath) {
  if (process.platform === 'win32' || !dbPath || dbPath === ':memory:') return;
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    const p = `${dbPath}${suffix}`;
    await fs.chmod(p, 0o600).catch(() => {});
  }
}

export async function createStore({
  dbPath,
  seedRadar = [],
  sessionTtlMs = undefined,
  idleTtlMs = undefined,
  absTtlMs = undefined,
  keyRing: providedKeyRing = undefined,
  encryptionKey = undefined,
  previousEncryptionKeys = undefined,
  allowEphemeralKey = false,
  isProduction = process.env.NODE_ENV === 'production',
  loginMaxFailures = DEFAULT_LOGIN_MAX_FAILS,
  loginWindowMs = DEFAULT_LOGIN_WINDOW_MS,
  loginLockoutMs = DEFAULT_LOGIN_LOCKOUT_MS,
  authPool = null
} = {}) {
  const effectiveIdleTtlMs = Math.max(50, Number(idleTtlMs ?? sessionTtlMs ?? DEFAULT_IDLE_TTL_MS));
  const effectiveAbsTtlMs = Math.max(
    50,
    Number(absTtlMs ?? (sessionTtlMs !== undefined ? sessionTtlMs : DEFAULT_ABS_TTL_MS))
  );

  const keyRing =
    providedKeyRing ||
    createKeyRing({
      dbPath: dbPath || ':memory:',
      encryptionKey,
      previousEncryptionKeys,
      allowEphemeralKey,
      isProduction
    });

  const runHash = (fn) => (authPool ? authPool.run(() => fn(), { timeoutMs: 10000 }) : fn());

  let DatabaseSync = null;
  try {
    const mod = await import('node:sqlite');
    DatabaseSync = mod.DatabaseSync;
  } catch {
    DatabaseSync = null;
  }

  if (!DatabaseSync) {
    return createMemoryFallbackStore({
      seedRadar,
      idleTtlMs: effectiveIdleTtlMs,
      absTtlMs: effectiveAbsTtlMs,
      keyRing,
      loginMaxFailures,
      loginWindowMs,
      loginLockoutMs,
      runHash
    });
  }

  if (dbPath && dbPath !== ':memory:') {
    const dir = path.dirname(dbPath);
    await fs.mkdir(dir, { recursive: true });
    if (process.platform !== 'win32') {
      await fs.chmod(dir, 0o700).catch(() => {});
    }
  }

  const db = new DatabaseSync(dbPath || ':memory:');
  db.exec(`
    PRAGMA busy_timeout = 5000;
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA secure_delete = ON;
  `);

  function withTx(fn) {
    db.exec('BEGIN IMMEDIATE;');
    try {
      const result = fn();
      db.exec('COMMIT;');
      return result;
    } catch (err) {
      try {
        db.exec('ROLLBACK;');
      } catch {}
      throw err;
    }
  }

  function tableExists(name) {
    return Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name));
  }

  function getTableColumns(name) {
    return db
      .prepare(`PRAGMA table_info(${name})`)
      .all()
      .map((c) => c.name);
  }

  function enc(val, aad) {
    return keyRing.encryptField(String(val ?? ''), aad);
  }

  function dec(val, aad, allowLegacy = false) {
    return keyRing.decryptField(val, aad, { allowPlaintextFallback: allowLegacy });
  }

  function createV4BaseTables() {
    db.exec(`
      CREATE TABLE IF NOT EXISTS system_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        gym_score INTEGER NOT NULL DEFAULT 500,
        history_retention_days INTEGER NOT NULL DEFAULT 30,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        sid_hash TEXT UNIQUE NOT NULL,
        user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        mfa_pending_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        mfa_challenge_expires_at INTEGER NOT NULL DEFAULT 0,
        mfa_verified_at INTEGER NOT NULL DEFAULT 0,
        consent_external_ai INTEGER NOT NULL DEFAULT 0,
        consent_safe_browsing INTEGER NOT NULL DEFAULT 0,
        save_history INTEGER NOT NULL DEFAULT 0,
        preferred_lang TEXT NOT NULL DEFAULT 'en',
        gym_score INTEGER NOT NULL DEFAULT 500,
        created_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL,
        idle_expires_at INTEGER NOT NULL,
        abs_expires_at INTEGER NOT NULL,
        user_agent_hint TEXT NOT NULL DEFAULT '',
        revoked INTEGER NOT NULL DEFAULT 0
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

      CREATE TABLE IF NOT EXISTS user_mfa (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        enabled INTEGER NOT NULL DEFAULT 0,
        secret_enc TEXT NOT NULL DEFAULT '',
        pending_secret_enc TEXT NOT NULL DEFAULT '',
        pending_session_id TEXT NOT NULL DEFAULT '',
        pending_expires_at INTEGER NOT NULL DEFAULT 0,
        last_used_step INTEGER NOT NULL DEFAULT -1,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS user_mfa_recovery_codes (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash TEXT NOT NULL,
        used_at INTEGER,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_mfa_rec_user ON user_mfa_recovery_codes(user_id);

      CREATE TABLE IF NOT EXISTS guardian_pairings (
        owner_key TEXT PRIMARY KEY,
        user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
        protected_name TEXT NOT NULL DEFAULT '',
        guardian_name TEXT NOT NULL DEFAULT '',
        paired INTEGER NOT NULL DEFAULT 0,
        consent_accepted INTEGER NOT NULL DEFAULT 0,
        alert_threshold INTEGER NOT NULL DEFAULT 75,
        payment_freeze_active INTEGER NOT NULL DEFAULT 0,
        freeze_updated_at INTEGER NOT NULL DEFAULT 0,
        freeze_updated_by TEXT NOT NULL DEFAULT ''
      );

      CREATE TABLE IF NOT EXISTS guardian_invitations (
        id TEXT PRIMARY KEY,
        protected_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash TEXT UNIQUE NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at INTEGER,
        revoked_at INTEGER,
        failed_attempts INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_inv_user ON guardian_invitations(protected_user_id);

      CREATE TABLE IF NOT EXISTS guardian_links (
        guardian_user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        protected_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        guardian_name TEXT NOT NULL,
        token_hash TEXT NOT NULL,
        consent_accepted INTEGER NOT NULL DEFAULT 1,
        consented_at INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0,
        revoked_at INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_links_protected ON guardian_links(protected_user_id);

      CREATE TABLE IF NOT EXISTS guardian_alerts (
        id TEXT PRIMARY KEY,
        owner_key TEXT NOT NULL,
        source TEXT NOT NULL,
        risk_score REAL NOT NULL,
        verdict TEXT NOT NULL,
        target TEXT NOT NULL,
        reason TEXT NOT NULL,
        dedup_hash TEXT NOT NULL DEFAULT '',
        action_taken TEXT NOT NULL,
        timestamp TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_alerts_owner ON guardian_alerts(owner_key);

      CREATE TABLE IF NOT EXISTS radar_reports (
        id TEXT PRIMARY KEY,
        owner_key TEXT NOT NULL,
        type TEXT NOT NULL,
        identifier TEXT NOT NULL,
        identifier_hmac TEXT NOT NULL DEFAULT '',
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
      CREATE INDEX IF NOT EXISTS idx_radar_owner ON radar_reports(owner_key);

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
      CREATE INDEX IF NOT EXISTS idx_hist_user ON scan_history(user_id);

      CREATE TABLE IF NOT EXISTS gym_completed (
        owner_key TEXT NOT NULL,
        scenario_id TEXT NOT NULL,
        completed_at INTEGER NOT NULL,
        PRIMARY KEY (owner_key, scenario_id)
      );

      CREATE TABLE IF NOT EXISTS login_throttles (
        username_hash TEXT PRIMARY KEY,
        fail_count INTEGER NOT NULL DEFAULT 0,
        first_fail_at INTEGER NOT NULL,
        locked_until INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS security_audit_logs (
        id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        event_type TEXT NOT NULL,
        outcome TEXT NOT NULL,
        actor_user_id TEXT,
        session_id TEXT,
        ip_hash TEXT,
        metadata_json TEXT NOT NULL
      );
    `);
  }

  function rotateEncryptionKeys() {
    const metaKid = tableExists('system_meta')
      ? db.prepare("SELECT value FROM system_meta WHERE key = 'encryption_kid'").get()?.value
      : null;

    let rotatedRows = 0;
    withTx(() => {
      for (const u of db.prepare('SELECT id, display_name FROM users').all()) {
        if (keyRing.needsReencryption(u.display_name)) {
          const plain = dec(u.display_name, `users:display_name:${u.id}`, true);
          db.prepare('UPDATE users SET display_name = ? WHERE id = ?').run(
            enc(plain, `users:display_name:${u.id}`),
            u.id
          );
          rotatedRows++;
        }
      }

      for (const p of db.prepare('SELECT owner_key, protected_name, guardian_name FROM guardian_pairings').all()) {
        const pNeed = keyRing.needsReencryption(p.protected_name);
        const gNeed = keyRing.needsReencryption(p.guardian_name);
        if (pNeed || gNeed) {
          const pPlain = dec(p.protected_name, `guardian_pairings:protected_name:${p.owner_key}`, true);
          const gPlain = dec(p.guardian_name, `guardian_pairings:guardian_name:${p.owner_key}`, true);
          db.prepare('UPDATE guardian_pairings SET protected_name = ?, guardian_name = ? WHERE owner_key = ?').run(
            enc(pPlain, `guardian_pairings:protected_name:${p.owner_key}`),
            enc(gPlain, `guardian_pairings:guardian_name:${p.owner_key}`),
            p.owner_key
          );
          rotatedRows++;
        }
      }

      for (const l of db.prepare('SELECT guardian_user_id, guardian_name FROM guardian_links').all()) {
        if (keyRing.needsReencryption(l.guardian_name)) {
          const plain = dec(l.guardian_name, `guardian_links:guardian_name:${l.guardian_user_id}`, true);
          db.prepare('UPDATE guardian_links SET guardian_name = ? WHERE guardian_user_id = ?').run(
            enc(plain, `guardian_links:guardian_name:${l.guardian_user_id}`),
            l.guardian_user_id
          );
          rotatedRows++;
        }
      }

      const keyChanged = Boolean(metaKid && metaKid !== keyRing.primaryKid);

      for (const a of db.prepare('SELECT id, source, target, reason FROM guardian_alerts').all()) {
        if (keyChanged || keyRing.needsReencryption(a.target) || keyRing.needsReencryption(a.reason)) {
          const tPlain = redactSensitiveData(dec(a.target, `guardian_alerts:target:${a.id}`, true));
          const rPlain = redactSensitiveData(dec(a.reason, `guardian_alerts:reason:${a.id}`, true));
          const dHash = keyRing.blindIndex(`${a.source}\0${tPlain}\0${rPlain}`);
          db.prepare('UPDATE guardian_alerts SET target = ?, reason = ?, dedup_hash = ? WHERE id = ?').run(
            enc(tPlain, `guardian_alerts:target:${a.id}`),
            enc(rPlain, `guardian_alerts:reason:${a.id}`),
            dHash,
            a.id
          );
          rotatedRows++;
        }
      }

      for (const r of db.prepare('SELECT id, type, identifier, claimed_entity, city, summary FROM radar_reports').all()) {
        if (keyChanged || keyRing.needsReencryption(r.identifier) || keyRing.needsReencryption(r.summary)) {
          const idPlain = dec(r.identifier, `radar_reports:identifier:${r.id}`, true);
          const entPlain = dec(r.claimed_entity, `radar_reports:claimed_entity:${r.id}`, true);
          const cityPlain = dec(r.city, `radar_reports:city:${r.id}`, true);
          const sumPlain = dec(r.summary, `radar_reports:summary:${r.id}`, true);
          const idHmac = keyRing.blindIndex(`${r.type}:${idPlain.toLowerCase()}`);
          db.prepare(
            'UPDATE radar_reports SET identifier = ?, identifier_hmac = ?, claimed_entity = ?, city = ?, summary = ? WHERE id = ?'
          ).run(
            enc(idPlain, `radar_reports:identifier:${r.id}`),
            idHmac,
            enc(entPlain, `radar_reports:claimed_entity:${r.id}`),
            enc(cityPlain, `radar_reports:city:${r.id}`),
            enc(sumPlain, `radar_reports:summary:${r.id}`),
            r.id
          );
          rotatedRows++;
        }
      }

      for (const h of db.prepare('SELECT id, target_redacted, summary_redacted FROM scan_history').all()) {
        if (keyRing.needsReencryption(h.target_redacted) || keyRing.needsReencryption(h.summary_redacted)) {
          const tPlain = redactSensitiveData(dec(h.target_redacted, `scan_history:target:${h.id}`, true));
          const sPlain = redactSensitiveData(dec(h.summary_redacted, `scan_history:summary:${h.id}`, true));
          db.prepare('UPDATE scan_history SET target_redacted = ?, summary_redacted = ? WHERE id = ?').run(
            enc(tPlain, `scan_history:target:${h.id}`),
            enc(sPlain, `scan_history:summary:${h.id}`),
            h.id
          );
          rotatedRows++;
        }
      }

      if (tableExists('user_mfa')) {
        for (const m of db.prepare('SELECT user_id, secret_enc, pending_secret_enc FROM user_mfa').all()) {
          let changed = false;
          let secEnc = m.secret_enc;
          let pendEnc = m.pending_secret_enc;
          if (secEnc && keyRing.needsReencryption(secEnc)) {
            secEnc = enc(dec(secEnc, `user_mfa:secret:${m.user_id}`), `user_mfa:secret:${m.user_id}`);
            changed = true;
          }
          if (pendEnc && keyRing.needsReencryption(pendEnc)) {
            pendEnc = enc(dec(pendEnc, `user_mfa:pending:${m.user_id}`), `user_mfa:pending:${m.user_id}`);
            changed = true;
          }
          if (changed) {
            db.prepare('UPDATE user_mfa SET secret_enc = ?, pending_secret_enc = ? WHERE user_id = ?').run(
              secEnc,
              pendEnc,
              m.user_id
            );
            rotatedRows++;
          }
        }
      }

      if (keyChanged && tableExists('login_throttles')) {
        // Old HMAC blind indexes are incompatible after key rotation; clear expired or unmigratable blind-indexed throttle keys
        db.prepare('DELETE FROM login_throttles WHERE locked_until <= ?').run(Date.now());
      }

      db.prepare(
        "INSERT INTO system_meta (key, value) VALUES ('encryption_kid', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
      ).run(keyRing.primaryKid);
    });

    return { rotatedRows, activeKid: keyRing.primaryKid };
  }

  function runMigrations() {
    const version = Number(db.prepare('PRAGMA user_version').get().user_version || 0);
    if (version >= 3) {
      rotateEncryptionKeys();
      return;
    }

    const isExisting = tableExists('users') && tableExists('sessions');
    if (!isExisting) {
      createV4BaseTables();
      db.prepare(
        "INSERT INTO system_meta (key, value) VALUES ('encryption_kid', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value"
      ).run(keyRing.primaryKid);
      db.exec('PRAGMA user_version = 3;');
      return;
    }

    if (version === 2) {
      withTx(() => {
        if (tableExists('user_mfa')) {
          const mfaCols = getTableColumns('user_mfa');
          if (!mfaCols.includes('pending_session_id')) {
            db.exec("ALTER TABLE user_mfa ADD COLUMN pending_session_id TEXT NOT NULL DEFAULT '';");
          }
        } else {
          createV4BaseTables();
        }
        db.exec('PRAGMA user_version = 3;');
      });
      rotateEncryptionKeys();
      return;
    }

    const now = Date.now();
    db.exec('PRAGMA foreign_keys = OFF;');
    try {
      withTx(() => {
        // v3.0 -> v4.0 users columns
        const userCols = getTableColumns('users');
        if (!userCols.includes('gym_score')) {
          db.exec('ALTER TABLE users ADD COLUMN gym_score INTEGER NOT NULL DEFAULT 500;');
        }
        if (!userCols.includes('history_retention_days')) {
          db.exec('ALTER TABLE users ADD COLUMN history_retention_days INTEGER NOT NULL DEFAULT 30;');
        }

        // Sessions migration (v3.0 raw `sid` OR Phase-1 v4 `sid_hash` without MFA columns)
        const sessionCols = getTableColumns('sessions');
        if (sessionCols.includes('sid') && !sessionCols.includes('sid_hash')) {
          db.exec(`
            CREATE TABLE sessions_v4 (
              id TEXT PRIMARY KEY,
              sid_hash TEXT UNIQUE NOT NULL,
              user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
              mfa_pending_user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
              mfa_challenge_expires_at INTEGER NOT NULL DEFAULT 0,
              mfa_verified_at INTEGER NOT NULL DEFAULT 0,
              consent_external_ai INTEGER NOT NULL DEFAULT 0,
              consent_safe_browsing INTEGER NOT NULL DEFAULT 0,
              save_history INTEGER NOT NULL DEFAULT 0,
              preferred_lang TEXT NOT NULL DEFAULT 'en',
              gym_score INTEGER NOT NULL DEFAULT 500,
              created_at INTEGER NOT NULL,
              last_seen_at INTEGER NOT NULL,
              idle_expires_at INTEGER NOT NULL,
              abs_expires_at INTEGER NOT NULL,
              user_agent_hint TEXT NOT NULL DEFAULT '',
              revoked INTEGER NOT NULL DEFAULT 0
            );
          `);

          const oldSessions = db.prepare('SELECT * FROM sessions WHERE revoked = 0 AND expires_at > ?').all(now);
          const guestIdRemap = [];
          for (const s of oldSessions) {
            const newId = randomUUID();
            const sidHash = sha256Hex(String(s.sid));
            const lastSeen = Number(s.updated_at || s.created_at || now);
            const idleExp = Number(s.expires_at || lastSeen + effectiveIdleTtlMs);
            const absExp = Math.max(idleExp, Number(s.created_at || now) + effectiveAbsTtlMs);
            db.prepare(
              `INSERT INTO sessions_v4
               (id, sid_hash, user_id, mfa_pending_user_id, mfa_challenge_expires_at, mfa_verified_at, consent_external_ai, consent_safe_browsing, save_history, preferred_lang, gym_score, created_at, last_seen_at, idle_expires_at, abs_expires_at, user_agent_hint, revoked)
               VALUES (?, ?, ?, NULL, 0, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0)`
            ).run(
              newId,
              sidHash,
              s.user_id || null,
              s.consent_external_ai ? 1 : 0,
              s.consent_safe_browsing ? 1 : 0,
              s.user_id && s.save_history ? 1 : 0,
              s.preferred_lang || 'en',
              Number.isFinite(s.gym_score) ? s.gym_score : 500,
              Number(s.created_at || now),
              lastSeen,
              idleExp,
              absExp
            );
            if (!s.user_id) guestIdRemap.push([`guest:${s.sid}`, `guest:${newId}`]);
          }
          db.exec('DROP TABLE sessions; ALTER TABLE sessions_v4 RENAME TO sessions;');
          db.exec('CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);');
          for (const [oldOwner, newOwner] of guestIdRemap) {
            for (const tbl of ['guardian_pairings', 'guardian_alerts', 'radar_reports', 'gym_completed']) {
              if (tableExists(tbl)) db.prepare(`UPDATE ${tbl} SET owner_key = ? WHERE owner_key = ?`).run(newOwner, oldOwner);
            }
          }
        } else if (sessionCols.includes('sid_hash')) {
          if (!sessionCols.includes('mfa_pending_user_id')) {
            db.exec('ALTER TABLE sessions ADD COLUMN mfa_pending_user_id TEXT REFERENCES users(id) ON DELETE CASCADE;');
          }
          if (!sessionCols.includes('mfa_challenge_expires_at')) {
            db.exec('ALTER TABLE sessions ADD COLUMN mfa_challenge_expires_at INTEGER NOT NULL DEFAULT 0;');
          }
          if (!sessionCols.includes('mfa_verified_at')) {
            db.exec('ALTER TABLE sessions ADD COLUMN mfa_verified_at INTEGER NOT NULL DEFAULT 0;');
          }
        }

        // Guardian invitations & pairings migration from v3.0 if needed
        if (!tableExists('guardian_invitations')) {
          db.exec(`
            CREATE TABLE guardian_invitations (
              id TEXT PRIMARY KEY,
              protected_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
              code_hash TEXT UNIQUE NOT NULL,
              expires_at INTEGER NOT NULL,
              used_at INTEGER,
              revoked_at INTEGER,
              failed_attempts INTEGER NOT NULL DEFAULT 0,
              created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_inv_user ON guardian_invitations(protected_user_id);
          `);
        }

        const gpCols = getTableColumns('guardian_pairings');
        if (gpCols.includes('pair_code') || gpCols.includes('guardian_token')) {
          const oldPairs = db.prepare('SELECT * FROM guardian_pairings').all();
          db.exec(`
            CREATE TABLE guardian_pairings_v4 (
              owner_key TEXT PRIMARY KEY,
              user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
              protected_name TEXT NOT NULL DEFAULT '',
              guardian_name TEXT NOT NULL DEFAULT '',
              paired INTEGER NOT NULL DEFAULT 0,
              consent_accepted INTEGER NOT NULL DEFAULT 0,
              alert_threshold INTEGER NOT NULL DEFAULT 75,
              payment_freeze_active INTEGER NOT NULL DEFAULT 0,
              freeze_updated_at INTEGER NOT NULL DEFAULT 0,
              freeze_updated_by TEXT NOT NULL DEFAULT ''
            );
          `);
          for (const p of oldPairs) {
            if (p.user_id && p.pair_code && Number(p.pair_expires_at || 0) > now) {
              const cHash = sha256Hex(String(p.pair_code).trim().toUpperCase());
              db.prepare(
                'INSERT OR IGNORE INTO guardian_invitations (id, protected_user_id, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)'
              ).run(randomUUID(), p.user_id, cHash, Number(p.pair_expires_at), now);
            }
            const protEnc = keyRing.isEncrypted(p.protected_name)
              ? p.protected_name
              : enc(p.protected_name || (p.user_id ? 'Protected Account' : 'Guest Demo'), `guardian_pairings:protected_name:${p.owner_key}`);
            const guardEnc = keyRing.isEncrypted(p.guardian_name)
              ? p.guardian_name
              : enc(p.guardian_name || 'Not Paired', `guardian_pairings:guardian_name:${p.owner_key}`);
            db.prepare(
              `INSERT INTO guardian_pairings_v4
               (owner_key, user_id, protected_name, guardian_name, paired, consent_accepted, alert_threshold, payment_freeze_active, freeze_updated_at, freeze_updated_by)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, '')`
            ).run(
              p.owner_key,
              p.user_id || null,
              protEnc,
              guardEnc,
              p.paired ? 1 : 0,
              p.consent_accepted ? 1 : 0,
              Number.isFinite(p.alert_threshold) ? p.alert_threshold : 75,
              p.payment_freeze_active ? 1 : 0
            );
          }
          db.exec('DROP TABLE guardian_pairings; ALTER TABLE guardian_pairings_v4 RENAME TO guardian_pairings;');
        }

        const glCols = getTableColumns('guardian_links');
        if (glCols.includes('guardian_token') && !glCols.includes('token_hash')) {
          const oldLinks = db.prepare('SELECT * FROM guardian_links').all();
          db.exec(`
            CREATE TABLE guardian_links_v4 (
              guardian_user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
              protected_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
              guardian_name TEXT NOT NULL,
              token_hash TEXT NOT NULL,
              consent_accepted INTEGER NOT NULL DEFAULT 1,
              consented_at INTEGER NOT NULL DEFAULT 0,
              revoked INTEGER NOT NULL DEFAULT 0,
              revoked_at INTEGER NOT NULL DEFAULT 0,
              created_at INTEGER NOT NULL
            );
          `);
          for (const l of oldLinks) {
            const gNameEnc = keyRing.isEncrypted(l.guardian_name)
              ? l.guardian_name
              : enc(l.guardian_name, `guardian_links:guardian_name:${l.guardian_user_id}`);
            db.prepare(
              `INSERT INTO guardian_links_v4
               (guardian_user_id, protected_user_id, guardian_name, token_hash, consent_accepted, consented_at, revoked, revoked_at, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
            ).run(
              l.guardian_user_id,
              l.protected_user_id,
              gNameEnc,
              sha256Hex(String(l.guardian_token || '')),
              l.consent_accepted ? 1 : 0,
              Number(l.created_at || now),
              l.revoked ? 1 : 0,
              l.revoked ? now : 0,
              Number(l.created_at || now)
            );
          }
          db.exec('DROP TABLE guardian_links; ALTER TABLE guardian_links_v4 RENAME TO guardian_links;');
          db.exec('CREATE INDEX IF NOT EXISTS idx_links_protected ON guardian_links(protected_user_id);');
        }

        const gaCols = getTableColumns('guardian_alerts');
        if (!gaCols.includes('dedup_hash')) {
          db.exec("ALTER TABLE guardian_alerts ADD COLUMN dedup_hash TEXT NOT NULL DEFAULT '';");
        }
        const rrCols = getTableColumns('radar_reports');
        if (!rrCols.includes('identifier_hmac')) {
          db.exec("ALTER TABLE radar_reports ADD COLUMN identifier_hmac TEXT NOT NULL DEFAULT '';");
        }

        createV4BaseTables();
        const mfaCols = getTableColumns('user_mfa');
        if (!mfaCols.includes('pending_session_id')) {
          db.exec("ALTER TABLE user_mfa ADD COLUMN pending_session_id TEXT NOT NULL DEFAULT '';");
        }
        db.exec('PRAGMA user_version = 3;');
      });
    } finally {
      db.exec('PRAGMA foreign_keys = ON;');
    }

    rotateEncryptionKeys();
  }

  runMigrations();

  const normalizeSeed = seedRadar.map((r) => ({
    ...r,
    demo: true,
    status: r.status || 'Illustrative demo record',
    moderationStatus: 'demo'
  }));

  function ownerKeyFor(sessionRow) {
    return sessionRow.user_id ? `user:${sessionRow.user_id}` : `guest:${sessionRow.id}`;
  }

  function deleteGuestData(guestOwnerKey) {
    db.prepare('DELETE FROM guardian_alerts WHERE owner_key = ?').run(guestOwnerKey);
    db.prepare('DELETE FROM guardian_pairings WHERE owner_key = ?').run(guestOwnerKey);
    db.prepare('DELETE FROM radar_reports WHERE owner_key = ?').run(guestOwnerKey);
    db.prepare('DELETE FROM gym_completed WHERE owner_key = ?').run(guestOwnerKey);
  }

  function pruneExpiredSessions() {
    const now = Date.now();
    const expired = db
      .prepare('SELECT id, user_id FROM sessions WHERE idle_expires_at <= ? OR abs_expires_at <= ? OR revoked = 1')
      .all(now, now);
    if (expired.length === 0) return [];
    withTx(() => {
      for (const s of expired) {
        if (!s.user_id) deleteGuestData(`guest:${s.id}`);
        db.prepare('DELETE FROM sessions WHERE id = ?').run(s.id);
      }
    });
    return expired.map((s) => s.id);
  }

  function cleanupRetentionData({
    now = Date.now(),
    auditRetentionMs = 30 * 86400000,
    invitationRetentionMs = 86400000
  } = {}) {
    let counts = { sessions: 0, invitations: 0, throttles: 0, history: 0, audit: 0 };
    withTx(() => {
      const expSessions = db
        .prepare('SELECT id, user_id FROM sessions WHERE idle_expires_at <= ? OR abs_expires_at <= ? OR revoked = 1')
        .all(now, now);
      for (const s of expSessions) {
        if (!s.user_id) deleteGuestData(`guest:${s.id}`);
        db.prepare('DELETE FROM sessions WHERE id = ?').run(s.id);
      }
      counts.sessions = expSessions.length;

      const invDel = db
        .prepare(
          'DELETE FROM guardian_invitations WHERE (used_at IS NOT NULL AND used_at < ?) OR (revoked_at IS NOT NULL AND revoked_at < ?) OR expires_at < ?'
        )
        .run(now - invitationRetentionMs, now - invitationRetentionMs, now - 3600000);
      counts.invitations = invDel.changes || 0;

      const thDel = db
        .prepare('DELETE FROM login_throttles WHERE locked_until <= ? AND (? - first_fail_at) > ?')
        .run(now, now, loginWindowMs);
      counts.throttles = thDel.changes || 0;

      const userRows = db.prepare('SELECT id, history_retention_days FROM users').all();
      for (const u of userRows) {
        const days = ALLOWED_RETENTION_DAYS.has(u.history_retention_days) ? u.history_retention_days : 30;
        const cutoffIso = new Date(now - days * 86400000).toISOString();
        const hDel = db.prepare('DELETE FROM scan_history WHERE user_id = ? AND created_at < ?').run(u.id, cutoffIso);
        counts.history += hDel.changes || 0;
      }

      const auditCutoffIso = new Date(now - auditRetentionMs).toISOString();
      const aDel1 = db.prepare('DELETE FROM security_audit_logs WHERE created_at < ?').run(auditCutoffIso);
      const aDel2 = db
        .prepare(
          `DELETE FROM security_audit_logs WHERE id NOT IN (SELECT id FROM security_audit_logs ORDER BY rowid DESC LIMIT ${MAX_AUDIT_ROWS})`
        )
        .run();
      counts.audit = (aDel1.changes || 0) + (aDel2.changes || 0);
    });
    return counts;
  }

  function ensureOwnerPairing(ownerKey, userId = null, protectedName = null) {
    const existing = db.prepare('SELECT * FROM guardian_pairings WHERE owner_key = ?').get(ownerKey);
    if (existing) return existing;
    const defaultProt = userId ? protectedName || 'Protected Account' : 'Protected Demo User';
    const defaultGuard = userId ? 'Not Paired' : 'Demo Guardian';
    const pName = enc(defaultProt, `guardian_pairings:protected_name:${ownerKey}`);
    const gName = enc(defaultGuard, `guardian_pairings:guardian_name:${ownerKey}`);
    db.prepare(
      'INSERT INTO guardian_pairings (owner_key, user_id, protected_name, guardian_name) VALUES (?, ?, ?, ?)'
    ).run(ownerKey, userId, pName, gName);
    return db.prepare('SELECT * FROM guardian_pairings WHERE owner_key = ?').get(ownerKey);
  }

  function formatSessionView(row, userRow = null) {
    const oKey = ownerKeyFor(row);
    const displayName = userRow ? dec(userRow.display_name, `users:display_name:${userRow.id}`) : null;
    ensureOwnerPairing(oKey, row.user_id || null, displayName);
    const mfaRow = userRow ? db.prepare('SELECT enabled FROM user_mfa WHERE user_id = ?').get(userRow.id) : null;
    const mfaPending = Boolean(!row.user_id && row.mfa_pending_user_id && row.mfa_challenge_expires_at > Date.now());
    const retentionDays = userRow && ALLOWED_RETENTION_DAYS.has(userRow.history_retention_days) ? userRow.history_retention_days : 30;
    return {
      id: row.id,
      ownerKey: oKey,
      userId: row.user_id || null,
      user: userRow
        ? {
            username: userRow.username,
            displayName,
            mfaEnabled: Boolean(mfaRow?.enabled),
            historyRetentionDays: retentionDays
          }
        : null,
      isAuthenticated: Boolean(row.user_id && userRow),
      mfaPending,
      mfaPendingUserId: mfaPending ? row.mfa_pending_user_id : null,
      consentExternalAi: Boolean(row.consent_external_ai),
      consentSafeBrowsing: Boolean(row.consent_safe_browsing),
      saveHistory: Boolean(row.user_id && row.save_history),
      preferredLang: row.preferred_lang,
      gymScore: userRow ? Number(userRow.gym_score ?? 500) : Number(row.gym_score ?? 500),
      idleExpiresAt: row.idle_expires_at,
      absExpiresAt: row.abs_expires_at,
      expiresAt: Math.min(row.idle_expires_at, row.abs_expires_at)
    };
  }

  function getSessionIfValid(rawSid, { touch = true } = {}) {
    pruneExpiredSessions();
    if (!rawSid || typeof rawSid !== 'string') return null;
    const sidHash = sha256Hex(rawSid);
    const row = db.prepare('SELECT * FROM sessions WHERE sid_hash = ? AND revoked = 0').get(sidHash);
    const now = Date.now();
    if (!row || now >= row.idle_expires_at || now >= row.abs_expires_at) {
      if (row) {
        withTx(() => {
          if (!row.user_id) deleteGuestData(`guest:${row.id}`);
          db.prepare('DELETE FROM sessions WHERE id = ?').run(row.id);
        });
      }
      return null;
    }

    const userRow = row.user_id
      ? db.prepare('SELECT id, username, display_name, gym_score, history_retention_days FROM users WHERE id = ?').get(row.user_id)
      : null;
    if (row.user_id && !userRow) {
      db.prepare('DELETE FROM sessions WHERE id = ?').run(row.id);
      return null;
    }

    if (touch) {
      const nextIdle = Math.min(row.abs_expires_at, now + effectiveIdleTtlMs);
      db.prepare('UPDATE sessions SET last_seen_at = ?, idle_expires_at = ? WHERE id = ?').run(now, nextIdle, row.id);
      row.last_seen_at = now;
      row.idle_expires_at = nextIdle;
    }
    return formatSessionView(row, userRow);
  }

  function isSessionIdActive(sessionId) {
    if (!sessionId) return false;
    const now = Date.now();
    const row = db
      .prepare('SELECT id, user_id, idle_expires_at, abs_expires_at, revoked FROM sessions WHERE id = ?')
      .get(sessionId);
    if (!row || row.revoked === 1 || now >= row.idle_expires_at || now >= row.abs_expires_at) {
      return false;
    }
    if (row.user_id) {
      const u = db.prepare('SELECT 1 FROM users WHERE id = ?').get(row.user_id);
      if (!u) return false;
    }
    return true;
  }

  function enforceMaxUserSessions(userId) {
    if (!userId) return [];
    const active = db
      .prepare('SELECT id FROM sessions WHERE user_id = ? AND revoked = 0 ORDER BY last_seen_at DESC')
      .all(userId);
    const evicted = [];
    for (let i = MAX_ACTIVE_SESSIONS_PER_USER; i < active.length; i++) {
      db.prepare('DELETE FROM sessions WHERE id = ?').run(active[i].id);
      evicted.push(active[i].id);
    }
    return evicted;
  }

  function createSession({
    userId = null,
    mfaPendingUserId = null,
    mfaChallengeExpiresAt = 0,
    mfaVerifiedAt = 0,
    ttlMs = null,
    userAgent = ''
  } = {}) {
    pruneExpiredSessions();
    const rawSid = randomBytes(32).toString('hex');
    const sidHash = sha256Hex(rawSid);
    const id = randomUUID();
    const now = Date.now();
    const idleMs = ttlMs !== null ? Math.max(50, Number(ttlMs)) : effectiveIdleTtlMs;
    const absMs = ttlMs !== null ? Math.max(50, Number(ttlMs)) : effectiveAbsTtlMs;
    const idleExpiresAt = now + idleMs;
    const absExpiresAt = now + absMs;
    const uaHint = String(userAgent || '').replace(/[\r\n\x00-\x1f]/g, '').slice(0, 120);

    withTx(() => {
      db.prepare(
        `INSERT INTO sessions
         (id, sid_hash, user_id, mfa_pending_user_id, mfa_challenge_expires_at, mfa_verified_at, consent_external_ai, consent_safe_browsing, save_history, preferred_lang, gym_score, created_at, last_seen_at, idle_expires_at, abs_expires_at, user_agent_hint, revoked)
         VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, ?, 500, ?, ?, ?, ?, ?, 0)`
      ).run(
        id,
        sidHash,
        userId || null,
        mfaPendingUserId || null,
        mfaChallengeExpiresAt || 0,
        mfaVerifiedAt || 0,
        'en',
        now,
        now,
        idleExpiresAt,
        absExpiresAt,
        uaHint
      );
      if (userId) enforceMaxUserSessions(userId);
    });

    const row = db.prepare('SELECT * FROM sessions WHERE id = ?').get(id);
    const userRow = userId
      ? db.prepare('SELECT id, username, display_name, gym_score, history_retention_days FROM users WHERE id = ?').get(userId)
      : null;
    const view = formatSessionView(row, userRow);
    return { ...view, newCookieSid: rawSid };
  }

  function rotateSession(
    oldRawSid,
    { userId = null, mfaPendingUserId = null, mfaChallengeExpiresAt = 0, mfaVerifiedAt = 0, preservePrefs = false, ttlMs = null, userAgent = '' } = {}
  ) {
    return withTx(() => {
      let prev = null;
      let revokedSessionId = null;
      if (oldRawSid) {
        const oldHash = sha256Hex(oldRawSid);
        prev = db.prepare('SELECT * FROM sessions WHERE sid_hash = ?').get(oldHash) || null;
        if (prev) {
          revokedSessionId = prev.id;
          if (!prev.user_id && !preservePrefs) {
            deleteGuestData(`guest:${prev.id}`);
          }
          db.prepare('DELETE FROM sessions WHERE id = ?').run(prev.id);
        }
      }

      const rawSid = randomBytes(32).toString('hex');
      const sidHash = sha256Hex(rawSid);
      const id = randomUUID();
      const now = Date.now();
      const idleMs = ttlMs !== null ? Math.max(50, Number(ttlMs)) : effectiveIdleTtlMs;
      const absMs = ttlMs !== null ? Math.max(50, Number(ttlMs)) : effectiveAbsTtlMs;
      const uaHint = String(userAgent || prev?.user_agent_hint || '').replace(/[\r\n\x00-\x1f]/g, '').slice(0, 120);

      db.prepare(
        `INSERT INTO sessions
         (id, sid_hash, user_id, mfa_pending_user_id, mfa_challenge_expires_at, mfa_verified_at, consent_external_ai, consent_safe_browsing, save_history, preferred_lang, gym_score, created_at, last_seen_at, idle_expires_at, abs_expires_at, user_agent_hint, revoked)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 500, ?, ?, ?, ?, ?, 0)`
      ).run(
        id,
        sidHash,
        userId || null,
        mfaPendingUserId || null,
        mfaChallengeExpiresAt || 0,
        mfaVerifiedAt || 0,
        preservePrefs && prev ? prev.consent_external_ai : 0,
        preservePrefs && prev ? prev.consent_safe_browsing : 0,
        preservePrefs && prev && userId ? prev.save_history : 0,
        prev?.preferred_lang || 'en',
        now,
        now,
        now + idleMs,
        now + absMs,
        uaHint
      );

      if (userId) enforceMaxUserSessions(userId);
      const row = db.prepare('SELECT * FROM sessions WHERE id = ?').get(id);
      const userRow = userId
        ? db.prepare('SELECT id, username, display_name, gym_score, history_retention_days FROM users WHERE id = ?').get(userId)
        : null;
      const view = formatSessionView(row, userRow);
      return { ...view, newCookieSid: rawSid, revokedSessionId };
    });
  }

  function invalidateSession(rawSid) {
    if (!rawSid) return null;
    const oldHash = sha256Hex(rawSid);
    return withTx(() => {
      const prev = db.prepare('SELECT id, user_id FROM sessions WHERE sid_hash = ?').get(oldHash);
      if (!prev) return null;
      if (!prev.user_id) deleteGuestData(`guest:${prev.id}`);
      db.prepare('DELETE FROM sessions WHERE id = ?').run(prev.id);
      return prev.id;
    });
  }

  function listUserSessions(sess) {
    if (!sess?.isAuthenticated || !sess.userId) return [];
    pruneExpiredSessions();
    const rows = db
      .prepare(
        'SELECT id, created_at, last_seen_at, idle_expires_at, abs_expires_at, user_agent_hint FROM sessions WHERE user_id = ? AND revoked = 0 ORDER BY last_seen_at DESC'
      )
      .all(sess.userId);
    return rows.map((r) => ({
      id: r.id,
      current: r.id === sess.id,
      createdAt: new Date(r.created_at).toISOString(),
      lastSeenAt: new Date(r.last_seen_at).toISOString(),
      idleExpiresAt: new Date(r.idle_expires_at).toISOString(),
      absExpiresAt: new Date(r.abs_expires_at).toISOString(),
      clientHint: r.user_agent_hint || 'Unknown client'
    }));
  }

  function revokeUserSession(sess, { sessionId = null, allOthers = false, all = false } = {}) {
    if (!sess?.isAuthenticated || !sess.userId) return { revokedIds: [] };
    return withTx(() => {
      const revokedIds = [];
      if (all) {
        const rows = db.prepare('SELECT id FROM sessions WHERE user_id = ?').all(sess.userId);
        for (const r of rows) revokedIds.push(r.id);
        db.prepare('DELETE FROM sessions WHERE user_id = ?').run(sess.userId);
      } else if (allOthers) {
        const rows = db.prepare('SELECT id FROM sessions WHERE user_id = ? AND id != ?').all(sess.userId, sess.id);
        for (const r of rows) revokedIds.push(r.id);
        db.prepare('DELETE FROM sessions WHERE user_id = ? AND id != ?').run(sess.userId, sess.id);
      } else if (sessionId) {
        const target = db.prepare('SELECT id FROM sessions WHERE id = ? AND user_id = ?').get(sessionId, sess.userId);
        if (!target) return { notFound: true, revokedIds: [] };
        revokedIds.push(target.id);
        db.prepare('DELETE FROM sessions WHERE id = ? AND user_id = ?').run(sessionId, sess.userId);
      }
      return { revokedIds };
    });
  }

  // --- Auth Operations (Bounded Concurrency + Atomic Throttling + Exact Passwords + MFA) ---
  async function registerUser({ username, displayName, password }) {
    const normUser = String(username || '').trim().toLowerCase();
    if (!/^[a-z0-9._-]{3,32}$/.test(normUser)) {
      return { error: 'Username must be 3-32 characters (letters, digits, ., _, -).' };
    }
    if (typeof password !== 'string' || password.includes('\0') || password.length < 8 || password.length > 128) {
      return { error: 'Password must be 8-128 characters.' };
    }
    if (isWeakPassword(password, normUser)) {
      return { error: 'Choose a stronger password that is not common or equal to your username.' };
    }

    const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(normUser);
    if (existing) {
      await runHash(() => dummyVerifyPassword(password));
      return { error: 'Registration could not be completed with those details.' };
    }

    const id = randomUUID();
    const cleanDisplay = String(displayName || normUser).trim().slice(0, 60) || normUser;
    const passwordHash = await runHash(() => hashPassword(password));
    const encDisplay = enc(cleanDisplay, `users:display_name:${id}`);

    try {
      withTx(() => {
        db.prepare(
          'INSERT INTO users (id, username, display_name, password_hash, gym_score, history_retention_days, created_at) VALUES (?, ?, ?, ?, 500, 30, ?)'
        ).run(id, normUser, encDisplay, passwordHash, Date.now());
        ensureOwnerPairing(`user:${id}`, id, cleanDisplay);
      });
    } catch {
      return { error: 'Registration could not be completed with those details.' };
    }

    return { user: { id, username: normUser, displayName: cleanDisplay } };
  }

  function recordAtomicThrottleFailure(throttleKey, now = Date.now()) {
    return withTx(() => {
      const cur = db.prepare('SELECT * FROM login_throttles WHERE username_hash = ?').get(throttleKey);
      if (cur && cur.locked_until > now) {
        return {
          throttled: true,
          retryAfterSec: Math.max(1, Math.ceil((cur.locked_until - now) / 1000))
        };
      }
      const winActive = cur && now - cur.first_fail_at <= loginWindowMs;
      const nextCount = winActive ? cur.fail_count + 1 : 1;
      const firstFail = winActive ? cur.first_fail_at : now;
      const lockedUntil = nextCount >= loginMaxFailures ? now + loginLockoutMs : 0;

      db.prepare(
        `INSERT INTO login_throttles (username_hash, fail_count, first_fail_at, locked_until, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(username_hash) DO UPDATE SET
           fail_count = excluded.fail_count,
           first_fail_at = excluded.first_fail_at,
           locked_until = excluded.locked_until,
           updated_at = excluded.updated_at`
      ).run(throttleKey, nextCount, firstFail, lockedUntil, now);

      if (lockedUntil > now) {
        return {
          throttled: true,
          retryAfterSec: Math.max(1, Math.ceil((lockedUntil - now) / 1000))
        };
      }
      return { throttled: false };
    });
  }

  async function authenticateUser({ username, password }) {
    const normUser = String(username || '').trim().toLowerCase();
    const uHash = keyRing.blindIndex(`login:${normUser}`);
    const now0 = Date.now();

    const preThrottle = db.prepare('SELECT locked_until FROM login_throttles WHERE username_hash = ?').get(uHash);
    if (preThrottle && preThrottle.locked_until > now0) {
      return {
        throttled: true,
        retryAfterSec: Math.max(1, Math.ceil((preThrottle.locked_until - now0) / 1000)),
        error: 'Too many failed sign-in attempts. Retry shortly.'
      };
    }

    const userRow = db.prepare('SELECT * FROM users WHERE username = ?').get(normUser);
    const ok = await runHash(async () => {
      if (!userRow) {
        await dummyVerifyPassword(password);
        return false;
      }
      return verifyPassword(password, userRow.password_hash);
    });

    const now1 = Date.now();
    if (!ok) {
      const thRes = recordAtomicThrottleFailure(uHash, now1);
      if (thRes.throttled) {
        return {
          throttled: true,
          retryAfterSec: thRes.retryAfterSec,
          error: 'Too many failed sign-in attempts. Retry shortly.'
        };
      }
      return { error: 'Invalid username or password.' };
    }

    // Re-check lockout atomically on commit so concurrent bursts cannot slip through after lockout
    const commitOutcome = withTx(() => {
      const cur = db.prepare('SELECT locked_until FROM login_throttles WHERE username_hash = ?').get(uHash);
      if (cur && cur.locked_until > now1) {
        return {
          throttled: true,
          retryAfterSec: Math.max(1, Math.ceil((cur.locked_until - now1) / 1000))
        };
      }
      db.prepare('DELETE FROM login_throttles WHERE username_hash = ?').run(uHash);
      return { throttled: false };
    });

    if (commitOutcome.throttled) {
      return {
        throttled: true,
        retryAfterSec: commitOutcome.retryAfterSec,
        error: 'Too many failed sign-in attempts. Retry shortly.'
      };
    }

    if (needsPasswordRehash(userRow.password_hash)) {
      const upgraded = await runHash(() => hashPassword(password));
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(upgraded, userRow.id);
    }

    const mfaRow = db.prepare('SELECT enabled FROM user_mfa WHERE user_id = ?').get(userRow.id);
    const displayName = dec(userRow.display_name, `users:display_name:${userRow.id}`);
    ensureOwnerPairing(`user:${userRow.id}`, userRow.id, displayName);
    return {
      user: { id: userRow.id, username: userRow.username, displayName },
      mfaRequired: Boolean(mfaRow?.enabled)
    };
  }

  // --- Optional TOTP MFA & Recovery Codes ---
  function getMfaStatus(sess) {
    if (!sess?.isAuthenticated) return { enabled: false, recoveryCodesRemaining: 0 };
    const row = db.prepare('SELECT enabled FROM user_mfa WHERE user_id = ?').get(sess.userId);
    const rem = db
      .prepare('SELECT COUNT(*) AS cnt FROM user_mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL')
      .get(sess.userId).cnt;
    return { enabled: Boolean(row?.enabled), recoveryCodesRemaining: rem };
  }

  function isLiveAuthenticatedSession(sess) {
    if (!sess?.isAuthenticated || !sess.id || !sess.userId) return false;
    const now = Date.now();
    const row = db
      .prepare('SELECT id, user_id, idle_expires_at, abs_expires_at, revoked FROM sessions WHERE id = ?')
      .get(sess.id);
    if (!row || row.revoked === 1 || row.user_id !== sess.userId || now >= row.idle_expires_at || now >= row.abs_expires_at) {
      return false;
    }
    return Boolean(db.prepare('SELECT 1 FROM users WHERE id = ?').get(sess.userId));
  }

  async function startMfaEnrollment(sess, passwordOrOpts) {
    const password = typeof passwordOrOpts === 'string' ? passwordOrOpts : passwordOrOpts?.password;
    const currentCode = typeof passwordOrOpts === 'object' && passwordOrOpts ? String(passwordOrOpts.currentCode || '') : '';
    if (!isLiveAuthenticatedSession(sess)) return { error: 'Authentication required.' };
    const userRow = db.prepare('SELECT id, username, password_hash FROM users WHERE id = ?').get(sess.userId);
    if (!userRow) return { error: 'Account not found.' };
    const ok = await runHash(() => verifyPassword(password, userRow.password_hash));
    if (!ok) return { forbidden: true, error: 'Incorrect password confirmation.' };

    const secret = generateTotpSecret(20);
    const now = Date.now();
    const pendingEnc = enc(secret, `user_mfa:pending:${sess.userId}:${sess.id}`);

    const outcome = withTx(() => {
      // Revalidate session + account atomically after async password check
      if (!isLiveAuthenticatedSession(sess)) {
        return { unauthenticated: true, error: 'Session expired or revoked.' };
      }
      const existing = db.prepare('SELECT * FROM user_mfa WHERE user_id = ?').get(sess.userId);
      let consumedRecoveryId = null;
      let usedTotpStep = null;

      if (existing && existing.enabled === 1) {
        if (!currentCode.trim()) {
          return { forbidden: true, error: 'Existing TOTP or unused recovery code required to replace authenticator.' };
        }
        const curSecret = dec(existing.secret_enc, `user_mfa:secret:${sess.userId}`);
        const curTotp = verifyTotpCode(curSecret, currentCode, { nowMs: now, lastUsedStep: existing.last_used_step });
        if (curTotp.valid) {
          usedTotpStep = curTotp.step;
        } else {
          const normRc = currentCode.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
          const rcMatch =
            normRc.length >= 8
              ? db
                  .prepare('SELECT id FROM user_mfa_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
                  .get(sess.userId, sha256Hex(normRc))
              : null;
          if (!rcMatch) {
            return { forbidden: true, error: 'Invalid existing TOTP or recovery code for MFA replacement.' };
          }
          consumedRecoveryId = rcMatch.id;
        }
      }

      if (consumedRecoveryId) {
        const upd = db
          .prepare('UPDATE user_mfa_recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL')
          .run(now, consumedRecoveryId);
        if (upd.changes !== 1) return { forbidden: true, error: 'Recovery code already consumed.' };
      } else if (usedTotpStep !== null) {
        db.prepare('UPDATE user_mfa SET last_used_step = ? WHERE user_id = ?').run(usedTotpStep, sess.userId);
      }

      db.prepare(
        `INSERT INTO user_mfa (user_id, enabled, secret_enc, pending_secret_enc, pending_session_id, pending_expires_at, last_used_step, updated_at)
         VALUES (?, 0, '', ?, ?, ?, -1, ?)
         ON CONFLICT(user_id) DO UPDATE SET
           pending_secret_enc = excluded.pending_secret_enc,
           pending_session_id = excluded.pending_session_id,
           pending_expires_at = excluded.pending_expires_at,
           updated_at = excluded.updated_at`
      ).run(sess.userId, pendingEnc, sess.id, now + MFA_ENROLL_TTL_MS, now);
      return { ok: true };
    });

    if (outcome.error) return outcome;
    return {
      secret,
      otpauthUri: buildOtpAuthUri({ secret, username: userRow.username }),
      expiresAt: now + MFA_ENROLL_TTL_MS
    };
  }

  function verifyMfaEnrollment(sess, code) {
    if (!isLiveAuthenticatedSession(sess)) return { error: 'Authentication required.' };
    const now = Date.now();
    return withTx(() => {
      if (!isLiveAuthenticatedSession(sess)) return { error: 'Session expired or revoked.' };
      const mfa = db.prepare('SELECT * FROM user_mfa WHERE user_id = ?').get(sess.userId);
      if (!mfa || !mfa.pending_secret_enc || now > mfa.pending_expires_at) {
        return { error: 'No active MFA enrollment challenge. Start enrollment again.' };
      }
      if (mfa.pending_session_id !== sess.id) {
        return { error: 'MFA enrollment must be completed from the session that initiated it.' };
      }
      const secret = dec(mfa.pending_secret_enc, `user_mfa:pending:${sess.userId}:${sess.id}`);
      const check = verifyTotpCode(secret, code, { nowMs: now, lastUsedStep: -1 });
      if (!check.valid) return { error: 'Invalid authenticator verification code.' };

      const recoveryCodes = generateRecoveryCodes(8);
      const secretEnc = enc(secret, `user_mfa:secret:${sess.userId}`);
      db.prepare(
        'UPDATE user_mfa SET enabled = 1, secret_enc = ?, pending_secret_enc = ?, pending_session_id = ?, pending_expires_at = 0, last_used_step = ?, updated_at = ? WHERE user_id = ?'
      ).run(secretEnc, '', '', check.step, now, sess.userId);
      db.prepare('DELETE FROM user_mfa_recovery_codes WHERE user_id = ?').run(sess.userId);
      for (const rc of recoveryCodes) {
        db.prepare(
          'INSERT INTO user_mfa_recovery_codes (id, user_id, code_hash, used_at, created_at) VALUES (?, ?, ?, NULL, ?)'
        ).run(randomUUID(), sess.userId, sha256Hex(rc.replace(/-/g, '').toUpperCase()), now);
      }
      // Revoke other active sessions upon MFA enable/replacement
      const revokedOtherSessionIds = db
        .prepare('SELECT id FROM sessions WHERE user_id = ? AND id != ?')
        .all(sess.userId, sess.id)
        .map((r) => r.id);
      db.prepare('DELETE FROM sessions WHERE user_id = ? AND id != ?').run(sess.userId, sess.id);

      return { enabled: true, recoveryCodes, revokedOtherSessionIds };
    });
  }

  function verifyMfaChallenge(sess, code) {
    if (!sess?.mfaPending || !sess.mfaPendingUserId) {
      return { error: 'No active MFA challenge for this session.' };
    }
    const userId = sess.mfaPendingUserId;
    const thKey = keyRing.blindIndex(`mfa:${userId}`);
    const now = Date.now();
    const curTh = db.prepare('SELECT locked_until FROM login_throttles WHERE username_hash = ?').get(thKey);
    if (curTh && curTh.locked_until > now) {
      return {
        throttled: true,
        retryAfterSec: Math.max(1, Math.ceil((curTh.locked_until - now) / 1000)),
        error: 'Too many MFA verification attempts. Retry shortly.'
      };
    }

    const userRow = db
      .prepare('SELECT id, username, display_name, gym_score, history_retention_days FROM users WHERE id = ?')
      .get(userId);
    const mfa = db.prepare('SELECT * FROM user_mfa WHERE user_id = ? AND enabled = 1').get(userId);
    if (!userRow || !mfa || !mfa.secret_enc) {
      return { error: 'MFA configuration unavailable.' };
    }

    const secret = dec(mfa.secret_enc, `user_mfa:secret:${userId}`);
    const totpCheck = verifyTotpCode(secret, code, { nowMs: now, lastUsedStep: mfa.last_used_step });
    let usedRecoveryCode = false;

    if (totpCheck.valid) {
      withTx(() => {
        db.prepare('UPDATE user_mfa SET last_used_step = ?, updated_at = ? WHERE user_id = ?').run(
          totpCheck.step,
          now,
          userId
        );
        db.prepare('DELETE FROM login_throttles WHERE username_hash = ?').run(thKey);
      });
    } else {
      const normalizedRecovery = String(code || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
      const rcHash = normalizedRecovery.length >= 8 ? sha256Hex(normalizedRecovery) : '';
      const claimed = rcHash
        ? withTx(() => {
            const match = db
              .prepare('SELECT id FROM user_mfa_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
              .get(userId, rcHash);
            if (!match) return false;
            const upd = db
              .prepare('UPDATE user_mfa_recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL')
              .run(now, match.id);
            if (upd.changes === 1) {
              db.prepare('DELETE FROM login_throttles WHERE username_hash = ?').run(thKey);
              return true;
            }
            return false;
          })
        : false;
      if (!claimed) {
        const thRes = recordAtomicThrottleFailure(thKey, now);
        if (thRes.throttled) {
          return {
            throttled: true,
            retryAfterSec: thRes.retryAfterSec,
            error: 'Too many MFA verification attempts. Retry shortly.'
          };
        }
        return { error: 'Invalid MFA or recovery code.' };
      }
      usedRecoveryCode = true;
    }

    const displayName = dec(userRow.display_name, `users:display_name:${userRow.id}`);
    return {
      verified: true,
      usedRecoveryCode,
      user: { id: userRow.id, username: userRow.username, displayName }
    };
  }

  async function disableMfa(sess, { password, code }) {
    if (!sess?.isAuthenticated) return { error: 'Authentication required.' };
    const userRow = db.prepare('SELECT id, password_hash FROM users WHERE id = ?').get(sess.userId);
    if (!userRow) return { error: 'Account not found.' };
    const pwOk = await runHash(() => verifyPassword(password, userRow.password_hash));
    if (!pwOk) return { forbidden: true, error: 'Incorrect password confirmation.' };

    const mfa = db.prepare('SELECT * FROM user_mfa WHERE user_id = ? AND enabled = 1').get(sess.userId);
    if (!mfa) return { error: 'MFA is not enabled.' };

    const now = Date.now();
    const secret = dec(mfa.secret_enc, `user_mfa:secret:${sess.userId}`);
    const totpCheck = verifyTotpCode(secret, code, { nowMs: now, lastUsedStep: mfa.last_used_step });
    const normalizedRecovery = String(code || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
    const rcMatch =
      !totpCheck.valid && normalizedRecovery.length >= 8
        ? db
            .prepare('SELECT id FROM user_mfa_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
            .get(sess.userId, sha256Hex(normalizedRecovery))
        : null;

    if (!totpCheck.valid && !rcMatch) {
      return { forbidden: true, error: 'Valid TOTP or recovery code required to disable MFA.' };
    }

    const revokedOtherSessionIds = withTx(() => {
      if (!isLiveAuthenticatedSession(sess)) return { unauthenticated: true };
      db.prepare('DELETE FROM user_mfa_recovery_codes WHERE user_id = ?').run(sess.userId);
      db.prepare('DELETE FROM user_mfa WHERE user_id = ?').run(sess.userId);
      const others = db.prepare('SELECT id FROM sessions WHERE user_id = ? AND id != ?').all(sess.userId, sess.id).map((r) => r.id);
      db.prepare('DELETE FROM sessions WHERE user_id = ? AND id != ?').run(sess.userId, sess.id);
      return others;
    });
    if (revokedOtherSessionIds?.unauthenticated) {
      return { error: 'Session expired or revoked before completion.' };
    }

    return { disabled: true, revokedOtherSessionIds };
  }

  async function regenerateMfaRecoveryCodes(sess, { password, code }) {
    if (!sess?.isAuthenticated) return { error: 'Authentication required.' };
    const userRow = db.prepare('SELECT id, password_hash FROM users WHERE id = ?').get(sess.userId);
    if (!userRow) return { error: 'Account not found.' };
    const pwOk = await runHash(() => verifyPassword(password, userRow.password_hash));
    if (!pwOk) return { forbidden: true, error: 'Incorrect password confirmation.' };

    const mfa = db.prepare('SELECT * FROM user_mfa WHERE user_id = ? AND enabled = 1').get(sess.userId);
    if (!mfa) return { error: 'MFA is not enabled.' };
    const now = Date.now();
    const secret = dec(mfa.secret_enc, `user_mfa:secret:${sess.userId}`);
    const totpCheck = verifyTotpCode(secret, code, { nowMs: now, lastUsedStep: mfa.last_used_step });
    if (!totpCheck.valid) return { forbidden: true, error: 'Valid TOTP code required.' };

    const recoveryCodes = generateRecoveryCodes(8);
    const out = withTx(() => {
      if (!isLiveAuthenticatedSession(sess)) return { unauthenticated: true };
      db.prepare('UPDATE user_mfa SET last_used_step = ?, updated_at = ? WHERE user_id = ?').run(
        totpCheck.step,
        now,
        sess.userId
      );
      db.prepare('DELETE FROM user_mfa_recovery_codes WHERE user_id = ?').run(sess.userId);
      for (const rc of recoveryCodes) {
        db.prepare(
          'INSERT INTO user_mfa_recovery_codes (id, user_id, code_hash, used_at, created_at) VALUES (?, ?, ?, NULL, ?)'
        ).run(randomUUID(), sess.userId, sha256Hex(rc.replace(/-/g, '').toUpperCase()), now);
      }
      return { recoveryCodes };
    });
    if (out?.unauthenticated) return { unauthenticated: true, error: 'Session expired or revoked.' };
    return out;
  }

  async function changePassword(sess, { currentPassword, newPassword, mfaCode = '' }) {
    if (!sess?.isAuthenticated) return { error: 'Authentication required.' };
    const userRow = db.prepare('SELECT id, username, password_hash FROM users WHERE id = ?').get(sess.userId);
    if (!userRow) return { error: 'Account not found.' };
    const ok = await runHash(() => verifyPassword(currentPassword, userRow.password_hash));
    if (!ok) return { forbidden: true, error: 'Current password is incorrect.' };
    if (typeof newPassword !== 'string' || newPassword.includes('\0') || newPassword.length < 8 || newPassword.length > 128) {
      return { error: 'New password must be 8-128 characters.' };
    }
    if (isWeakPassword(newPassword, userRow.username)) {
      return { error: 'Choose a stronger password that is not common or equal to your username.' };
    }

    const mfa = db.prepare('SELECT * FROM user_mfa WHERE user_id = ? AND enabled = 1').get(sess.userId);
    let consumedRecoveryId = null;
    let nextStep = null;
    if (mfa) {
      const now = Date.now();
      const secret = dec(mfa.secret_enc, `user_mfa:secret:${sess.userId}`);
      const check = verifyTotpCode(secret, mfaCode, { nowMs: now, lastUsedStep: mfa.last_used_step });
      if (check.valid) {
        nextStep = check.step;
      } else {
        const normRc = String(mfaCode || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
        const rcMatch =
          normRc.length >= 8
            ? db
                .prepare('SELECT id FROM user_mfa_recovery_codes WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
                .get(sess.userId, sha256Hex(normRc))
            : null;
        if (!rcMatch) {
          return { forbidden: true, error: 'Valid TOTP or unused recovery code required to change password.' };
        }
        consumedRecoveryId = rcMatch.id;
      }
    }

    const nextHash = await runHash(() => hashPassword(newPassword));
    const nowWrite = Date.now();
    const revokedOtherSessionIds = withTx(() => {
      if (!isLiveAuthenticatedSession(sess)) return { unauthenticated: true };
      if (consumedRecoveryId) {
        const upd = db
          .prepare('UPDATE user_mfa_recovery_codes SET used_at = ? WHERE id = ? AND used_at IS NULL')
          .run(nowWrite, consumedRecoveryId);
        if (upd.changes !== 1) return { abortedRace: true };
      } else if (nextStep !== null) {
        db.prepare('UPDATE user_mfa SET last_used_step = ? WHERE user_id = ?').run(nextStep, sess.userId);
      }
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(nextHash, sess.userId);
      const others = db.prepare('SELECT id FROM sessions WHERE user_id = ? AND id != ?').all(sess.userId, sess.id).map((r) => r.id);
      db.prepare('DELETE FROM sessions WHERE user_id = ? AND id != ?').run(sess.userId, sess.id);
      return others;
    });
    if (revokedOtherSessionIds?.unauthenticated) {
      return { error: 'Session expired or revoked during password update.' };
    }
    if (revokedOtherSessionIds?.abortedRace) {
      return { forbidden: true, error: 'Recovery code already consumed.' };
    }
    return { changed: true, revokedOtherSessionIds };
  }

  async function deleteUserAccount({ userId, password, sessionId = null }) {
    const userRow = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    if (!userRow) return { error: 'Account not found.' };
    const ok = await runHash(() => verifyPassword(password, userRow.password_hash));
    if (!ok) return { error: 'Incorrect password confirmation.' };

    const ownerKey = `user:${userId}`;
    const result = withTx(() => {
      if (sessionId && !isLiveAuthenticatedSession({ id: sessionId, userId, isAuthenticated: true })) {
        return { unauthenticated: true, error: 'Session expired or revoked during account deletion.' };
      }
      const affectedSessionIds = db.prepare('SELECT id FROM sessions WHERE user_id = ?').all(userId).map((r) => r.id);
      const affectedGuardianUserIds = db
        .prepare('SELECT guardian_user_id FROM guardian_links WHERE protected_user_id = ? AND revoked = 0')
        .all(userId)
        .map((r) => r.guardian_user_id);

      db.prepare('DELETE FROM guardian_alerts WHERE owner_key = ?').run(ownerKey);
      db.prepare('DELETE FROM radar_reports WHERE owner_key = ?').run(ownerKey);
      db.prepare('DELETE FROM gym_completed WHERE owner_key = ?').run(ownerKey);
      db.prepare('DELETE FROM guardian_invitations WHERE protected_user_id = ?').run(userId);
      db.prepare('DELETE FROM guardian_pairings WHERE owner_key = ? OR user_id = ?').run(ownerKey, userId);
      db.prepare('DELETE FROM guardian_links WHERE protected_user_id = ? OR guardian_user_id = ?').run(userId, userId);
      db.prepare('DELETE FROM scan_history WHERE user_id = ?').run(userId);
      db.prepare('DELETE FROM user_mfa_recovery_codes WHERE user_id = ?').run(userId);
      db.prepare('DELETE FROM user_mfa WHERE user_id = ?').run(userId);
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
      db.prepare('DELETE FROM users WHERE id = ?').run(userId);
      return { deleted: true, affectedSessionIds, affectedGuardianUserIds };
    });

    try {
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    } catch {}
    return result;
  }

  function resetSessionData(sess) {
    const oKey = sess.ownerKey;
    withTx(() => {
      db.prepare('DELETE FROM guardian_alerts WHERE owner_key = ?').run(oKey);
      db.prepare('DELETE FROM radar_reports WHERE owner_key = ?').run(oKey);
      db.prepare('DELETE FROM gym_completed WHERE owner_key = ?').run(oKey);
      if (sess.userId) {
        db.prepare('DELETE FROM scan_history WHERE user_id = ?').run(sess.userId);
        db.prepare('UPDATE users SET gym_score = 500 WHERE id = ?').run(sess.userId);
        db.prepare('UPDATE guardian_invitations SET revoked_at = ? WHERE protected_user_id = ? AND used_at IS NULL AND revoked_at IS NULL').run(
          Date.now(),
          sess.userId
        );
        db.prepare('UPDATE guardian_links SET revoked = 1, revoked_at = ? WHERE protected_user_id = ? OR guardian_user_id = ?').run(
          Date.now(),
          sess.userId,
          sess.userId
        );
      }
      db.prepare(
        'UPDATE guardian_pairings SET paired = 0, consent_accepted = 0, payment_freeze_active = 0, alert_threshold = 75 WHERE owner_key = ?'
      ).run(oKey);
      db.prepare(
        'UPDATE sessions SET consent_external_ai = 0, consent_safe_browsing = 0, save_history = 0, gym_score = 500 WHERE id = ?'
      ).run(sess.id);
    });
  }

  function updatePrivacy(sess, { consentExternalAi, consentSafeBrowsing, saveHistory, historyRetentionDays }) {
    return withTx(() => {
      const cur = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sess.id);
      if (!cur) return null;
      const nextAi = typeof consentExternalAi === 'boolean' ? (consentExternalAi ? 1 : 0) : cur.consent_external_ai;
      const nextSb = typeof consentSafeBrowsing === 'boolean' ? (consentSafeBrowsing ? 1 : 0) : cur.consent_safe_browsing;
      const nextHist = sess.isAuthenticated && typeof saveHistory === 'boolean' ? (saveHistory ? 1 : 0) : cur.save_history;
      db.prepare('UPDATE sessions SET consent_external_ai = ?, consent_safe_browsing = ?, save_history = ? WHERE id = ?').run(
        nextAi,
        nextSb,
        nextHist,
        sess.id
      );
      if (sess.isAuthenticated && ALLOWED_RETENTION_DAYS.has(historyRetentionDays)) {
        db.prepare('UPDATE users SET history_retention_days = ? WHERE id = ?').run(historyRetentionDays, sess.userId);
      }
      const updatedRow = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sess.id);
      const userRow = updatedRow.user_id
        ? db.prepare('SELECT id, username, display_name, gym_score, history_retention_days FROM users WHERE id = ?').get(updatedRow.user_id)
        : null;
      return formatSessionView(updatedRow, userRow);
    });
  }

  function exportUserData(sess) {
    if (!sess?.isAuthenticated || !sess.userId) return null;
    const userRow = db
      .prepare('SELECT id, username, display_name, gym_score, history_retention_days, created_at FROM users WHERE id = ?')
      .get(sess.userId);
    if (!userRow) return null;
    const mfa = getMfaStatus(sess);
    return {
      exportedAt: new Date().toISOString(),
      account: {
        username: userRow.username,
        displayName: dec(userRow.display_name, `users:display_name:${userRow.id}`),
        createdAt: new Date(userRow.created_at).toISOString(),
        mfaEnabled: mfa.enabled,
        recoveryCodesRemaining: mfa.recoveryCodesRemaining
      },
      privacy: {
        consentExternalAi: sess.consentExternalAi,
        consentSafeBrowsing: sess.consentSafeBrowsing,
        saveHistory: sess.saveHistory,
        historyRetentionDays: userRow.history_retention_days
      },
      guardian: getGuardianState(sess),
      scanHistory: getScanHistory(sess) || [],
      personalRadarReports: getRadarRecords(sess).filter((r) => !r.demo),
      fraudGym: getGymState(sess)
    };
  }

  // --- Radar ---
  function getRadarRecords(sess, { q = '', type = 'all' } = {}) {
    const ownerKey = sess?.ownerKey;
    const localRows = ownerKey
      ? db
          .prepare("SELECT * FROM radar_reports WHERE owner_key = ? AND moderation_status != 'hidden' ORDER BY last_reported DESC")
          .all(ownerKey)
          .map((r) => ({
            id: r.id,
            type: r.type,
            identifier: dec(r.identifier, `radar_reports:identifier:${r.id}`),
            claimedEntity: dec(r.claimed_entity, `radar_reports:claimed_entity:${r.id}`),
            actualPayee: r.actual_payee,
            category: r.category,
            riskScore: r.risk_score,
            reports24h: r.reports_24h,
            totalReports: r.total_reports,
            city: dec(r.city, `radar_reports:city:${r.id}`),
            summary: dec(r.summary, `radar_reports:summary:${r.id}`),
            lastReported: r.last_reported,
            status: r.status,
            moderationStatus: r.moderation_status,
            provenance: 'Personal session report (not global intelligence)',
            demo: Boolean(r.is_demo)
          }))
      : [];

    const query = String(q || '').toLowerCase();
    return [
      ...localRows,
      ...normalizeSeed.map((r) => ({ ...r, provenance: 'Illustrative demo sample' }))
    ].filter(
      (r) =>
        (type === 'all' || r.type === type) &&
        [r.identifier, r.claimedEntity, r.category, r.summary, r.city].some((v) =>
          String(v || '').toLowerCase().includes(query)
        )
    );
  }

  function addRadarReport(sess, { type, identifier, claimedEntity, city, summary }) {
    const idHmac = keyRing.blindIndex(`${type}:${identifier.toLowerCase()}`);
    const existingLocal = db
      .prepare('SELECT id FROM radar_reports WHERE owner_key = ? AND identifier_hmac = ?')
      .get(sess.ownerKey, idHmac);
    const existingDemo = normalizeSeed.some(
      (r) => r.type === type && String(r.identifier || '').toLowerCase() === identifier.toLowerCase()
    );
    if (existingLocal || existingDemo) return { conflict: true };
    const count = db.prepare('SELECT COUNT(*) AS cnt FROM radar_reports WHERE owner_key = ?').get(sess.ownerKey).cnt;
    if (count >= 100) return { limitReached: true };

    const id = randomUUID();
    const record = {
      id,
      type,
      identifier,
      claimedEntity: redactSensitiveData(claimedEntity || 'Unknown'),
      actualPayee: 'Unverified reporter entry',
      category: 'Unverified personal report',
      riskScore: 40,
      reports24h: 1,
      totalReports: 1,
      city: city || 'Not provided',
      summary: redactSensitiveData(summary),
      lastReported: new Date().toISOString(),
      status: 'Personal session report (unverified)',
      moderationStatus: 'unverified',
      provenance: 'Personal session report (not global intelligence)',
      demo: false
    };

    db.prepare(
      `INSERT INTO radar_reports
       (id, owner_key, type, identifier, identifier_hmac, claimed_entity, actual_payee, category, risk_score, reports_24h, total_reports, city, summary, last_reported, status, moderation_status, is_demo)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`
    ).run(
      record.id,
      sess.ownerKey,
      record.type,
      enc(record.identifier, `radar_reports:identifier:${record.id}`),
      idHmac,
      enc(record.claimedEntity, `radar_reports:claimed_entity:${record.id}`),
      record.actualPayee,
      record.category,
      record.riskScore,
      record.reports24h,
      record.totalReports,
      enc(record.city, `radar_reports:city:${record.id}`),
      enc(record.summary, `radar_reports:summary:${record.id}`),
      record.lastReported,
      record.status,
      record.moderationStatus
    );
    return { record };
  }

  function moderateRadarReport(sess, id, action) {
    const row = db.prepare('SELECT id FROM radar_reports WHERE id = ? AND owner_key = ?').get(id, sess.ownerKey);
    if (!row) return null;
    const nextMod = action === 'approve' ? 'reviewed' : action === 'hide' ? 'hidden' : 'flagged';
    const nextStatus =
      action === 'approve' ? 'Personally reviewed (not global proof)' : action === 'hide' ? 'Hidden by user' : 'Flagged for review';
    db.prepare('UPDATE radar_reports SET moderation_status = ?, status = ? WHERE id = ? AND owner_key = ?').run(
      nextMod,
      nextStatus,
      id,
      sess.ownerKey
    );
    return { id, moderationStatus: nextMod, status: nextStatus };
  }

  // --- Family Guardian ---
  function getActiveGuardianLink(userId) {
    if (!userId) return null;
    return db.prepare('SELECT * FROM guardian_links WHERE guardian_user_id = ? AND revoked = 0').get(userId) || null;
  }

  function isUserAuthorizedForProtected(userId, protectedUserId) {
    if (!userId || !protectedUserId) return false;
    if (userId === protectedUserId) return true;
    const link = db
      .prepare('SELECT 1 FROM guardian_links WHERE guardian_user_id = ? AND protected_user_id = ? AND revoked = 0 AND consent_accepted = 1')
      .get(userId, protectedUserId);
    return Boolean(link);
  }

  function resolveAuthorizedUsersForProtected(protectedUserId) {
    if (!protectedUserId) return [];
    const users = new Set([protectedUserId]);
    const links = db
      .prepare('SELECT guardian_user_id FROM guardian_links WHERE protected_user_id = ? AND revoked = 0 AND consent_accepted = 1')
      .all(protectedUserId);
    for (const l of links) users.add(l.guardian_user_id);
    return [...users];
  }

  function issueGuardianCapability(sess) {
    if (!sess?.isAuthenticated) return { unauthenticated: true };
    const activeLink = getActiveGuardianLink(sess.userId);
    if (!activeLink || !activeLink.consent_accepted || activeLink.revoked !== 0) {
      return { forbidden: true, error: 'Active consented Guardian relationship required.' };
    }
    const capability = keyRing.deriveGuardianSessionProof(
      sess.id,
      sess.userId,
      activeLink.protected_user_id,
      activeLink.created_at
    );
    return { capability, protectedUserId: activeLink.protected_user_id };
  }

  function getGuardianState(sess) {
    if (!sess || !sess.isAuthenticated) {
      return {
        role: 'guest',
        authenticated: false,
        protectedUser: {
          name: 'Guest Demo (Sign in to pair)',
          preferredLang: 'hi',
          paymentFreezeActive: false
        },
        guardian: {
          name: 'Sign in required',
          channel: 'Guest mode (sign in for Family Guardian)',
          autoFreezeThreshold: 75,
          paired: false,
          consentAccepted: false,
          canToggleDemoHold: false,
          hasActiveInvitation: false,
          pairCode: null,
          pairExpiresAt: null,
          pairCodeExpired: false,
          activeLinksCount: 0
        },
        alerts: []
      };
    }

    const activeLink = getActiveGuardianLink(sess.userId);
    const targetUserId = activeLink ? activeLink.protected_user_id : sess.userId;
    const targetOwnerKey = `user:${targetUserId}`;
    const targetUserRow = db.prepare('SELECT display_name FROM users WHERE id = ?').get(targetUserId);
    const targetDisplay = targetUserRow ? dec(targetUserRow.display_name, `users:display_name:${targetUserId}`) : sess.user?.displayName;
    const pair = ensureOwnerPairing(targetOwnerKey, targetUserId, targetDisplay);
    const activeGuardians = db
      .prepare('SELECT guardian_user_id, guardian_name, created_at FROM guardian_links WHERE protected_user_id = ? AND revoked = 0')
      .all(targetUserId);

    const alerts = db
      .prepare('SELECT * FROM guardian_alerts WHERE owner_key = ? ORDER BY timestamp DESC LIMIT 15')
      .all(targetOwnerKey)
      .map((a) => ({
        id: a.id,
        timestamp: a.timestamp,
        source: a.source,
        riskScore: a.risk_score,
        verdict: a.verdict,
        target: redactSensitiveData(dec(a.target, `guardian_alerts:target:${a.id}`)),
        reason: redactSensitiveData(dec(a.reason, `guardian_alerts:reason:${a.id}`)),
        actionTaken: a.action_taken
      }));

    const isRemoteGuardian = Boolean(activeLink && activeLink.protected_user_id !== sess.userId);
    const now = Date.now();
    const activeInv = !isRemoteGuardian
      ? db
          .prepare(
            'SELECT id, expires_at FROM guardian_invitations WHERE protected_user_id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT 1'
          )
          .get(sess.userId, now)
      : null;

    const protectedDisplay = dec(pair.protected_name, `guardian_pairings:protected_name:${targetOwnerKey}`);
    const guardianDisplay = activeLink
      ? dec(activeLink.guardian_name, `guardian_links:guardian_name:${activeLink.guardian_user_id}`)
      : dec(pair.guardian_name, `guardian_pairings:guardian_name:${targetOwnerKey}`);

    return {
      role: isRemoteGuardian ? 'guardian' : 'protected',
      authenticated: true,
      protectedUser: {
        name: protectedDisplay,
        preferredLang: 'hi',
        paymentFreezeActive: Boolean(pair.payment_freeze_active)
      },
      guardian: {
        name: guardianDisplay,
        channel:
          pair.paired || activeGuardians.length > 0
            ? 'Authenticated live SSE stream'
            : 'Ready to pair (Account signed in)',
        autoFreezeThreshold: pair.alert_threshold,
        paired: Boolean(pair.paired || activeGuardians.length > 0),
        consentAccepted: Boolean(activeLink ? activeLink.consent_accepted : pair.consent_accepted),
        canToggleDemoHold: true,
        hasActiveInvitation: Boolean(activeInv),
        pairCode: null,
        pairExpiresAt: activeInv ? activeInv.expires_at : null,
        pairCodeExpired: !isRemoteGuardian && !activeInv,
        activeLinksCount: activeGuardians.length
      },
      alerts
    };
  }

  function createPairingCode(sess, protectedName, ttlMs = 10 * 60 * 1000) {
    if (!sess?.isAuthenticated) return { error: 'Authentication required for Family Guardian pairing.' };
    if (getActiveGuardianLink(sess.userId)) {
      return { forbidden: true, error: 'Revoke your active Guardian link before acting as a Protected Device.' };
    }
    const now = Date.now();
    const boundedTtl = Math.max(1, Math.min(MAX_INVITATION_TTL_MS, Number(ttlMs) || 600000));
    const expiresAt = now + boundedTtl;
    const code = generateHighEntropyCode(6);
    const codeHash = sha256Hex(code);
    const chosenName = String(protectedName || '').trim() || sess.user?.displayName || sess.user?.username || 'Protected Account';

    withTx(() => {
      ensureOwnerPairing(sess.ownerKey, sess.userId, chosenName);
      db.prepare('UPDATE guardian_pairings SET protected_name = ? WHERE owner_key = ?').run(
        enc(chosenName, `guardian_pairings:protected_name:${sess.ownerKey}`),
        sess.ownerKey
      );
      db.prepare(
        'UPDATE guardian_invitations SET revoked_at = ? WHERE protected_user_id = ? AND used_at IS NULL AND revoked_at IS NULL'
      ).run(now, sess.userId);
      db.prepare(
        'INSERT INTO guardian_invitations (id, protected_user_id, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)'
      ).run(randomUUID(), sess.userId, codeHash, expiresAt, now);
    });

    return { pairCode: code, expiresAt };
  }

  function joinPairing(sess, { pairCode, guardianName, consentAccepted }) {
    if (!sess?.isAuthenticated) return { error: 'Authentication required to pair as a Family Guardian.' };
    if (consentAccepted !== true) return { error: 'Explicit guardian consent is required to link devices.' };
    const cleanCode = String(pairCode || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (!cleanCode || cleanCode.length < 6) return { error: 'Invalid pairing code.' };

    const hasDependents = db
      .prepare('SELECT 1 FROM guardian_links WHERE protected_user_id = ? AND revoked = 0')
      .get(sess.userId);
    if (hasDependents) {
      return { error: 'Revoke existing guardians on your account before pairing as a Guardian.' };
    }

    const codeHash = sha256Hex(cleanCode);
    const now = Date.now();
    const inv = db.prepare('SELECT * FROM guardian_invitations WHERE code_hash = ?').get(codeHash);

    if (!inv || inv.revoked_at || inv.used_at) {
      return { error: 'Invalid or already used pairing code.' };
    }
    if (now > inv.expires_at) {
      return { error: 'Pairing invitation expired. Generate a new code on the Protected Device.' };
    }
    if (inv.protected_user_id === sess.userId) {
      return { error: 'Sign in with a separate Guardian account to pair across devices.' };
    }

    const token = randomBytes(32).toString('hex');
    const tokenHash = sha256Hex(token);
    const cleanGuardian = String(guardianName || sess.user?.displayName || sess.user?.username || 'Guardian').slice(0, 80);
    const gNameEnc = enc(cleanGuardian, `guardian_links:guardian_name:${sess.userId}`);
    const protOwnerKey = `user:${inv.protected_user_id}`;

    const claimed = withTx(() => {
      const upd = db
        .prepare(
          'UPDATE guardian_invitations SET used_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL AND expires_at > ?'
        )
        .run(now, inv.id, now);
      if (!upd || upd.changes !== 1) return false;

      db.prepare(
        `INSERT INTO guardian_links (guardian_user_id, protected_user_id, guardian_name, token_hash, consent_accepted, consented_at, revoked, revoked_at, created_at)
         VALUES (?, ?, ?, ?, 1, ?, 0, 0, ?)
         ON CONFLICT(guardian_user_id) DO UPDATE SET
           protected_user_id = excluded.protected_user_id,
           guardian_name = excluded.guardian_name,
           token_hash = excluded.token_hash,
           consent_accepted = 1,
           consented_at = excluded.consented_at,
           revoked = 0,
           revoked_at = 0,
           created_at = excluded.created_at`
      ).run(sess.userId, inv.protected_user_id, gNameEnc, tokenHash, now, now);

      ensureOwnerPairing(protOwnerKey, inv.protected_user_id);
      db.prepare('UPDATE guardian_pairings SET paired = 1, consent_accepted = 1, guardian_name = ? WHERE owner_key = ?').run(
        enc(cleanGuardian, `guardian_pairings:guardian_name:${protOwnerKey}`),
        protOwnerKey
      );
      return true;
    });

    if (!claimed) {
      return { error: 'Pairing invitation already consumed or expired.' };
    }

    return {
      paired: true,
      crossAccount: true,
      guardianToken: token,
      protectedUserId: inv.protected_user_id,
      notifyUserIds: [inv.protected_user_id],
      state: getGuardianState(sess)
    };
  }

  function revokePairing(sess) {
    if (!sess?.isAuthenticated) return { error: 'Authentication required to revoke pairing.' };
    const now = Date.now();
    return withTx(() => {
      const activeLink = getActiveGuardianLink(sess.userId);
      let revokedGuardianUserIds = [];
      let protectedUserId = sess.userId;

      if (activeLink) {
        protectedUserId = activeLink.protected_user_id;
        revokedGuardianUserIds = [sess.userId];
        db.prepare('UPDATE guardian_links SET revoked = 1, revoked_at = ? WHERE guardian_user_id = ?').run(now, sess.userId);
        const remaining = db
          .prepare('SELECT COUNT(*) AS cnt FROM guardian_links WHERE protected_user_id = ? AND revoked = 0')
          .get(protectedUserId).cnt;
        if (remaining === 0) {
          db.prepare('UPDATE guardian_pairings SET paired = 0, guardian_name = ? WHERE owner_key = ?').run(
            enc('Not Paired', `guardian_pairings:guardian_name:user:${protectedUserId}`),
            `user:${protectedUserId}`
          );
        }
      } else {
        revokedGuardianUserIds = db
          .prepare('SELECT guardian_user_id FROM guardian_links WHERE protected_user_id = ? AND revoked = 0')
          .all(sess.userId)
          .map((r) => r.guardian_user_id);
        db.prepare('UPDATE guardian_links SET revoked = 1, revoked_at = ? WHERE protected_user_id = ?').run(now, sess.userId);
        db.prepare(
          'UPDATE guardian_invitations SET revoked_at = ? WHERE protected_user_id = ? AND used_at IS NULL AND revoked_at IS NULL'
        ).run(now, sess.userId);
        db.prepare('UPDATE guardian_pairings SET paired = 0, guardian_name = ? WHERE owner_key = ?').run(
          enc('Not Paired', `guardian_pairings:guardian_name:${sess.ownerKey}`),
          sess.ownerKey
        );
      }

      return {
        revoked: true,
        protectedUserId,
        revokedGuardianUserIds,
        state: getGuardianState(sess)
      };
    });
  }

  function setGuardianThreshold(sess, threshold) {
    if (!sess?.isAuthenticated) return { unauthenticated: true };
    const activeLink = getActiveGuardianLink(sess.userId);
    if (activeLink) return { forbidden: true };
    ensureOwnerPairing(sess.ownerKey, sess.userId, sess.user?.displayName);
    db.prepare('UPDATE guardian_pairings SET alert_threshold = ? WHERE owner_key = ?').run(threshold, sess.ownerKey);
    return { state: getGuardianState(sess) };
  }

  function setGuardianFreeze(sess, active, suppliedToken) {
    if (!sess?.isAuthenticated) return { unauthenticated: true, error: 'Authentication required.' };
    return withTx(() => {
      const activeLink = getActiveGuardianLink(sess.userId);
      const now = Date.now();
      let targetUserId = sess.userId;
      let actorRole = 'protected';

      if (activeLink) {
        const hasToken = typeof suppliedToken === 'string' && suppliedToken.length > 0;
        const tokenValid =
          hasToken &&
          activeLink.consent_accepted &&
          activeLink.revoked === 0 &&
          (constantTimeEqualHex(sha256Hex(suppliedToken), activeLink.token_hash) ||
            keyRing.verifyGuardianSessionProof(
              suppliedToken,
              sess.id,
              sess.userId,
              activeLink.protected_user_id,
              activeLink.created_at
            ));
        if (!tokenValid) {
          return { forbidden: true, error: 'Linked Guardian requires valid X-Guardian-Token authorization.' };
        }
        targetUserId = activeLink.protected_user_id;
        actorRole = 'guardian';
      } else if (suppliedToken !== undefined) {
        return { forbidden: true, error: 'Invalid or revoked guardian authentication token.' };
      }

      const targetOwnerKey = `user:${targetUserId}`;
      ensureOwnerPairing(targetOwnerKey, targetUserId);
      db.prepare(
        'UPDATE guardian_pairings SET payment_freeze_active = ?, freeze_updated_at = ?, freeze_updated_by = ? WHERE owner_key = ?'
      ).run(active ? 1 : 0, now, `${actorRole}:${sess.userId}`, targetOwnerKey);

      return {
        protectedUserId: targetUserId,
        actorRole,
        recipientUserIds: resolveAuthorizedUsersForProtected(targetUserId),
        state: getGuardianState(sess)
      };
    });
  }

  function addGuardianAlert(sess, { source, riskScore, target, reason, verdict = 'CRITICAL' }) {
    if (!sess?.isAuthenticated) return { unauthenticated: true, error: 'Authentication required.' };
    const activeLink = getActiveGuardianLink(sess.userId);
    if (activeLink) {
      return { forbidden: true, error: 'Only the Protected Device can record scam alerts for its own session.' };
    }

    return withTx(() => {
      const targetOwnerKey = `user:${sess.userId}`;
      const cleanTarget = redactSensitiveData(target);
      const cleanReason = redactSensitiveData(reason);
      const dHash = keyRing.blindIndex(`${source}\0${cleanTarget}\0${cleanReason}`);

      const recent = db
        .prepare('SELECT * FROM guardian_alerts WHERE owner_key = ? AND dedup_hash = ? ORDER BY timestamp DESC LIMIT 1')
        .get(targetOwnerKey, dHash);

      if (recent && Date.now() - Date.parse(recent.timestamp) < 30000) {
        return {
          protectedUserId: sess.userId,
          recipientUserIds: resolveAuthorizedUsersForProtected(sess.userId),
          state: getGuardianState(sess),
          newAlert: {
            id: recent.id,
            timestamp: recent.timestamp,
            source: recent.source,
            riskScore: recent.risk_score,
            verdict: recent.verdict,
            target: redactSensitiveData(dec(recent.target, `guardian_alerts:target:${recent.id}`)),
            reason: redactSensitiveData(dec(recent.reason, `guardian_alerts:reason:${recent.id}`)),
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
        actionTaken: 'Alert recorded (demo hold requires privileged authorization)'
      };

      db.prepare(
        'INSERT INTO guardian_alerts (id, owner_key, source, risk_score, verdict, target, reason, dedup_hash, action_taken, timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
      ).run(
        alertRow.id,
        targetOwnerKey,
        alertRow.source,
        alertRow.riskScore,
        alertRow.verdict,
        enc(alertRow.target, `guardian_alerts:target:${alertRow.id}`),
        enc(alertRow.reason, `guardian_alerts:reason:${alertRow.id}`),
        dHash,
        alertRow.actionTaken,
        alertRow.timestamp
      );

      return {
        protectedUserId: sess.userId,
        recipientUserIds: resolveAuthorizedUsersForProtected(sess.userId),
        state: getGuardianState(sess),
        newAlert: alertRow,
        deduped: false
      };
    });
  }

  // --- Fraud Gym (Persisted on user account when authenticated) ---
  function getGymState(sess) {
    if (!sess) return { score: 500, completed: [] };
    const completed = db
      .prepare('SELECT scenario_id FROM gym_completed WHERE owner_key = ?')
      .all(sess.ownerKey)
      .map((r) => r.scenario_id);
    return { score: sess.gymScore, completed };
  }

  function recordGymMove(sess, scenarioId, delta, nextScore) {
    return withTx(() => {
      const already = db
        .prepare('SELECT 1 FROM gym_completed WHERE owner_key = ? AND scenario_id = ?')
        .get(sess.ownerKey, scenarioId);
      if (already) return { alreadyCompleted: true, score: getGymState(sess).score };
      db.prepare('INSERT INTO gym_completed (owner_key, scenario_id, completed_at) VALUES (?, ?, ?)').run(
        sess.ownerKey,
        scenarioId,
        Date.now()
      );
      db.prepare('UPDATE sessions SET gym_score = ? WHERE id = ?').run(nextScore, sess.id);
      if (sess.isAuthenticated && sess.userId) {
        db.prepare('UPDATE users SET gym_score = ? WHERE id = ?').run(nextScore, sess.userId);
      }
      return { alreadyCompleted: false, score: nextScore };
    });
  }

  // --- Authenticated Persistent Redacted + Encrypted Scan History ---
  function addScanHistory(sess, { scanType, target, summary, verdict, riskScore }) {
    if (!sess?.isAuthenticated || !sess.userId) return null;
    const liveSess = db.prepare('SELECT save_history FROM sessions WHERE id = ? AND revoked = 0').get(sess.id);
    if (!liveSess || !liveSess.save_history) return null;
    const id = randomUUID();
    const targetRedacted = redactSensitiveData(target || '').slice(0, 120);
    const summaryRedacted = redactSensitiveData(summary || '').slice(0, 200);
    const item = {
      id,
      scanType,
      targetRedacted,
      summaryRedacted,
      verdict,
      riskScore,
      createdAt: new Date().toISOString()
    };
    withTx(() => {
      db.prepare(
        'INSERT INTO scan_history (id, user_id, scan_type, target_redacted, summary_redacted, verdict, risk_score, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      ).run(
        item.id,
        sess.userId,
        item.scanType,
        enc(item.targetRedacted, `scan_history:target:${item.id}`),
        enc(item.summaryRedacted, `scan_history:summary:${item.id}`),
        item.verdict,
        item.riskScore,
        item.createdAt
      );
      db.prepare(
        `DELETE FROM scan_history WHERE user_id = ? AND id NOT IN (SELECT id FROM scan_history WHERE user_id = ? ORDER BY created_at DESC LIMIT ${MAX_HISTORY_RECORDS})`
      ).run(sess.userId, sess.userId);
    });
    return item;
  }

  function getScanHistory(sess) {
    if (!sess?.isAuthenticated || !sess.userId) return null;
    return db
      .prepare(`SELECT * FROM scan_history WHERE user_id = ? ORDER BY created_at DESC LIMIT ${MAX_HISTORY_RECORDS}`)
      .all(sess.userId)
      .map((r) => ({
        id: r.id,
        scanType: r.scan_type,
        targetRedacted: dec(r.target_redacted, `scan_history:target:${r.id}`),
        summaryRedacted: dec(r.summary_redacted, `scan_history:summary:${r.id}`),
        verdict: r.verdict,
        riskScore: r.risk_score,
        createdAt: r.created_at
      }));
  }

  function clearScanHistory(sess) {
    if (!sess?.isAuthenticated || !sess.userId) return;
    withTx(() => {
      db.prepare('DELETE FROM scan_history WHERE user_id = ?').run(sess.userId);
    });
    try {
      db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
    } catch {}
  }

  function writeAuditLog(entry) {
    withTx(() => {
      db.prepare(
        'INSERT INTO security_audit_logs (id, created_at, event_type, outcome, actor_user_id, session_id, ip_hash, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      ).run(
        entry.id,
        entry.timestamp,
        entry.eventType,
        entry.outcome,
        entry.actorUserId,
        entry.sessionId,
        entry.ipHash,
        JSON.stringify(entry.metadata || {})
      );
      db.prepare(
        `DELETE FROM security_audit_logs WHERE id NOT IN (SELECT id FROM security_audit_logs ORDER BY rowid DESC LIMIT ${MAX_AUDIT_ROWS})`
      ).run();
    });
  }

  function getAuditLogs(limit = 100) {
    const cap = Math.max(1, Math.min(200, Number(limit) || 100));
    return db
      .prepare('SELECT * FROM security_audit_logs ORDER BY rowid DESC LIMIT ?')
      .all(cap)
      .map((r) => ({
        id: r.id,
        timestamp: r.created_at,
        eventType: r.event_type,
        outcome: r.outcome,
        actorUserId: r.actor_user_id,
        sessionId: r.session_id,
        ipHash: r.ip_hash,
        metadata: JSON.parse(r.metadata_json || '{}')
      }));
  }

  // Enforce 0600 on disk SQLite files on POSIX
  await protectDbFilesOnPosix(dbPath);

  return {
    backend: 'sqlite (node:sqlite)',
    getSessionIfValid,
    isSessionIdActive,
    createSession,
    rotateSession,
    invalidateSession,
    listUserSessions,
    revokeUserSession,
    registerUser,
    authenticateUser,
    getMfaStatus,
    startMfaEnrollment,
    verifyMfaEnrollment,
    verifyMfaChallenge,
    disableMfa,
    regenerateMfaRecoveryCodes,
    changePassword,
    deleteUserAccount,
    resetSessionData,
    updatePrivacy,
    exportUserData,
    cleanupRetentionData,
    rotateEncryptionKeys,
    getRadarRecords,
    addRadarReport,
    moderateRadarReport,
    getGuardianState,
    issueGuardianCapability,
    isUserAuthorizedForProtected,
    resolveAuthorizedUsersForProtected,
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
    writeAuditLog,
    getAuditLogs,
    getDiagnostics: () => ({
      backend: 'sqlite (node:sqlite)',
      schemaVersion: Number(db.prepare('PRAGMA user_version').get().user_version || 0),
      activeKid: keyRing.primaryKid,
      activeSessionsCount: db.prepare('SELECT COUNT(*) AS cnt FROM sessions WHERE revoked = 0 AND idle_expires_at > ? AND abs_expires_at > ?').get(Date.now(), Date.now()).cnt,
      auditRows: db.prepare('SELECT COUNT(*) AS cnt FROM security_audit_logs').get().cnt
    }),
    close: () => {
      try {
        db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
      } catch {}
      db.close();
    }
  };
}

function createMemoryFallbackStore({
  seedRadar = [],
  idleTtlMs = DEFAULT_IDLE_TTL_MS,
  absTtlMs = DEFAULT_ABS_TTL_MS,
  keyRing,
  loginMaxFailures = DEFAULT_LOGIN_MAX_FAILS,
  loginWindowMs = DEFAULT_LOGIN_WINDOW_MS,
  loginLockoutMs = DEFAULT_LOGIN_LOCKOUT_MS,
  runHash = (fn) => fn()
} = {}) {
  const users = new Map();
  const usernames = new Map();
  const sessions = new Map();
  const sessionById = new Map();
  const ownerData = new Map();
  const invitations = new Map();
  const userHistory = new Map();
  const links = new Map();
  const mfaRecords = new Map(); // userId -> { enabled, secretEnc, pendingSecretEnc, pendingExpiresAt, lastUsedStep, recoveryCodes: [{ id, codeHash, usedAt }] }
  const throttles = new Map();
  const auditLogs = [];
  const normalizeSeed = seedRadar.map((r) => ({ ...r, demo: true, status: r.status || 'Illustrative demo record', moderationStatus: 'demo' }));

  const enc = (val, aad) => keyRing.encryptField(String(val ?? ''), aad);
  const dec = (val, aad) => keyRing.decryptField(val, aad);

  const ensureOwner = (ownerKey, userId = null, name = null) => {
    let o = ownerData.get(ownerKey);
    if (!o) {
      o = {
        ownerKey,
        userId,
        radar: [],
        completed: new Set(),
        paired: false,
        consentAccepted: false,
        alertThreshold: 75,
        protectedNameEnc: enc(userId ? name || 'Protected Account' : 'Protected Demo User', `guardian_pairings:protected_name:${ownerKey}`),
        guardianNameEnc: enc(userId ? 'Not Paired' : 'Demo Guardian', `guardian_pairings:guardian_name:${ownerKey}`),
        paymentFreezeActive: false,
        alerts: []
      };
      ownerData.set(ownerKey, o);
    }
    return o;
  };

  const pruneSessions = () => {
    const now = Date.now();
    const removed = [];
    for (const [sHash, s] of sessions.entries()) {
      if (s.revoked || now >= s.idleExpiresAt || now >= s.absExpiresAt) {
        if (!s.userId) ownerData.delete(`guest:${s.id}`);
        sessions.delete(sHash);
        sessionById.delete(s.id);
        removed.push(s.id);
      }
    }
    return removed;
  };

  const formatSess = (s) => {
    const u = s.userId ? users.get(s.userId) : null;
    const oKey = s.userId ? `user:${s.userId}` : `guest:${s.id}`;
    const displayName = u ? dec(u.displayNameEnc, `users:display_name:${u.id}`) : null;
    ensureOwner(oKey, s.userId, displayName);
    const mfa = u ? mfaRecords.get(u.id) : null;
    const mfaPending = Boolean(!s.userId && s.mfaPendingUserId && s.mfaChallengeExpiresAt > Date.now());
    return {
      id: s.id,
      ownerKey: oKey,
      userId: s.userId || null,
      user: u
        ? {
            username: u.username,
            displayName,
            mfaEnabled: Boolean(mfa?.enabled),
            historyRetentionDays: u.historyRetentionDays || 30
          }
        : null,
      isAuthenticated: Boolean(u),
      mfaPending,
      mfaPendingUserId: mfaPending ? s.mfaPendingUserId : null,
      consentExternalAi: s.consentExternalAi,
      consentSafeBrowsing: s.consentSafeBrowsing,
      saveHistory: Boolean(u && s.saveHistory),
      preferredLang: 'en',
      gymScore: u ? u.gymScore : s.gymScore,
      idleExpiresAt: s.idleExpiresAt,
      absExpiresAt: s.absExpiresAt,
      expiresAt: Math.min(s.idleExpiresAt, s.absExpiresAt)
    };
  };

  const getSessionIfValid = (rawSid, { touch = true } = {}) => {
    pruneSessions();
    if (!rawSid || typeof rawSid !== 'string') return null;
    const sHash = sha256Hex(rawSid);
    const s = sessions.get(sHash);
    const now = Date.now();
    if (!s || s.revoked || now >= s.idleExpiresAt || now >= s.absExpiresAt) {
      if (s) {
        if (!s.userId) ownerData.delete(`guest:${s.id}`);
        sessions.delete(sHash);
        sessionById.delete(s.id);
      }
      return null;
    }
    if (s.userId && !users.has(s.userId)) {
      sessions.delete(sHash);
      sessionById.delete(s.id);
      return null;
    }
    if (touch) {
      s.lastSeenAt = now;
      s.idleExpiresAt = Math.min(s.absExpiresAt, now + idleTtlMs);
    }
    return formatSess(s);
  };

  const isSessionIdActive = (sessionId) => {
    const sHash = sessionById.get(sessionId);
    if (!sHash) return false;
    const s = sessions.get(sHash);
    const now = Date.now();
    return Boolean(s && !s.revoked && now < s.idleExpiresAt && now < s.absExpiresAt && (!s.userId || users.has(s.userId)));
  };

  const createSession = ({ userId = null, mfaPendingUserId = null, mfaChallengeExpiresAt = 0, mfaVerifiedAt = 0, ttlMs = null, userAgent = '' } = {}) => {
    pruneSessions();
    const rawSid = randomBytes(32).toString('hex');
    const sidHash = sha256Hex(rawSid);
    const id = randomUUID();
    const now = Date.now();
    const idleMs = ttlMs !== null ? Math.max(50, Number(ttlMs)) : idleTtlMs;
    const absMs = ttlMs !== null ? Math.max(idleMs, Number(ttlMs)) : absTtlMs;
    const s = {
      id,
      sidHash,
      userId: userId || null,
      mfaPendingUserId: mfaPendingUserId || null,
      mfaChallengeExpiresAt: mfaChallengeExpiresAt || 0,
      mfaVerifiedAt: mfaVerifiedAt || 0,
      consentExternalAi: false,
      consentSafeBrowsing: false,
      saveHistory: false,
      gymScore: 500,
      createdAt: now,
      lastSeenAt: now,
      idleExpiresAt: now + idleMs,
      absExpiresAt: now + absMs,
      userAgentHint: String(userAgent || '').replace(/[\r\n\x00-\x1f]/g, '').slice(0, 120),
      revoked: false
    };
    sessions.set(sidHash, s);
    sessionById.set(id, sidHash);
    return { ...formatSess(s), newCookieSid: rawSid };
  };

  const isUserAuthorizedForProtected = (userId, protectedUserId) => {
    if (!userId || !protectedUserId) return false;
    if (userId === protectedUserId) return true;
    const ln = links.get(userId);
    return Boolean(ln && !ln.revoked && ln.consentAccepted && ln.protectedUserId === protectedUserId);
  };

  const resolveAuthorizedUsersForProtected = (protectedUserId) => {
    if (!protectedUserId) return [];
    const out = new Set([protectedUserId]);
    for (const [gUid, ln] of links.entries()) {
      if (!ln.revoked && ln.consentAccepted && ln.protectedUserId === protectedUserId) out.add(gUid);
    }
    return [...out];
  };

  const getMfaStatus = (sess) => {
    if (!sess?.isAuthenticated) return { enabled: false, recoveryCodesRemaining: 0 };
    const mfa = mfaRecords.get(sess.userId);
    const rem = mfa ? mfa.recoveryCodes.filter((c) => !c.usedAt).length : 0;
    return { enabled: Boolean(mfa?.enabled), recoveryCodesRemaining: rem };
  };

  const getGuardianState = (sess) => {
    if (!sess || !sess.isAuthenticated) {
      return {
        role: 'guest',
        authenticated: false,
        protectedUser: { name: 'Guest Demo (Sign in to pair)', preferredLang: 'hi', paymentFreezeActive: false },
        guardian: {
          name: 'Sign in required',
          channel: 'Guest mode (sign in for Family Guardian)',
          autoFreezeThreshold: 75,
          paired: false,
          consentAccepted: false,
          canToggleDemoHold: false,
          hasActiveInvitation: false,
          pairCode: null,
          pairExpiresAt: null,
          pairCodeExpired: false,
          activeLinksCount: 0
        },
        alerts: []
      };
    }
    const ln = links.get(sess.userId);
    const activeLink = ln && !ln.revoked ? ln : null;
    const targetUserId = activeLink ? activeLink.protectedUserId : sess.userId;
    const targetOwnerKey = `user:${targetUserId}`;
    const uTarget = users.get(targetUserId);
    const targetName = uTarget ? dec(uTarget.displayNameEnc, `users:display_name:${targetUserId}`) : sess.user?.displayName;
    const pair = ensureOwner(targetOwnerKey, targetUserId, targetName);
    const activeLinksCount = [...links.values()].filter((x) => !x.revoked && x.protectedUserId === targetUserId).length;
    const isRemote = Boolean(activeLink && activeLink.protectedUserId !== sess.userId);
    const now = Date.now();
    const activeInv = !isRemote
      ? [...invitations.values()].find((i) => i.protectedUserId === sess.userId && !i.usedAt && !i.revokedAt && i.expiresAt > now)
      : null;

    return {
      role: isRemote ? 'guardian' : 'protected',
      authenticated: true,
      protectedUser: {
        name: dec(pair.protectedNameEnc, `guardian_pairings:protected_name:${targetOwnerKey}`),
        preferredLang: 'hi',
        paymentFreezeActive: pair.paymentFreezeActive
      },
      guardian: {
        name: activeLink
          ? dec(activeLink.guardianNameEnc, `guardian_links:guardian_name:${activeLink.guardianUserId}`)
          : dec(pair.guardianNameEnc, `guardian_pairings:guardian_name:${targetOwnerKey}`),
        channel: pair.paired || activeLinksCount > 0 ? 'Authenticated live SSE stream' : 'Ready to pair (Account signed in)',
        autoFreezeThreshold: pair.alertThreshold,
        paired: Boolean(pair.paired || activeLinksCount > 0),
        consentAccepted: activeLink ? true : pair.consentAccepted,
        canToggleDemoHold: true,
        hasActiveInvitation: Boolean(activeInv),
        pairCode: null,
        pairExpiresAt: activeInv ? activeInv.expiresAt : null,
        pairCodeExpired: !isRemote && !activeInv,
        activeLinksCount
      },
      alerts: pair.alerts.map((a) => ({
        ...a,
        target: redactSensitiveData(dec(a.targetEnc, `guardian_alerts:target:${a.id}`)),
        reason: redactSensitiveData(dec(a.reasonEnc, `guardian_alerts:reason:${a.id}`))
      }))
    };
  };

  const getRadarRecords = (sess, { q = '', type = 'all' } = {}) => {
    const o = sess?.ownerKey ? ensureOwner(sess.ownerKey) : { radar: [] };
    const query = String(q || '').toLowerCase();
    return [
      ...o.radar
        .filter((r) => r.moderationStatus !== 'hidden')
        .map((r) => ({
          ...r,
          identifier: dec(r.identifierEnc, `radar_reports:identifier:${r.id}`),
          claimedEntity: dec(r.claimedEntityEnc, `radar_reports:claimed_entity:${r.id}`),
          city: dec(r.cityEnc, `radar_reports:city:${r.id}`),
          summary: dec(r.summaryEnc, `radar_reports:summary:${r.id}`),
          provenance: 'Personal session report (not global intelligence)'
        })),
      ...normalizeSeed.map((r) => ({ ...r, provenance: 'Illustrative demo sample' }))
    ].filter(
      (r) =>
        (type === 'all' || r.type === type) &&
        [r.identifier, r.claimedEntity, r.category, r.summary, r.city].some((v) => String(v || '').toLowerCase().includes(query))
    );
  };

  const getScanHistory = (sess) =>
    sess?.isAuthenticated
      ? (userHistory.get(sess.userId) || []).map((r) => ({
          id: r.id,
          scanType: r.scanType,
          targetRedacted: dec(r.targetEnc, `scan_history:target:${r.id}`),
          summaryRedacted: dec(r.summaryEnc, `scan_history:summary:${r.id}`),
          verdict: r.verdict,
          riskScore: r.riskScore,
          createdAt: r.createdAt
        }))
      : null;

  return {
    backend: 'memory-fallback',
    getSessionIfValid,
    isSessionIdActive,
    createSession,
    rotateSession: (oldRawSid, { userId = null, mfaPendingUserId = null, mfaChallengeExpiresAt = 0, mfaVerifiedAt = 0, preservePrefs = false, ttlMs = null, userAgent = '' } = {}) => {
      let prev = null;
      let revokedSessionId = null;
      if (oldRawSid) {
        const sHash = sha256Hex(oldRawSid);
        prev = sessions.get(sHash) || null;
        if (prev) {
          revokedSessionId = prev.id;
          if (!prev.userId && !preservePrefs) ownerData.delete(`guest:${prev.id}`);
          sessions.delete(sHash);
          sessionById.delete(prev.id);
        }
      }
      const next = createSession({ userId, mfaPendingUserId, mfaChallengeExpiresAt, mfaVerifiedAt, ttlMs, userAgent: userAgent || prev?.userAgentHint || '' });
      if (preservePrefs && prev) {
        const s = sessions.get(sha256Hex(next.newCookieSid));
        s.consentExternalAi = prev.consentExternalAi;
        s.consentSafeBrowsing = prev.consentSafeBrowsing;
        s.saveHistory = Boolean(userId && prev.saveHistory);
      }
      const view = getSessionIfValid(next.newCookieSid, { touch: false });
      return { ...view, newCookieSid: next.newCookieSid, revokedSessionId };
    },
    invalidateSession: (rawSid) => {
      if (!rawSid) return null;
      const sHash = sha256Hex(rawSid);
      const prev = sessions.get(sHash);
      if (!prev) return null;
      if (!prev.userId) ownerData.delete(`guest:${prev.id}`);
      sessions.delete(sHash);
      sessionById.delete(prev.id);
      return prev.id;
    },
    listUserSessions: (sess) => {
      pruneSessions();
      if (!sess?.isAuthenticated) return [];
      return [...sessions.values()]
        .filter((s) => s.userId === sess.userId && !s.revoked)
        .sort((a, b) => b.lastSeenAt - a.lastSeenAt)
        .map((s) => ({
          id: s.id,
          current: s.id === sess.id,
          createdAt: new Date(s.createdAt).toISOString(),
          lastSeenAt: new Date(s.lastSeenAt).toISOString(),
          idleExpiresAt: new Date(s.idleExpiresAt).toISOString(),
          absExpiresAt: new Date(s.absExpiresAt).toISOString(),
          clientHint: s.userAgentHint || 'Unknown client'
        }));
    },
    revokeUserSession: (sess, { sessionId = null, allOthers = false, all = false } = {}) => {
      if (!sess?.isAuthenticated) return { revokedIds: [] };
      const revokedIds = [];
      for (const [sHash, s] of sessions.entries()) {
        if (s.userId !== sess.userId) continue;
        if (all || (allOthers && s.id !== sess.id) || (sessionId && s.id === sessionId)) {
          revokedIds.push(s.id);
          sessions.delete(sHash);
          sessionById.delete(s.id);
        }
      }
      if (sessionId && !all && !allOthers && revokedIds.length === 0) return { notFound: true, revokedIds: [] };
      return { revokedIds };
    },
    registerUser: async ({ username, displayName, password }) => {
      const u = String(username || '').trim().toLowerCase();
      if (!/^[a-z0-9._-]{3,32}$/.test(u)) return { error: 'Username must be 3-32 chars.' };
      if (typeof password !== 'string' || password.includes('\0') || password.length < 8 || password.length > 128) {
        return { error: 'Password must be 8-128 characters.' };
      }
      if (isWeakPassword(password, u)) return { error: 'Choose a stronger password.' };
      if (usernames.has(u)) {
        await runHash(() => dummyVerifyPassword(password));
        return { error: 'Registration could not be completed with those details.' };
      }
      const id = randomUUID();
      const cleanDisplay = String(displayName || u).trim().slice(0, 60) || u;
      const user = {
        id,
        username: u,
        displayNameEnc: enc(cleanDisplay, `users:display_name:${id}`),
        passwordHash: await runHash(() => hashPassword(password)),
        gymScore: 500,
        historyRetentionDays: 30,
        createdAt: Date.now()
      };
      users.set(id, user);
      usernames.set(u, id);
      ensureOwner(`user:${id}`, id, cleanDisplay);
      return { user: { id, username: user.username, displayName: cleanDisplay } };
    },
    authenticateUser: async ({ username, password }) => {
      const u = String(username || '').trim().toLowerCase();
      const uHash = keyRing.blindIndex(`login:${u}`);
      const now0 = Date.now();
      const th0 = throttles.get(uHash);
      if (th0 && th0.lockedUntil > now0) {
        return { throttled: true, retryAfterSec: Math.max(1, Math.ceil((th0.lockedUntil - now0) / 1000)), error: 'Too many failed sign-in attempts. Retry shortly.' };
      }
      const id = usernames.get(u);
      const user = id ? users.get(id) : null;
      const ok = await runHash(async () => (user ? verifyPassword(password, user.passwordHash) : (await dummyVerifyPassword(password), false)));
      const now1 = Date.now();
      if (!ok) {
        const curTh = throttles.get(uHash);
        const winActive = curTh && now1 - curTh.firstFailAt <= loginWindowMs;
        const failCount = winActive ? curTh.failCount + 1 : 1;
        const firstFailAt = winActive ? curTh.firstFailAt : now1;
        const lockedUntil = failCount >= loginMaxFailures ? now1 + loginLockoutMs : 0;
        throttles.set(uHash, { failCount, firstFailAt, lockedUntil });
        if (lockedUntil > now1) {
          return { throttled: true, retryAfterSec: Math.max(1, Math.ceil(loginLockoutMs / 1000)), error: 'Too many failed sign-in attempts. Retry shortly.' };
        }
        return { error: 'Invalid username or password.' };
      }
      const curTh = throttles.get(uHash);
      if (curTh && curTh.lockedUntil > now1) {
        return { throttled: true, retryAfterSec: Math.max(1, Math.ceil((curTh.lockedUntil - now1) / 1000)), error: 'Too many failed sign-in attempts. Retry shortly.' };
      }
      throttles.delete(uHash);
      const mfa = mfaRecords.get(user.id);
      const displayName = dec(user.displayNameEnc, `users:display_name:${user.id}`);
      return { user: { id: user.id, username: user.username, displayName }, mfaRequired: Boolean(mfa?.enabled) };
    },
    getMfaStatus,
    startMfaEnrollment: async (sess, passwordOrOpts) => {
      const password = typeof passwordOrOpts === 'string' ? passwordOrOpts : passwordOrOpts?.password;
      const currentCode = typeof passwordOrOpts === 'object' && passwordOrOpts ? String(passwordOrOpts.currentCode || '') : '';
      if (!sess?.isAuthenticated) return { error: 'Authentication required.' };
      const user = users.get(sess.userId);
      if (!user || !(await runHash(() => verifyPassword(password, user.passwordHash)))) {
        return { forbidden: true, error: 'Incorrect password confirmation.' };
      }
      if (!sessionById.has(sess.id)) return { unauthenticated: true, error: 'Session expired or revoked.' };
      const existing = mfaRecords.get(sess.userId) || { enabled: false, secretEnc: '', lastUsedStep: -1, recoveryCodes: [], pendingSessionId: '' };
      if (existing.enabled) {
        const curSecret = dec(existing.secretEnc, `user_mfa:secret:${sess.userId}`);
        const curCheck = verifyTotpCode(curSecret, currentCode, { nowMs: Date.now(), lastUsedStep: existing.lastUsedStep });
        if (curCheck.valid) {
          existing.lastUsedStep = curCheck.step;
        } else {
          const norm = currentCode.trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
          const rc = norm.length >= 8 ? existing.recoveryCodes.find((c) => !c.usedAt && c.codeHash === sha256Hex(norm)) : null;
          if (!rc) return { forbidden: true, error: 'Existing TOTP or unused recovery code required to replace authenticator.' };
          rc.usedAt = Date.now();
        }
      }
      const secret = generateTotpSecret(20);
      const now = Date.now();
      existing.pendingSecretEnc = enc(secret, `user_mfa:pending:${sess.userId}:${sess.id}`);
      existing.pendingSessionId = sess.id;
      existing.pendingExpiresAt = now + MFA_ENROLL_TTL_MS;
      mfaRecords.set(sess.userId, existing);
      return { secret, otpauthUri: buildOtpAuthUri({ secret, username: user.username }), expiresAt: existing.pendingExpiresAt };
    },
    verifyMfaEnrollment: (sess, code) => {
      if (!sess?.isAuthenticated || !sessionById.has(sess.id)) return { error: 'Authentication required.' };
      const mfa = mfaRecords.get(sess.userId);
      const now = Date.now();
      if (!mfa || !mfa.pendingSecretEnc || now > mfa.pendingExpiresAt) return { error: 'No active MFA enrollment.' };
      if (mfa.pendingSessionId !== sess.id) return { error: 'MFA enrollment must be completed from the session that initiated it.' };
      const secret = dec(mfa.pendingSecretEnc, `user_mfa:pending:${sess.userId}:${sess.id}`);
      const check = verifyTotpCode(secret, code, { nowMs: now, lastUsedStep: -1 });
      if (!check.valid) return { error: 'Invalid authenticator verification code.' };
      const recoveryCodes = generateRecoveryCodes(8);
      mfa.enabled = true;
      mfa.secretEnc = enc(secret, `user_mfa:secret:${sess.userId}`);
      mfa.pendingSecretEnc = '';
      mfa.pendingSessionId = '';
      mfa.pendingExpiresAt = 0;
      mfa.lastUsedStep = check.step;
      mfa.recoveryCodes = recoveryCodes.map((rc) => ({ id: randomUUID(), codeHash: sha256Hex(rc.replace(/-/g, '').toUpperCase()), usedAt: null }));
      const revokedOtherSessionIds = [];
      for (const [sH, s] of sessions.entries()) {
        if (s.userId === sess.userId && s.id !== sess.id) {
          revokedOtherSessionIds.push(s.id);
          sessions.delete(sH);
          sessionById.delete(s.id);
        }
      }
      return { enabled: true, recoveryCodes, revokedOtherSessionIds };
    },
    verifyMfaChallenge: (sess, code) => {
      if (!sess?.mfaPending || !sess.mfaPendingUserId) return { error: 'No active MFA challenge.' };
      const userId = sess.mfaPendingUserId;
      const user = users.get(userId);
      const mfa = mfaRecords.get(userId);
      if (!user || !mfa || !mfa.enabled) return { error: 'MFA unavailable.' };
      const now = Date.now();
      const secret = dec(mfa.secretEnc, `user_mfa:secret:${userId}`);
      const check = verifyTotpCode(secret, code, { nowMs: now, lastUsedStep: mfa.lastUsedStep });
      let usedRecoveryCode = false;
      if (check.valid) {
        mfa.lastUsedStep = check.step;
      } else {
        const norm = String(code || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
        const rc = mfa.recoveryCodes.find((c) => !c.usedAt && c.codeHash === sha256Hex(norm));
        if (!rc) return { error: 'Invalid MFA or recovery code.' };
        rc.usedAt = now;
        usedRecoveryCode = true;
      }
      return { verified: true, usedRecoveryCode, user: { id: user.id, username: user.username, displayName: dec(user.displayNameEnc, `users:display_name:${user.id}`) } };
    },
    disableMfa: async (sess, { password, code }) => {
      if (!sess?.isAuthenticated) return { error: 'Authentication required.' };
      const user = users.get(sess.userId);
      if (!user || !(await runHash(() => verifyPassword(password, user.passwordHash)))) return { forbidden: true, error: 'Incorrect password.' };
      const mfa = mfaRecords.get(sess.userId);
      if (!mfa?.enabled) return { error: 'MFA not enabled.' };
      const secret = dec(mfa.secretEnc, `user_mfa:secret:${sess.userId}`);
      const check = verifyTotpCode(secret, code, { nowMs: Date.now(), lastUsedStep: mfa.lastUsedStep });
      const norm = String(code || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
      const rc = mfa.recoveryCodes.find((c) => !c.usedAt && c.codeHash === sha256Hex(norm));
      if (!check.valid && !rc) return { forbidden: true, error: 'Valid TOTP or recovery code required.' };
      mfaRecords.delete(sess.userId);
      const revokedOtherSessionIds = [];
      for (const [sH, s] of sessions.entries()) {
        if (s.userId === sess.userId && s.id !== sess.id) {
          revokedOtherSessionIds.push(s.id);
          sessions.delete(sH);
          sessionById.delete(s.id);
        }
      }
      return { disabled: true, revokedOtherSessionIds };
    },
    regenerateMfaRecoveryCodes: async (sess, { password, code }) => {
      if (!sess?.isAuthenticated) return { error: 'Authentication required.' };
      const user = users.get(sess.userId);
      if (!user || !(await runHash(() => verifyPassword(password, user.passwordHash)))) return { forbidden: true, error: 'Incorrect password.' };
      if (!sessionById.has(sess.id)) return { unauthenticated: true, error: 'Session expired or revoked.' };
      const mfa = mfaRecords.get(sess.userId);
      if (!mfa?.enabled) return { error: 'MFA not enabled.' };
      const secret = dec(mfa.secretEnc, `user_mfa:secret:${sess.userId}`);
      const check = verifyTotpCode(secret, code, { nowMs: Date.now(), lastUsedStep: mfa.lastUsedStep });
      if (!check.valid) return { forbidden: true, error: 'Valid TOTP code required.' };
      mfa.lastUsedStep = check.step;
      const recoveryCodes = generateRecoveryCodes(8);
      mfa.recoveryCodes = recoveryCodes.map((rc) => ({ id: randomUUID(), codeHash: sha256Hex(rc.replace(/-/g, '').toUpperCase()), usedAt: null }));
      return { recoveryCodes };
    },
    changePassword: async (sess, { currentPassword, newPassword, mfaCode = '' }) => {
      if (!sess?.isAuthenticated) return { error: 'Authentication required.' };
      const user = users.get(sess.userId);
      if (!user || !(await runHash(() => verifyPassword(currentPassword, user.passwordHash)))) return { forbidden: true, error: 'Current password is incorrect.' };
      if (!sessionById.has(sess.id)) return { error: 'Session expired or revoked.' };
      if (typeof newPassword !== 'string' || newPassword.includes('\0') || newPassword.length < 8 || newPassword.length > 128) return { error: 'New password must be 8-128 characters.' };
      if (isWeakPassword(newPassword, user.username)) return { error: 'Choose a stronger password.' };
      const mfa = mfaRecords.get(sess.userId);
      let usedRc = null;
      let nextStep = null;
      if (mfa?.enabled) {
        const check = verifyTotpCode(dec(mfa.secretEnc, `user_mfa:secret:${sess.userId}`), mfaCode, { nowMs: Date.now(), lastUsedStep: mfa.lastUsedStep });
        if (check.valid) {
          nextStep = check.step;
        } else {
          const norm = String(mfaCode || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
          usedRc = norm.length >= 8 ? mfa.recoveryCodes.find((c) => !c.usedAt && c.codeHash === sha256Hex(norm)) : null;
          if (!usedRc) return { forbidden: true, error: 'Valid TOTP or unused recovery code required.' };
        }
      }
      user.passwordHash = await runHash(() => hashPassword(newPassword));
      if (!sessionById.has(sess.id)) return { error: 'Session expired or revoked.' };
      if (usedRc) usedRc.usedAt = Date.now();
      else if (nextStep !== null && mfa) mfa.lastUsedStep = nextStep;
      const revokedOtherSessionIds = [];
      for (const [sH, s] of sessions.entries()) {
        if (s.userId === sess.userId && s.id !== sess.id) {
          revokedOtherSessionIds.push(s.id);
          sessions.delete(sH);
          sessionById.delete(s.id);
        }
      }
      return { changed: true, revokedOtherSessionIds };
    },
    deleteUserAccount: async ({ userId, password, sessionId = null }) => {
      const user = users.get(userId);
      if (!user || !(await runHash(() => verifyPassword(password, user.passwordHash)))) return { error: 'Incorrect password.' };
      if (sessionId && !sessionById.has(sessionId)) return { unauthenticated: true, error: 'Session expired or revoked during account deletion.' };
      const affectedSessionIds = [];
      const affectedGuardianUserIds = resolveAuthorizedUsersForProtected(userId).filter((id) => id !== userId);
      ownerData.delete(`user:${userId}`);
      userHistory.delete(userId);
      mfaRecords.delete(userId);
      links.delete(userId);
      for (const [g, l] of links.entries()) if (l.protectedUserId === userId) links.delete(g);
      for (const [sHash, s] of sessions.entries()) {
        if (s.userId === userId) {
          affectedSessionIds.push(s.id);
          sessions.delete(sHash);
          sessionById.delete(s.id);
        }
      }
      usernames.delete(user.username);
      users.delete(userId);
      return { deleted: true, affectedSessionIds, affectedGuardianUserIds };
    },
    resetSessionData: (sess) => {
      ownerData.delete(sess.ownerKey);
      if (sess.userId) {
        userHistory.delete(sess.userId);
        links.delete(sess.userId);
        const u = users.get(sess.userId);
        if (u) u.gymScore = 500;
      }
      const sHash = sessionById.get(sess.id);
      const s = sHash ? sessions.get(sHash) : null;
      if (s) {
        s.consentExternalAi = false;
        s.consentSafeBrowsing = false;
        s.saveHistory = false;
        s.gymScore = 500;
      }
    },
    updatePrivacy: (sess, p) => {
      const sHash = sessionById.get(sess.id);
      const s = sHash ? sessions.get(sHash) : null;
      if (!s) return null;
      if (typeof p.consentExternalAi === 'boolean') s.consentExternalAi = p.consentExternalAi;
      if (typeof p.consentSafeBrowsing === 'boolean') s.consentSafeBrowsing = p.consentSafeBrowsing;
      if (sess.isAuthenticated && typeof p.saveHistory === 'boolean') s.saveHistory = p.saveHistory;
      if (sess.isAuthenticated && ALLOWED_RETENTION_DAYS.has(p.historyRetentionDays)) {
        const u = users.get(sess.userId);
        if (u) u.historyRetentionDays = p.historyRetentionDays;
      }
      return formatSess(s);
    },
    exportUserData: (sess) => {
      if (!sess?.isAuthenticated) return null;
      const u = users.get(sess.userId);
      const mfa = getMfaStatus(sess);
      return {
        exportedAt: new Date().toISOString(),
        account: {
          username: u.username,
          displayName: dec(u.displayNameEnc, `users:display_name:${u.id}`),
          createdAt: new Date(u.createdAt).toISOString(),
          mfaEnabled: mfa.enabled,
          recoveryCodesRemaining: mfa.recoveryCodesRemaining
        },
        privacy: {
          consentExternalAi: sess.consentExternalAi,
          consentSafeBrowsing: sess.consentSafeBrowsing,
          saveHistory: sess.saveHistory,
          historyRetentionDays: u.historyRetentionDays || 30
        },
        guardian: getGuardianState(sess),
        scanHistory: getScanHistory(sess) || [],
        personalRadarReports: getRadarRecords(sess).filter((r) => !r.demo),
        fraudGym: { score: u.gymScore, completed: [...ensureOwner(sess.ownerKey).completed] }
      };
    },
    cleanupRetentionData: ({ now = Date.now() } = {}) => ({
      sessions: pruneSessions().length,
      invitations: 0,
      throttles: 0,
      history: 0,
      audit: 0
    }),
    rotateEncryptionKeys: () => ({ rotatedRows: 0, activeKid: keyRing.primaryKid }),
    getRadarRecords,
    addRadarReport: (sess, { type, identifier, claimedEntity, city, summary }) => {
      const o = ensureOwner(sess.ownerKey);
      const idHmac = keyRing.blindIndex(`${type}:${identifier.toLowerCase()}`);
      if (o.radar.some((r) => r.idHmac === idHmac) || normalizeSeed.some((r) => r.type === type && r.identifier.toLowerCase() === identifier.toLowerCase())) {
        return { conflict: true };
      }
      if (o.radar.length >= 100) return { limitReached: true };
      const id = randomUUID();
      const record = {
        id,
        type,
        identifier,
        claimedEntity: redactSensitiveData(claimedEntity || 'Unknown'),
        actualPayee: 'Unverified reporter entry',
        category: 'Unverified personal report',
        riskScore: 40,
        reports24h: 1,
        totalReports: 1,
        city: city || 'Not provided',
        summary: redactSensitiveData(summary),
        lastReported: new Date().toISOString(),
        status: 'Personal session report (unverified)',
        moderationStatus: 'unverified',
        provenance: 'Personal session report (not global intelligence)',
        demo: false
      };
      o.radar.unshift({
        ...record,
        idHmac,
        identifierEnc: enc(record.identifier, `radar_reports:identifier:${id}`),
        claimedEntityEnc: enc(record.claimedEntity, `radar_reports:claimed_entity:${id}`),
        cityEnc: enc(record.city, `radar_reports:city:${id}`),
        summaryEnc: enc(record.summary, `radar_reports:summary:${id}`)
      });
      return { record };
    },
    moderateRadarReport: (sess, id, action) => {
      const o = ensureOwner(sess.ownerKey);
      const rec = o.radar.find((r) => r.id === id);
      if (!rec) return null;
      rec.moderationStatus = action === 'approve' ? 'reviewed' : action === 'hide' ? 'hidden' : 'flagged';
      rec.status = action === 'approve' ? 'Personally reviewed (not global proof)' : action === 'hide' ? 'Hidden by user' : 'Flagged for review';
      return { id, moderationStatus: rec.moderationStatus, status: rec.status };
    },
    getGuardianState,
    issueGuardianCapability: (sess) => {
      if (!sess?.isAuthenticated) return { unauthenticated: true };
      const ln = links.get(sess.userId);
      if (!ln || ln.revoked || !ln.consentAccepted) return { forbidden: true, error: 'Active consented Guardian relationship required.' };
      return { capability: keyRing.deriveGuardianSessionProof(sess.id, sess.userId, ln.protectedUserId, ln.createdAt), protectedUserId: ln.protectedUserId };
    },
    isUserAuthorizedForProtected,
    resolveAuthorizedUsersForProtected,
    createPairingCode: (sess, name, ttlMs = 10 * 60 * 1000) => {
      if (!sess?.isAuthenticated) return { error: 'Authentication required for Family Guardian pairing.' };
      const ln = links.get(sess.userId);
      if (ln && !ln.revoked) return { forbidden: true, error: 'Revoke active Guardian link first.' };
      const chosenName = String(name || '').trim() || sess.user?.displayName || sess.user?.username || 'Protected Account';
      const o = ensureOwner(sess.ownerKey, sess.userId, chosenName);
      o.protectedNameEnc = enc(chosenName, `guardian_pairings:protected_name:${sess.ownerKey}`);
      const now = Date.now();
      for (const inv of invitations.values()) {
        if (inv.protectedUserId === sess.userId && !inv.usedAt && !inv.revokedAt) inv.revokedAt = now;
      }
      const code = generateHighEntropyCode(6);
      const expiresAt = now + Math.max(1, Math.min(MAX_INVITATION_TTL_MS, Number(ttlMs) || 600000));
      invitations.set(sha256Hex(code), { id: randomUUID(), protectedUserId: sess.userId, expiresAt, usedAt: null, revokedAt: null });
      return { pairCode: code, expiresAt };
    },
    joinPairing: (sess, { pairCode, guardianName, consentAccepted }) => {
      if (!sess?.isAuthenticated) return { error: 'Authentication required to pair as a Family Guardian.' };
      if (consentAccepted !== true) return { error: 'Explicit guardian consent is required.' };
      const code = String(pairCode || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
      const inv = invitations.get(sha256Hex(code));
      const now = Date.now();
      if (!inv || inv.usedAt || inv.revokedAt) return { error: 'Invalid or already used pairing code.' };
      if (now > inv.expiresAt) return { error: 'Pairing invitation expired.' };
      if (inv.protectedUserId === sess.userId) return { error: 'Sign in with a separate Guardian account.' };
      inv.usedAt = now;
      const token = randomBytes(32).toString('hex');
      const gName = String(guardianName || sess.user?.displayName || sess.user?.username || 'Guardian').slice(0, 80);
      links.set(sess.userId, {
        guardianUserId: sess.userId,
        protectedUserId: inv.protectedUserId,
        guardianNameEnc: enc(gName, `guardian_links:guardian_name:${sess.userId}`),
        tokenHash: sha256Hex(token),
        consentAccepted: true,
        createdAt: now,
        revoked: false
      });
      const target = ensureOwner(`user:${inv.protectedUserId}`, inv.protectedUserId);
      target.paired = true;
      target.consentAccepted = true;
      target.guardianNameEnc = enc(gName, `guardian_pairings:guardian_name:user:${inv.protectedUserId}`);
      return { paired: true, crossAccount: true, guardianToken: token, protectedUserId: inv.protectedUserId, notifyUserIds: [inv.protectedUserId], state: getGuardianState(sess) };
    },
    revokePairing: (sess) => {
      if (!sess?.isAuthenticated) return { error: 'Authentication required.' };
      const ln = links.get(sess.userId);
      const activeLink = ln && !ln.revoked ? ln : null;
      let revokedGuardianUserIds = [];
      let protectedUserId = sess.userId;
      if (activeLink) {
        protectedUserId = activeLink.protectedUserId;
        revokedGuardianUserIds = [sess.userId];
        activeLink.revoked = true;
        const remaining = [...links.values()].filter((x) => !x.revoked && x.protectedUserId === protectedUserId).length;
        if (remaining === 0) {
          const t = ensureOwner(`user:${protectedUserId}`);
          t.paired = false;
          t.guardianNameEnc = enc('Not Paired', `guardian_pairings:guardian_name:user:${protectedUserId}`);
        }
      } else {
        for (const [gId, l] of links.entries()) {
          if (l.protectedUserId === sess.userId && !l.revoked) {
            l.revoked = true;
            revokedGuardianUserIds.push(gId);
          }
        }
        const o = ensureOwner(sess.ownerKey);
        o.paired = false;
        o.guardianNameEnc = enc('Not Paired', `guardian_pairings:guardian_name:${sess.ownerKey}`);
      }
      return { revoked: true, protectedUserId, revokedGuardianUserIds, state: getGuardianState(sess) };
    },
    setGuardianThreshold: (sess, t) => {
      if (!sess?.isAuthenticated) return { unauthenticated: true };
      const ln = links.get(sess.userId);
      if (ln && !ln.revoked) return { forbidden: true };
      ensureOwner(sess.ownerKey, sess.userId, sess.user?.displayName).alertThreshold = t;
      return { state: getGuardianState(sess) };
    },
    setGuardianFreeze: (sess, active, suppliedToken) => {
      if (!sess?.isAuthenticated) return { unauthenticated: true, error: 'Authentication required' };
      const ln = links.get(sess.userId);
      const activeLink = ln && !ln.revoked ? ln : null;
      let targetUserId = sess.userId;
      let actorRole = 'protected';
      if (activeLink) {
        const ok =
          typeof suppliedToken === 'string' &&
          suppliedToken.length > 0 &&
          (constantTimeEqualHex(sha256Hex(suppliedToken), activeLink.tokenHash) ||
            keyRing.verifyGuardianSessionProof(suppliedToken, sess.id, sess.userId, activeLink.protectedUserId, activeLink.createdAt));
        if (!ok) return { forbidden: true, error: 'Invalid token' };
        targetUserId = activeLink.protectedUserId;
        actorRole = 'guardian';
      } else if (suppliedToken !== undefined) {
        return { forbidden: true, error: 'Invalid token' };
      }
      ensureOwner(`user:${targetUserId}`).paymentFreezeActive = active;
      return { protectedUserId: targetUserId, actorRole, recipientUserIds: resolveAuthorizedUsersForProtected(targetUserId), state: getGuardianState(sess) };
    },
    addGuardianAlert: (sess, { source, riskScore, target, reason, verdict = 'CRITICAL' }) => {
      if (!sess?.isAuthenticated) return { unauthenticated: true, error: 'Authentication required' };
      const ln = links.get(sess.userId);
      if (ln && !ln.revoked) return { forbidden: true, error: 'Only Protected Device can record alerts' };
      const o = ensureOwner(`user:${sess.userId}`);
      const cleanTarget = redactSensitiveData(target);
      const cleanReason = redactSensitiveData(reason);
      const dedupHash = keyRing.blindIndex(`${source}\0${cleanTarget}\0${cleanReason}`);
      const dup = o.alerts.find((a) => a.dedupHash === dedupHash && Date.now() - Date.parse(a.timestamp) < 30000);
      if (dup) {
        return {
          protectedUserId: sess.userId,
          recipientUserIds: resolveAuthorizedUsersForProtected(sess.userId),
          state: getGuardianState(sess),
          newAlert: {
            id: dup.id,
            timestamp: dup.timestamp,
            source: dup.source,
            riskScore: dup.riskScore,
            verdict: dup.verdict,
            target: redactSensitiveData(dec(dup.targetEnc, `guardian_alerts:target:${dup.id}`)),
            reason: redactSensitiveData(dec(dup.reasonEnc, `guardian_alerts:reason:${dup.id}`)),
            actionTaken: dup.actionTaken
          },
          deduped: true
        };
      }
      const id = randomUUID();
      const newAlert = {
        id,
        timestamp: new Date().toISOString(),
        source,
        riskScore,
        verdict,
        target: cleanTarget,
        reason: cleanReason,
        actionTaken: 'Alert recorded (demo hold requires privileged authorization)'
      };
      o.alerts = [{ ...newAlert, dedupHash, targetEnc: enc(cleanTarget, `guardian_alerts:target:${id}`), reasonEnc: enc(cleanReason, `guardian_alerts:reason:${id}`) }, ...o.alerts].slice(0, 15);
      return { protectedUserId: sess.userId, recipientUserIds: resolveAuthorizedUsersForProtected(sess.userId), state: getGuardianState(sess), newAlert, deduped: false };
    },
    getGymState: (sess) => ({ score: sess ? sess.gymScore : 500, completed: sess ? [...ensureOwner(sess.ownerKey).completed] : [] }),
    recordGymMove: (sess, scenarioId, delta, nextScore) => {
      const o = ensureOwner(sess.ownerKey);
      if (o.completed.has(scenarioId)) return { alreadyCompleted: true, score: sess.gymScore };
      o.completed.add(scenarioId);
      const sHash = sessionById.get(sess.id);
      if (sHash && sessions.has(sHash)) sessions.get(sHash).gymScore = nextScore;
      if (sess.isAuthenticated && sess.userId && users.has(sess.userId)) users.get(sess.userId).gymScore = nextScore;
      return { alreadyCompleted: false, score: nextScore };
    },
    addScanHistory: (sess, entry) => {
      if (!sess?.isAuthenticated || !sess.saveHistory || !sess.userId) return null;
      const id = randomUUID();
      const list = userHistory.get(sess.userId) || [];
      const item = {
        id,
        scanType: entry.scanType,
        targetRedacted: redactSensitiveData(entry.target || '').slice(0, 120),
        summaryRedacted: redactSensitiveData(entry.summary || '').slice(0, 200),
        verdict: entry.verdict,
        riskScore: entry.riskScore,
        createdAt: new Date().toISOString()
      };
      userHistory.set(sess.userId, [{ ...item, targetEnc: enc(item.targetRedacted, `scan_history:target:${id}`), summaryEnc: enc(item.summaryRedacted, `scan_history:summary:${id}`) }, ...list].slice(0, MAX_HISTORY_RECORDS));
      return item;
    },
    getScanHistory,
    clearScanHistory: (sess) => {
      if (sess?.isAuthenticated) userHistory.set(sess.userId, []);
    },
    writeAuditLog: (entry) => {
      auditLogs.unshift(entry);
      if (auditLogs.length > MAX_AUDIT_ROWS) auditLogs.length = MAX_AUDIT_ROWS;
    },
    getAuditLogs: (limit = 100) => auditLogs.slice(0, limit),
    getDiagnostics: () => ({
      backend: 'memory-fallback (in-memory only)',
      schemaVersion: 3,
      activeKid: keyRing.primaryKid,
      activeSessionsCount: sessions.size,
      auditRows: auditLogs.length
    }),
    close: () => {}
  };
}
