/**
 * Bounded Sliding-Window Rate Limiter with Protected Active Restrictions & Unexpired Counters.
 * Storage-pressure sweeping only removes expired windows; unexpired counters and active lockouts
 * are never prematurely evicted to allow counter reset attacks.
 */

export class BoundedRateLimiter {
  constructor({ maxEntries = 10000, maxRestrictions = 5000, windowMs = 60000 } = {}) {
    this.maxEntries = Math.max(1, Number(maxEntries) || 10000);
    this.maxRestrictions = Math.max(1, Number(maxRestrictions) || 5000);
    this.windowMs = Math.max(1000, Number(windowMs) || 60000);
    this.buckets = new Map();
    this.restrictions = new Map(); // key -> { blockedUntil, limit }
    this.saturatedUntil = 0;
    this.bucketSaturatedUntil = 0;
  }

  _sweepExpiredRestrictions(now) {
    let checked = 0;
    for (const [k, rec] of this.restrictions.entries()) {
      if (now >= rec.blockedUntil) {
        this.restrictions.delete(k);
      }
      checked++;
      if (checked >= 512 && this.restrictions.size < this.maxRestrictions) break;
    }
  }

  _sweepExpiredBuckets(now) {
    let checked = 0;
    for (const [k, entry] of this.buckets.entries()) {
      if (now - entry.windowStart >= this.windowMs * 2) {
        this.buckets.delete(k);
      }
      checked++;
      if (this.buckets.size < this.maxEntries && checked >= 256) break;
    }
    return this.buckets.size < this.maxEntries;
  }

  _recordRestriction(key, blockedUntil, limit, now) {
    if (this.restrictions.size >= this.maxRestrictions) {
      this._sweepExpiredRestrictions(now);
      if (this.restrictions.size >= this.maxRestrictions && !this.restrictions.has(key)) {
        // NEVER evict active unexpired restrictions under saturation; fail closed for overflow keys
        this.saturatedUntil = Math.max(this.saturatedUntil, Math.min(blockedUntil, now + Math.min(this.windowMs, 15000)));
        return false;
      }
    }
    this.restrictions.set(key, { blockedUntil, limit });
    return true;
  }

  consume(key, limit, now = Date.now()) {
    const k = String(key || '');
    const max = Math.max(1, Number(limit) || 1);

    // Check protected restriction map first (immune to normal bucket overflow & saturation)
    const activeBlock = this.restrictions.get(k);
    if (activeBlock) {
      if (now < activeBlock.blockedUntil) {
        return {
          allowed: false,
          limit: max,
          remaining: 0,
          retryAfterSec: Math.max(1, Math.ceil((activeBlock.blockedUntil - now) / 1000))
        };
      }
      this.restrictions.delete(k);
    }

    if (now < this.saturatedUntil && !this.buckets.has(k)) {
      this._sweepExpiredRestrictions(now);
      if (this.restrictions.size >= this.maxRestrictions) {
        return {
          allowed: false,
          limit: max,
          remaining: 0,
          saturated: true,
          retryAfterSec: Math.max(1, Math.ceil((this.saturatedUntil - now) / 1000))
        };
      }
    }

    let entry = this.buckets.get(k);
    if (!entry) {
      if (this.buckets.size >= this.maxEntries && !this._sweepExpiredBuckets(now)) {
        // Storage pressure: do NOT prematurely evict active unexpired counters; fail closed for untracked keys
        this.bucketSaturatedUntil = Math.max(this.bucketSaturatedUntil, now + Math.min(this.windowMs, 5000));
        return {
          allowed: false,
          limit: max,
          remaining: 0,
          saturated: true,
          retryAfterSec: Math.max(1, Math.ceil((this.bucketSaturatedUntil - now) / 1000))
        };
      }
      entry = { count: 1, prevCount: 0, windowStart: now };
      this.buckets.set(k, entry);
      if (max <= 1) {
        // Track immediately if threshold is already reached on 1st call
        return { allowed: true, limit: max, remaining: 0, retryAfterSec: 0 };
      }
      return { allowed: true, limit: max, remaining: max - 1, retryAfterSec: 0 };
    }

    const elapsed = now - entry.windowStart;
    if (elapsed >= this.windowMs * 2) {
      entry.prevCount = 0;
      entry.count = 0;
      entry.windowStart = now;
    } else if (elapsed >= this.windowMs) {
      entry.prevCount = entry.count;
      entry.count = 0;
      entry.windowStart += this.windowMs;
    }

    const weight = Math.max(0, 1 - (now - entry.windowStart) / this.windowMs);
    const effective = entry.prevCount * weight + entry.count;

    // Touch LRU position
    this.buckets.delete(k);
    this.buckets.set(k, entry);

    if (effective >= max) {
      const retryAfterMs = Math.max(1000, this.windowMs - (now - entry.windowStart));
      this._recordRestriction(k, now + retryAfterMs, max, now);
      return {
        allowed: false,
        limit: max,
        remaining: 0,
        retryAfterSec: Math.ceil(retryAfterMs / 1000)
      };
    }

    entry.count += 1;
    const remaining = Math.max(0, Math.floor(max - (effective + 1)));
    return { allowed: true, limit: max, remaining, retryAfterSec: 0 };
  }

  get size() {
    return this.buckets.size;
  }

  get restrictionCount() {
    return this.restrictions.size;
  }
}
