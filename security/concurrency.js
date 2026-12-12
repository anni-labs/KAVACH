/**
 * Bounded Concurrency Pool with Cancellation Propagation (AbortSignal) for KAVACH v4.0.
 * Protects OCR, Audio Deepfake Inference, External AI, and Scrypt Hashing from resource exhaustion.
 * Capacity is held strictly until the underlying task has settled, even if cleanup exceeds grace period.
 */

import { httpError } from './validation.js';

export class ConcurrencyPool {
  constructor({ name = 'pool', maxConcurrent = 2, busyMessage = 'Service busy; retry shortly', busyStatus = 429 } = {}) {
    this.name = name;
    this.maxConcurrent = Math.max(1, Number(maxConcurrent) || 1);
    this.busyMessage = busyMessage;
    this.busyStatus = busyStatus;
    this.active = 0;
  }

  async run(fn, { timeoutMs = 18000, parentSignal = null, retryAfterSec = 3, cleanupGraceMs = 5000 } = {}) {
    if (parentSignal?.aborted) {
      throw httpError(499, 'Request aborted by client');
    }
    if (this.active >= this.maxConcurrent) {
      throw httpError(this.busyStatus, this.busyMessage, { retryAfterSec });
    }

    this.active += 1;
    let released = false;
    const releaseCapacity = () => {
      if (!released) {
        released = true;
        this.active = Math.max(0, this.active - 1);
      }
    };

    const ac = new AbortController();
    let timedOut = false;
    let onParentAbort = null;

    if (parentSignal) {
      onParentAbort = () => ac.abort(parentSignal.reason || new Error('Client aborted'));
      parentSignal.addEventListener('abort', onParentAbort, { once: true });
    }

    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            ac.abort(new Error(`${this.name} operation timed out`));
          }, timeoutMs)
        : null;

    const cleanupListeners = () => {
      if (timer) clearTimeout(timer);
      if (parentSignal && onParentAbort) {
        parentSignal.removeEventListener('abort', onParentAbort);
      }
    };

    const workPromise = Promise.resolve()
      .then(() => fn(ac.signal))
      .finally(() => {
        cleanupListeners();
        releaseCapacity();
      });
    // Prevent unhandled rejection when caller rejects early after cleanupGraceMs
    workPromise.catch(() => {});

    let abortedEarly = false;
    const abortPromise = new Promise((_, reject) => {
      const rejectAbort = () => {
        abortedEarly = true;
        reject(httpError(timedOut ? 504 : 499, timedOut ? `${this.name} timed out` : 'Request aborted'));
      };
      if (ac.signal.aborted) {
        rejectAbort();
        return;
      }
      ac.signal.addEventListener('abort', rejectAbort, { once: true });
    });

    try {
      return await Promise.race([workPromise, abortPromise]);
    } catch (err) {
      cleanupListeners();
      if (abortedEarly || ac.signal.aborted) {
        await Promise.race([
          workPromise.catch(() => {}),
          cleanupGraceMs > 0 ? new Promise((r) => setTimeout(r, cleanupGraceMs)) : new Promise(() => {})
        ]);
      }
      throw err;
    }
  }
}
