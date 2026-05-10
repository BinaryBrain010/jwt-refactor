'use strict';

const sinon = require('sinon');

/**
 * Run `fn` with the system clock frozen at `nowMs` (a number of ms since epoch
 * or a Date). Always restores the clock, even if `fn` throws or returns a
 * rejecting Promise.
 *
 * Replaces the per-file `beforeEach(() => clock = sinon.useFakeTimers(...))`
 * boilerplate (~20 sites in the original suite).
 *
 * Usage:
 *   await withFrozenTime(0, async () => {
 *     const t = jwt.sign({}, 'secret', { expiresIn: '1h' });
 *     // ... assertions about t
 *   });
 */
async function withFrozenTime(nowMs, fn) {
  const clock = sinon.useFakeTimers({ now: nowMs });
  try {
    return await fn();
  } finally {
    clock.restore();
  }
}

module.exports = { withFrozenTime };
