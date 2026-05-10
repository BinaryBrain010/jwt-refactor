'use strict';

const { timingSafeEqual } = require('crypto');

/**
 * Constant-time equality for two Buffers/strings of any length.
 * Returns false (without leaking) when lengths differ.
 *
 * Useful for in-house signature/MAC comparisons. The bundled `jws`
 * package already does this internally for signatures; this helper is
 * here for the few places we compare arbitrary opaque strings.
 */
module.exports = function constantTimeEquals(a, b) {
  const bufA = Buffer.isBuffer(a) ? a : Buffer.from(String(a));
  const bufB = Buffer.isBuffer(b) ? b : Buffer.from(String(b));
  if (bufA.length !== bufB.length) {
    // Compare with self to keep timing flat-ish even on length mismatch.
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
};
