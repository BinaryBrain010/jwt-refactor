'use strict';

const base64url = require('../../src/util/base64url');

/**
 * Construct an arbitrary "header.payload.signature" JWT string from raw parts.
 *
 * Used to produce malformed or attacker-controlled tokens for negative tests
 * — far cleaner than the ad-hoc string concatenation that previously lived
 * inline in jwt.malicious.tests.js.
 */
function tokenWith({ header = { alg: 'HS256', typ: 'JWT' }, payload = {}, signature = '' } = {}) {
  const headerSeg  = typeof header  === 'string' ? header  : base64url.encode(JSON.stringify(header));
  const payloadSeg = typeof payload === 'string' ? payload : base64url.encode(JSON.stringify(payload));
  return `${headerSeg}.${payloadSeg}.${signature}`;
}

/** Flip one bit at byte position `i` of `s`. */
function flipBit(s, i, bit = 0) {
  const arr = Buffer.from(s);
  arr[i] = arr[i] ^ (1 << bit);
  return arr.toString();
}

/** Return all single-byte mutations of `s`. */
function* allBitFlips(s) {
  for (let i = 0; i < s.length; i++) {
    for (let bit = 0; bit < 8; bit++) {
      yield flipBit(s, i, bit);
    }
  }
}

module.exports = { tokenWith, flipBit, allBitFlips };
