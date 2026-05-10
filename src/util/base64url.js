'use strict';

/**
 * Base64URL encoding/decoding helpers. Centralized so the wire format
 * lives in exactly one place.
 */

function encode(input, encoding = 'utf8') {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input, encoding);
  return buf.toString('base64')
    .replace(/=+$/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function decode(input, encoding = 'utf8') {
  return decodeToBuffer(input).toString(encoding);
}

function decodeToBuffer(input) {
  if (typeof input !== 'string') {
    throw new TypeError('base64url input must be a string');
  }
  const padded = input
    .replace(/-/g, '+')
    .replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64');
}

module.exports = { encode, decode, decodeToBuffer };
