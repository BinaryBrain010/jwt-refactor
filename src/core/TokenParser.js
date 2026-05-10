'use strict';

const ErrorFactory = require('../errors/ErrorFactory');
const base64url = require('../util/base64url');

/**
 * Pure-function JWT segment parser. Splits "h.p.s" into its three components
 * and JSON-decodes the header. Does NOT verify the signature — that's the
 * algorithm strategy's job.
 *
 * Rejects with `ErrorFactory.malformed(...)` on any structural issue:
 *   - missing or non-string token
 *   - wrong number of segments
 *   - invalid base64url in header
 *   - invalid JSON in header
 */
function parse(token) {
  if (!token) {
    throw ErrorFactory.missing('jwt');
  }
  if (typeof token !== 'string') {
    throw ErrorFactory.badType('jwt', 'a string');
  }
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw ErrorFactory.malformed('jwt malformed');
  }
  const [headerSeg, payloadSeg, signatureSeg] = parts;
  let header;
  try {
    header = JSON.parse(base64url.decode(headerSeg));
  } catch (e) {
    throw ErrorFactory.malformed('jwt header is not valid JSON');
  }
  if (!header || typeof header !== 'object') {
    throw ErrorFactory.malformed('jwt header is not an object');
  }
  return {
    header,
    payloadSegment: payloadSeg,
    signatureSegment: signatureSeg,
    signingInput: `${headerSeg}.${payloadSeg}`,
    hasSignature: signatureSeg.trim() !== ''
  };
}

module.exports = { parse };
