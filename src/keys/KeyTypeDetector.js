'use strict';

/**
 * Inspect a Node `KeyObject` and return a normalized descriptor.
 *
 * Returns `{ kind: 'symmetric' | 'asymmetric', subtype: 'rsa'|'rsa-pss'|'ec'|'ed'|'unknown' }`.
 * Caller is expected to have already converted raw input to a KeyObject.
 */
function detect(key) {
  if (!key) return { kind: 'unknown', subtype: 'unknown' };
  if (key.type === 'secret') {
    return { kind: 'symmetric', subtype: 'hmac' };
  }
  const akt = key.asymmetricKeyType;
  if (akt === 'rsa' || akt === 'rsa-pss') {
    return { kind: 'asymmetric', subtype: akt };
  }
  if (akt === 'ec') {
    return { kind: 'asymmetric', subtype: 'ec' };
  }
  if (akt === 'ed25519' || akt === 'ed448') {
    return { kind: 'asymmetric', subtype: 'ed' };
  }
  return { kind: 'asymmetric', subtype: 'unknown' };
}

module.exports = { detect };
