'use strict';

/**
 * Abstract base for algorithm strategies. Concrete subclasses are responsible
 * for declaring their algorithm name, family, and acceptable key types, and
 * for delegating the actual cryptographic work (typically to `jwsAdapter`).
 *
 * Subclass contract:
 *   - `name`       : the JOSE alg identifier, e.g. 'HS256'
 *   - `family`     : 'HMAC' | 'RSA' | 'RSA-PSS' | 'ECDSA' | 'NONE'
 *   - `signKeyType`: 'secret' | 'private'  — what key.type must be on sign
 *   - `verifyKeyType`: 'secret' | 'public' — what key.type must be on verify
 *   - `validateKeyForSign(key, options)` — extra family-specific checks
 *   - `validateKeyForVerify(key, options)`
 *   - `sign({ header, payload, key, encoding })` → string  (full JWT)
 *   - `verify(jwt, key)` → boolean
 *   - `signAsync(...)` → EventEmitter from jws.createSign (optional)
 */
class AlgorithmStrategy {
  constructor(name, family) {
    this.name = name;
    this.family = family;
  }

  // Default: no extra checks beyond key.type, which the registry checks.
  validateKeyForSign(/* key, options */) {}
  validateKeyForVerify(/* key, options */) {}

  // Subclasses must implement.
  sign(/* { header, payload, key, encoding } */) {
    throw new Error(`AlgorithmStrategy.sign not implemented for ${this.name}`);
  }
  verify(/* jwt, key */) {
    throw new Error(`AlgorithmStrategy.verify not implemented for ${this.name}`);
  }
}

module.exports = AlgorithmStrategy;
