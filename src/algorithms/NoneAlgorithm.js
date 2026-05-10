'use strict';

const AlgorithmStrategy = require('./AlgorithmStrategy');
const jwsAdapter = require('./jwsAdapter');

/**
 * The `none` algorithm: produces unsigned tokens. Its own class so that the
 * code-paths for "no signature" stay isolated and auditable. It is the
 * primary attack surface for algorithm-confusion bugs (CVE class), so future
 * security tightening lives here.
 */
class NoneAlgorithm extends AlgorithmStrategy {
  constructor() {
    super('none', 'NONE');
    this.signKeyType = null;
    this.verifyKeyType = null;
  }

  validateKeyForSign(/* key */) {
    // Intentionally permissive: caller is opting out of cryptographic protection.
  }

  validateKeyForVerify(/* key */) {}

  sign(args) {
    return jwsAdapter.sign(args);
  }

  createSign(args) {
    return jwsAdapter.createSign(args);
  }

  verify(jwt, key) {
    return jwsAdapter.verify(jwt, this.name, key);
  }
}

module.exports = NoneAlgorithm;
