'use strict';

const RsaAlgorithm = require('./RsaAlgorithm');

/**
 * RSA-PSS shares all of RSA's behavior (key type, modulus check, jws delegation).
 * It differs only in name/family — kept as a separate class so callers can
 * `instanceof RsaPssAlgorithm` if they ever need to discriminate.
 */
class RsaPssAlgorithm extends RsaAlgorithm {
  constructor(name) {
    super(name);
    this.family = 'RSA-PSS';
  }
}

module.exports = RsaPssAlgorithm;
