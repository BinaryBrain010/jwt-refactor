'use strict';

const ClaimValidator = require('./ClaimValidator');
const JsonWebTokenError = require('../errors/JsonWebTokenError');

class NonceClaimValidator extends ClaimValidator {
  constructor() { super('nonce'); }

  applies(payload, options) {
    return Boolean(options.nonce);
  }

  validate(payload, options /* , context */) {
    if (payload.nonce !== options.nonce) {
      throw new JsonWebTokenError('jwt nonce invalid. expected: ' + options.nonce);
    }
  }
}

module.exports = NonceClaimValidator;
