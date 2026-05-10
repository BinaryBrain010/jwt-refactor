'use strict';

const ClaimValidator = require('./ClaimValidator');
const JsonWebTokenError = require('../errors/JsonWebTokenError');

class JtiClaimValidator extends ClaimValidator {
  constructor() { super('jti'); }

  applies(payload, options) {
    return Boolean(options.jwtid);
  }

  validate(payload, options /* , context */) {
    if (payload.jti !== options.jwtid) {
      throw new JsonWebTokenError('jwt jwtid invalid. expected: ' + options.jwtid);
    }
  }
}

module.exports = JtiClaimValidator;
