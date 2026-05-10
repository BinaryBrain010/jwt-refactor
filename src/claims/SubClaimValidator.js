'use strict';

const ClaimValidator = require('./ClaimValidator');
const JsonWebTokenError = require('../errors/JsonWebTokenError');

class SubClaimValidator extends ClaimValidator {
  constructor() { super('sub'); }

  applies(payload, options) {
    return Boolean(options.subject);
  }

  validate(payload, options /* , context */) {
    if (payload.sub !== options.subject) {
      throw new JsonWebTokenError('jwt subject invalid. expected: ' + options.subject);
    }
  }
}

module.exports = SubClaimValidator;
