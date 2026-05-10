'use strict';

const ClaimValidator = require('./ClaimValidator');
const JsonWebTokenError = require('../errors/JsonWebTokenError');

class IssClaimValidator extends ClaimValidator {
  constructor() { super('iss'); }

  applies(payload, options) {
    return Boolean(options.issuer);
  }

  validate(payload, options /* , context */) {
    const invalid =
      (typeof options.issuer === 'string' && payload.iss !== options.issuer) ||
      (Array.isArray(options.issuer) && options.issuer.indexOf(payload.iss) === -1);

    if (invalid) {
      throw new JsonWebTokenError('jwt issuer invalid. expected: ' + options.issuer);
    }
  }
}

module.exports = IssClaimValidator;
