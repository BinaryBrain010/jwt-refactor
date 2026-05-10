'use strict';

const ClaimValidator = require('./ClaimValidator');
const TokenExpiredError = require('../errors/TokenExpiredError');
const JsonWebTokenError = require('../errors/JsonWebTokenError');

class ExpClaimValidator extends ClaimValidator {
  constructor() { super('exp'); }

  applies(payload, options) {
    return typeof payload.exp !== 'undefined' && !options.ignoreExpiration;
  }

  validate(payload, options, context) {
    if (typeof payload.exp !== 'number') {
      throw new JsonWebTokenError('invalid exp value');
    }
    if (context.now >= payload.exp + (options.clockTolerance || 0)) {
      throw new TokenExpiredError('jwt expired', new Date(payload.exp * 1000));
    }
  }
}

module.exports = ExpClaimValidator;
