'use strict';

const ClaimValidator = require('./ClaimValidator');
const NotBeforeError = require('../errors/NotBeforeError');
const JsonWebTokenError = require('../errors/JsonWebTokenError');

class NbfClaimValidator extends ClaimValidator {
  constructor() { super('nbf'); }

  applies(payload, options) {
    return typeof payload.nbf !== 'undefined' && !options.ignoreNotBefore;
  }

  validate(payload, options, context) {
    if (typeof payload.nbf !== 'number') {
      throw new JsonWebTokenError('invalid nbf value');
    }
    if (payload.nbf > context.now + (options.clockTolerance || 0)) {
      throw new NotBeforeError('jwt not active', new Date(payload.nbf * 1000));
    }
  }
}

module.exports = NbfClaimValidator;
