'use strict';

const ClaimValidator = require('./ClaimValidator');
const TokenExpiredError = require('../errors/TokenExpiredError');
const JsonWebTokenError = require('../errors/JsonWebTokenError');
const timespan = require('../util/timespan');

/**
 * Validates the `maxAge` option against the `iat` claim. Named "iat" because
 * the rule is "this token's iat must be within maxAge of now"; the option
 * lives on the verifier.
 */
class IatClaimValidator extends ClaimValidator {
  constructor() { super('maxAge'); }

  applies(payload, options) {
    return Boolean(options.maxAge);
  }

  validate(payload, options, context) {
    if (typeof payload.iat !== 'number') {
      throw new JsonWebTokenError('iat required when maxAge is specified');
    }

    const maxAgeTimestamp = timespan(options.maxAge, payload.iat);
    if (typeof maxAgeTimestamp === 'undefined') {
      throw new JsonWebTokenError(
        '"maxAge" should be a number of seconds or string representing a timespan eg: "1d", "20h", 60'
      );
    }
    if (context.now >= maxAgeTimestamp + (options.clockTolerance || 0)) {
      throw new TokenExpiredError('maxAge exceeded', new Date(maxAgeTimestamp * 1000));
    }
  }
}

module.exports = IatClaimValidator;
