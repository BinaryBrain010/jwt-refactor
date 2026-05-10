'use strict';

const ClaimValidator = require('./ClaimValidator');
const JsonWebTokenError = require('../errors/JsonWebTokenError');

class AudClaimValidator extends ClaimValidator {
  constructor() { super('aud'); }

  applies(payload, options) {
    return Boolean(options.audience);
  }

  validate(payload, options /* , context */) {
    const audiences = Array.isArray(options.audience) ? options.audience : [options.audience];
    const target = Array.isArray(payload.aud) ? payload.aud : [payload.aud];

    const match = target.some(function (targetAudience) {
      return audiences.some(function (audience) {
        return audience instanceof RegExp ? audience.test(targetAudience) : audience === targetAudience;
      });
    });

    if (!match) {
      throw new JsonWebTokenError('jwt audience invalid. expected: ' + audiences.join(' or '));
    }
  }
}

module.exports = AudClaimValidator;
