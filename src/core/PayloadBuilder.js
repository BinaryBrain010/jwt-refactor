'use strict';

const timespan = require('../util/timespan');
const ErrorFactory = require('../errors/ErrorFactory');

const OPTIONS_TO_CLAIMS = {
  audience: 'aud',
  issuer:   'iss',
  subject:  'sub',
  jwtid:    'jti'
};

/**
 * Builder for the JWT payload (claim set).
 *
 * Honors the legacy `mutatePayload` option: when true, the caller's input
 * object is the same instance as the output (claims are written onto it);
 * when false, a shallow copy is taken first. This preserves a long-standing
 * behavior some consumers depend on.
 *
 * Construction order is fixed and matches the original sign.js sequence so
 * that the resulting payload is byte-for-byte identical to the legacy code.
 */
class PayloadBuilder {
  constructor(input, { mutatePayload = false, isObjectPayload = false } = {}) {
    this._isObject = isObjectPayload;
    this._payload = isObjectPayload && !mutatePayload
      ? Object.assign({}, input)
      : input;
  }

  /**
   * Apply iat and (optionally) compute exp / nbf from timespan options.
   * Mirrors the original sign.js timestamp injection logic.
   */
  withTimestamps(options) {
    if (!this._isObject) return this;

    const timestamp = this._payload.iat || Math.floor(Date.now() / 1000);

    if (options.noTimestamp) {
      delete this._payload.iat;
    } else {
      this._payload.iat = timestamp;
    }

    if (typeof options.notBefore !== 'undefined') {
      this._payload.nbf = timespan(options.notBefore, timestamp);
      if (typeof this._payload.nbf === 'undefined') {
        throw ErrorFactory.invalidTimespan('notBefore');
      }
    }

    if (typeof options.expiresIn !== 'undefined') {
      this._payload.exp = timespan(options.expiresIn, timestamp);
      if (typeof this._payload.exp === 'undefined') {
        throw ErrorFactory.invalidTimespan('expiresIn');
      }
    }

    return this;
  }

  /**
   * Map sign-options (audience/issuer/subject/jwtid) onto their JWT
   * registered-claim names (aud/iss/sub/jti). Throws if a claim already
   * exists in the payload — matches the legacy "Bad option" errors.
   */
  withRegisteredClaimsFromOptions(options) {
    if (!this._isObject) return this;

    for (const [optKey, claim] of Object.entries(OPTIONS_TO_CLAIMS)) {
      if (typeof options[optKey] !== 'undefined') {
        if (typeof this._payload[claim] !== 'undefined') {
          throw new Error(
            `Bad "options.${optKey}" option. The payload already has an "${claim}" property.`
          );
        }
        this._payload[claim] = options[optKey];
      }
    }
    return this;
  }

  build() {
    return this._payload;
  }
}

module.exports = PayloadBuilder;
