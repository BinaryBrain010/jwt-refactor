'use strict';

const sign = require('../../sign');
const promisify = require('../adapters/promisify');

/**
 * Promise-returning orchestrator for jwt.sign.
 *
 * Currently a thin wrapper around the legacy `sign.js` implementation, which
 * already routes through:
 *   - `HeaderBuilder` / `PayloadBuilder` for the JOSE header & claim set
 *   - `AlgorithmRegistry` for crypto strategy dispatch
 *   - `SignOptionsSchema` for option validation
 *
 * The wrapper exists so consumers who want a Promise API can opt in via
 * `require('jsonwebtoken/internals').SignPipeline` instead of supplying a
 * callback to the legacy entry point.
 */
class SignPipeline {
  /**
   * @returns {Promise<string>} The signed JWT.
   */
  execute(payload, secretOrPrivateKey, options = {}) {
    return promisify(sign)(payload, secretOrPrivateKey, options);
  }
}

module.exports = SignPipeline;
