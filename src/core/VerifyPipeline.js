'use strict';

const verify = require('../../verify');
const promisify = require('../adapters/promisify');

/**
 * Promise-returning orchestrator for jwt.verify.
 *
 * A thin wrapper around the legacy `verify.js` implementation, which now
 * routes claim validation through `ClaimValidationChain` and signature
 * verification through `AlgorithmRegistry`. Use this for `await` style
 * code without supplying a callback.
 */
class VerifyPipeline {
  /**
   * @returns {Promise<object>} Decoded payload (or `{header, payload, signature}`
   *   if `options.complete === true`).
   */
  execute(token, secretOrPublicKey, options = {}) {
    return promisify(verify)(token, secretOrPublicKey, options);
  }
}

module.exports = VerifyPipeline;
