'use strict';

const validateAsymmetricKey = require('./AsymmetricKeyInspector');

/**
 * Validate that a materialized key is suitable for the given algorithm.
 * Delegates to the strategy for the family check, and to AsymmetricKeyInspector
 * for the curve / PSS-parameter checks (unless the caller has explicitly
 * opted out with `allowInvalidAsymmetricKeyTypes`).
 */
function validate(strategy, key, options, side /* 'sign' | 'verify' */) {
  if (strategy.name === 'none') return;

  if (side === 'sign') {
    strategy.validateKeyForSign(key, options || {});
  } else {
    strategy.validateKeyForVerify(key, options || {});
  }

  if (!options || !options.allowInvalidAsymmetricKeyTypes) {
    validateAsymmetricKey(strategy.name, key);
  }
}

module.exports = { validate };
