'use strict';

const JsonWebTokenError = require('../errors/JsonWebTokenError');

/**
 * Validate the most common verify-side option types. Returns a JsonWebTokenError
 * (does not throw) so the caller can route it through the dual sync/async
 * `done` helper without rewrapping. Returns null when all options are valid.
 */
function validateOptionShape(options) {
  if (options.clockTimestamp && typeof options.clockTimestamp !== 'number') {
    return new JsonWebTokenError('clockTimestamp must be a number');
  }

  if (options.nonce !== undefined && (typeof options.nonce !== 'string' || options.nonce.trim() === '')) {
    return new JsonWebTokenError('nonce must be a non-empty string');
  }

  if (options.allowInvalidAsymmetricKeyTypes !== undefined && typeof options.allowInvalidAsymmetricKeyTypes !== 'boolean') {
    return new JsonWebTokenError('allowInvalidAsymmetricKeyTypes must be a boolean');
  }

  return null;
}

module.exports = { validateOptionShape };
