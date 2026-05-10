'use strict';

/**
 * Abstract base for claim validators. Each subclass owns the rules for one
 * registered claim (exp, nbf, aud, iss, sub, jti, nonce, maxAge).
 *
 * Subclass contract:
 *   - `name` : string identifier ("exp", "nbf", ...) used by the chain for diagnostics
 *   - `applies(payload, options)` : boolean — whether this validator should run
 *   - `validate(payload, options, context)` : void or throws
 *
 * `context` carries pre-computed shared state: { now, clockTolerance }.
 */
class ClaimValidator {
  constructor(name) {
    this.name = name;
  }

  applies(/* payload, options */) {
    return true;
  }

  validate(/* payload, options, context */) {
    throw new Error(`ClaimValidator(${this.name}).validate not implemented`);
  }
}

module.exports = ClaimValidator;
