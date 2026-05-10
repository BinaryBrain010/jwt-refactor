'use strict';

const NbfClaimValidator = require('./NbfClaimValidator');
const ExpClaimValidator = require('./ExpClaimValidator');
const AudClaimValidator = require('./AudClaimValidator');
const IssClaimValidator = require('./IssClaimValidator');
const SubClaimValidator = require('./SubClaimValidator');
const JtiClaimValidator = require('./JtiClaimValidator');
const NonceClaimValidator = require('./NonceClaimValidator');
const IatClaimValidator = require('./IatClaimValidator');

/**
 * Chain of Responsibility for verify-side claim validation.
 *
 * Validators run in fixed order matching the original verify.js sequence:
 *   nbf → exp → audience → issuer → subject → jwtid → nonce → maxAge
 *
 * `applies()` is consulted first; if it returns false, the validator is
 * skipped entirely (no error). On the first thrown error the chain
 * short-circuits — order matters, e.g. nbf takes precedence over exp.
 */
class ClaimValidationChain {
  constructor(validators) {
    this._validators = validators || ClaimValidationChain.defaultValidators();
  }

  static defaultValidators() {
    return [
      new NbfClaimValidator(),
      new ExpClaimValidator(),
      new AudClaimValidator(),
      new IssClaimValidator(),
      new SubClaimValidator(),
      new JtiClaimValidator(),
      new NonceClaimValidator(),
      new IatClaimValidator(),
    ];
  }

  /**
   * @param {object} payload Decoded JWT payload
   * @param {object} options Verify options
   * @param {object} context { now: number, clockTolerance: number }
   */
  run(payload, options, context) {
    for (const validator of this._validators) {
      if (validator.applies(payload, options)) {
        validator.validate(payload, options, context);
      }
    }
  }
}

module.exports = ClaimValidationChain;
