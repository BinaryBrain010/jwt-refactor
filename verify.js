'use strict';

const JsonWebTokenError = require('./src/errors/JsonWebTokenError');
const ErrorFactory = require('./src/errors/ErrorFactory');
const ClaimValidationChain = require('./src/claims/ClaimValidationChain');
const { validateOptionShape } = require('./src/options/VerifyOptionsSchema');
const decode = require('./decode');
const validateAsymmetricKey = require('./src/keys/AsymmetricKeyInspector');
const registry = require('./src/algorithms/AlgorithmRegistry');
const { KeyObject, createSecretKey, createPublicKey } = require('crypto');

const claimChain = new ClaimValidationChain();

let _allowlistWarningEmitted = false;
function emitAlgorithmsAllowlistWarning() {
  if (_allowlistWarningEmitted || process.env.JWT_SUPPRESS_DEPRECATIONS) return;
  _allowlistWarningEmitted = true;
  process.emitWarning(
    'jwt.verify called without an explicit "algorithms" option; this is a known ' +
    'algorithm-confusion vector and will be required in v10. Pass options.algorithms ' +
    '= [...] explicitly to silence this warning.',
    'DeprecationWarning',
    'JWT_NO_ALGORITHMS_ALLOWLIST'
  );
}

// Pre-computed default allowlists (used when caller omits options.algorithms).
const HS_ALGS = registry.listByFamily('HMAC');
const EC_KEY_ALGS = registry.listByFamily('ECDSA');
const RSA_KEY_ALGS = registry.listByFamily('RSA').concat(registry.listByFamily('RSA-PSS'));
const PUB_KEY_ALGS = RSA_KEY_ALGS.slice();

module.exports = function (jwtString, secretOrPublicKey, options, callback) {
  if ((typeof options === 'function') && !callback) {
    callback = options;
    options = {};
  }

  if (!options) {
    options = {};
  }

  //clone this object since we are going to mutate it.
  options = Object.assign({}, options);

  let done;

  if (callback) {
    done = callback;
  } else {
    done = function(err, data) {
      if (err) throw err;
      return data;
    };
  }

  const optionShapeError = validateOptionShape(options);
  if (optionShapeError) {
    return done(optionShapeError);
  }

  const clockTimestamp = options.clockTimestamp || Math.floor(Date.now() / 1000);

  if (!jwtString){
    return done(new JsonWebTokenError('jwt must be provided'));
  }

  if (typeof jwtString !== 'string') {
    return done(new JsonWebTokenError('jwt must be a string'));
  }

  const parts = jwtString.split('.');

  if (parts.length !== 3){
    return done(new JsonWebTokenError('jwt malformed'));
  }

  let decodedToken;

  try {
    decodedToken = decode(jwtString, { complete: true });
  } catch(err) {
    return done(err);
  }

  if (!decodedToken) {
    return done(new JsonWebTokenError('invalid token'));
  }

  const header = decodedToken.header;
  let getSecret;

  if(typeof secretOrPublicKey === 'function') {
    if(!callback) {
      return done(ErrorFactory.syncCallbackKey());
    }

    getSecret = secretOrPublicKey;
  }
  else {
    getSecret = function(header, secretCallback) {
      return secretCallback(null, secretOrPublicKey);
    };
  }

  return getSecret(header, function(err, secretOrPublicKey) {
    if(err) {
      return done(ErrorFactory.keyCallbackError(err));
    }

    const hasSignature = parts[2].trim() !== '';

    if (!hasSignature && secretOrPublicKey){
      return done(ErrorFactory.signatureRequired());
    }

    if (hasSignature && !secretOrPublicKey) {
      return done(new JsonWebTokenError('secret or public key must be provided'));
    }

    if (!hasSignature && !options.algorithms) {
      return done(new JsonWebTokenError('please specify "none" in "algorithms" to verify unsigned tokens'));
    }

    if (secretOrPublicKey != null && !(secretOrPublicKey instanceof KeyObject)) {
      try {
        secretOrPublicKey = createPublicKey(secretOrPublicKey);
      } catch (_) {
        try {
          secretOrPublicKey = createSecretKey(typeof secretOrPublicKey === 'string' ? Buffer.from(secretOrPublicKey) : secretOrPublicKey);
        } catch (_) {
          return done(ErrorFactory.invalidKeyMaterial('secretOrPublicKey'));
        }
      }
    }

    if (!options.algorithms) {
      // SECURITY: omitting `algorithms` lets the verifier accept whatever
      // algorithm the (potentially attacker-controlled) header declares,
      // subject to it being plausible for the key type. This is the
      // algorithm-confusion footgun. Emit a one-shot deprecation warning
      // and fall back to the legacy auto-detect for now; v10 will require
      // an explicit allowlist.
      emitAlgorithmsAllowlistWarning();

      if (secretOrPublicKey.type === 'secret') {
        options.algorithms = HS_ALGS;
      } else if (['rsa', 'rsa-pss'].includes(secretOrPublicKey.asymmetricKeyType)) {
        options.algorithms = RSA_KEY_ALGS;
      } else if (secretOrPublicKey.asymmetricKeyType === 'ec') {
        options.algorithms = EC_KEY_ALGS;
      } else {
        options.algorithms = PUB_KEY_ALGS;
      }
    }

    if (options.algorithms.indexOf(decodedToken.header.alg) === -1) {
      return done(new JsonWebTokenError('invalid algorithm'));
    }

    // Resolve and validate via the strategy.
    let strategy;
    try {
      strategy = registry.get(header.alg);
    } catch (err) {
      return done(err);
    }

    try {
      strategy.validateKeyForVerify(secretOrPublicKey, options);
    } catch (err) {
      return done(err);
    }

    if (!options.allowInvalidAsymmetricKeyTypes) {
      try {
        validateAsymmetricKey(header.alg, secretOrPublicKey);
      } catch (e) {
        return done(e);
      }
    }

    let valid;
    try {
      valid = strategy.verify(jwtString, secretOrPublicKey);
    } catch (e) {
      return done(e);
    }

    if (!valid) {
      return done(new JsonWebTokenError('invalid signature'));
    }

    const payload = decodedToken.payload;

    try {
      claimChain.run(payload, options, {
        now: clockTimestamp,
        clockTolerance: options.clockTolerance || 0
      });
    } catch (err) {
      return done(err);
    }

    if (options.complete === true) {
      const signature = decodedToken.signature;

      return done(null, {
        header: header,
        payload: payload,
        signature: signature
      });
    }

    return done(null, payload);
  });
};
