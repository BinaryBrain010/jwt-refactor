'use strict';

const validateAsymmetricKey = require('./src/keys/AsymmetricKeyInspector');
const registry = require('./src/algorithms/AlgorithmRegistry');
const HeaderBuilder = require('./src/core/HeaderBuilder');
const PayloadBuilder = require('./src/core/PayloadBuilder');
const { validateOptions, validatePayload } = require('./src/options/SignOptionsSchema');
const once = require('lodash.once');
const { KeyObject, createSecretKey, createPrivateKey } = require('crypto');

// `options_to_payload` (audience/issuer/subject/jwtid → aud/iss/sub/jti)
// now lives inside src/core/PayloadBuilder.

// Sign options that only make sense on object payloads — used to reject
// configurations like `jwt.sign("string-payload", secret, { audience: "x" })`.
const options_for_objects = [
  'expiresIn',
  'notBefore',
  'noTimestamp',
  'audience',
  'issuer',
  'subject',
  'jwtid',
];

module.exports = function (payload, secretOrPrivateKey, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  } else {
    options = options || {};
  }

  const isObjectPayload = typeof payload === 'object' &&
                        !Buffer.isBuffer(payload);

  const header = new HeaderBuilder()
    .withAlgorithm(options.algorithm)
    .withType(isObjectPayload ? 'JWT' : undefined)
    .withKid(options.keyid)
    .withCustom(options.header)
    .build();

  function failure(err) {
    if (callback) {
      return callback(err);
    }
    throw err;
  }

  if (!secretOrPrivateKey && options.algorithm !== 'none') {
    return failure(new Error('secretOrPrivateKey must have a value'));
  }

  if (secretOrPrivateKey != null && !(secretOrPrivateKey instanceof KeyObject)) {
    try {
      secretOrPrivateKey = createPrivateKey(secretOrPrivateKey);
    } catch (_) {
      try {
        secretOrPrivateKey = createSecretKey(typeof secretOrPrivateKey === 'string' ? Buffer.from(secretOrPrivateKey) : secretOrPrivateKey);
      } catch (_) {
        return failure(new Error('secretOrPrivateKey is not valid key material'));
      }
    }
  }

  // Strategy-driven key validation (replaces the inline HS/RS/PS/ES branching).
  // Note: registry lookup is deferred until after `validateOptions` runs, so a
  // bogus `options.algorithm` raises the original schema error rather than
  // "unknown algorithm". Inline pre-checks below preserve the original error
  // ordering for the HS/RS/PS/ES family-vs-key-type mismatch case.
  if (header.alg.startsWith('HS') && secretOrPrivateKey.type !== 'secret') {
    return failure(new Error(`secretOrPrivateKey must be a symmetric key when using ${header.alg}`));
  } else if (/^(?:RS|PS|ES)/.test(header.alg)) {
    if (secretOrPrivateKey.type !== 'private') {
      return failure(new Error(`secretOrPrivateKey must be an asymmetric key when using ${header.alg}`));
    }
    if (!options.allowInsecureKeySizes &&
      !header.alg.startsWith('ES') &&
      secretOrPrivateKey.asymmetricKeyDetails !== undefined &&
      secretOrPrivateKey.asymmetricKeyDetails.modulusLength < 2048) {
      return failure(new Error(`secretOrPrivateKey has a minimum key size of 2048 bits for ${header.alg}`));
    }
  }

  if (typeof payload === 'undefined') {
    return failure(new Error('payload is required'));
  } else if (isObjectPayload) {
    try {
      validatePayload(payload);
    }
    catch (error) {
      return failure(error);
    }
  } else {
    const invalid_options = options_for_objects.filter(function (opt) {
      return typeof options[opt] !== 'undefined';
    });

    if (invalid_options.length > 0) {
      return failure(new Error('invalid ' + invalid_options.join(',') + ' option for ' + (typeof payload ) + ' payload'));
    }
  }

  // Build payload via PayloadBuilder. Honors options.mutatePayload to preserve
  // legacy behavior where the caller's input object can be the same instance
  // that gets the iat/exp/nbf/aud/iss/sub/jti claims written onto it.
  const payloadBuilder = new PayloadBuilder(payload, {
    mutatePayload: !!options.mutatePayload,
    isObjectPayload
  });
  payload = payloadBuilder.build();

  if (typeof payload.exp !== 'undefined' && typeof options.expiresIn !== 'undefined') {
    return failure(new Error('Bad "options.expiresIn" option the payload already has an "exp" property.'));
  }

  if (typeof payload.nbf !== 'undefined' && typeof options.notBefore !== 'undefined') {
    return failure(new Error('Bad "options.notBefore" option the payload already has an "nbf" property.'));
  }

  try {
    validateOptions(options);
  }
  catch (error) {
    return failure(error);
  }

  // Algorithm string is now known-valid; resolve the strategy that will sign.
  // Inline checks above have already enforced key/algorithm pairing for HS/RS/PS/ES;
  // the strategy here is responsible only for the crypto dispatch.
  let strategy;
  try {
    strategy = registry.get(header.alg);
  } catch (err) {
    return failure(err);
  }

  if (!options.allowInvalidAsymmetricKeyTypes) {
    try {
      validateAsymmetricKey(header.alg, secretOrPrivateKey);
    } catch (error) {
      return failure(error);
    }
  }

  try {
    payloadBuilder
      .withTimestamps(options)
      .withRegisteredClaimsFromOptions(options);
  } catch (err) {
    return failure(err);
  }
  payload = payloadBuilder.build();

  const encoding = options.encoding || 'utf8';
  const signArgs = { header, payload, key: secretOrPrivateKey, encoding };

  if (typeof callback === 'function') {
    callback = once(callback);

    strategy.createSign(signArgs)
      .once('error', callback)
      .once('done', function (signature) {
        try {
          if (typeof strategy.validateSignature === 'function') {
            strategy.validateSignature(signature, options);
          }
        } catch (err) {
          return callback(err);
        }
        callback(null, signature);
      });
  } else {
    const signature = strategy.sign(signArgs);
    if (typeof strategy.validateSignature === 'function') {
      strategy.validateSignature(signature, options);
    }
    return signature;
  }
};
