'use strict';

const { KeyObject, createSecretKey, createPublicKey, createPrivateKey } = require('crypto');
const ErrorFactory = require('../errors/ErrorFactory');

/**
 * Normalize raw key material (string, Buffer, KeyObject, or callback function)
 * into a KeyObject. Two flavors:
 *
 *   - For verify: tries createPublicKey first, then createSecretKey.
 *   - For sign:   tries createPrivateKey first, then createSecretKey.
 *
 * The callback-style key provider used on verify (`(header, cb) => cb(err, key)`)
 * is handled by `resolveAsync()` — sync resolution refuses callbacks and throws
 * the same error the legacy code did.
 */

function tryConvertForVerify(raw) {
  if (raw == null) return null;
  if (raw instanceof KeyObject) return raw;
  try {
    return createPublicKey(raw);
  } catch (_) {
    try {
      return createSecretKey(typeof raw === 'string' ? Buffer.from(raw) : raw);
    } catch (_) {
      throw ErrorFactory.invalidKeyMaterial('secretOrPublicKey');
    }
  }
}

function tryConvertForSign(raw) {
  if (raw == null) return null;
  if (raw instanceof KeyObject) return raw;
  try {
    return createPrivateKey(raw);
  } catch (_) {
    try {
      return createSecretKey(typeof raw === 'string' ? Buffer.from(raw) : raw);
    } catch (_) {
      throw ErrorFactory.invalidKeyMaterial('secretOrPrivateKey');
    }
  }
}

/**
 * Asynchronous resolution that accepts either a value or a `(header, cb)`
 * function (JWKS-style). Always invokes `cb(err, key)` on the next tick to
 * keep the async contract uniform.
 */
function resolveAsync(secretOrCallback, header, side, cb) {
  const convert = side === 'verify' ? tryConvertForVerify : tryConvertForSign;
  const finish = (err, raw) => {
    if (err) return cb(ErrorFactory.keyCallbackError(err));
    try {
      cb(null, convert(raw));
    } catch (e) {
      cb(e);
    }
  };

  if (typeof secretOrCallback === 'function') {
    secretOrCallback(header, finish);
  } else {
    finish(null, secretOrCallback);
  }
}

module.exports = {
  tryConvertForVerify,
  tryConvertForSign,
  resolveAsync
};
