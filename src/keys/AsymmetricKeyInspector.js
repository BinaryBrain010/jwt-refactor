'use strict';

const allowedAlgorithmsForKeys = {
  'ec':      ['ES256', 'ES384', 'ES512'],
  'rsa':     ['RS256', 'PS256', 'RS384', 'PS384', 'RS512', 'PS512'],
  'rsa-pss': ['PS256', 'PS384', 'PS512']
};

const allowedCurves = {
  ES256: 'prime256v1',
  ES384: 'secp384r1',
  ES512: 'secp521r1',
};

/**
 * Asymmetric-key validator. Confirms the supplied algorithm is permitted
 * for the key's type, and (for EC and RSA-PSS) that the key's parameters
 * match the algorithm's requirements.
 *
 * Used on both sign and verify paths. Returns silently on success; throws
 * a plain Error otherwise — preserving the original error type & messages.
 *
 * Inputs:
 *   algorithm — JOSE alg identifier, e.g. 'RS256'
 *   key       — Node KeyObject
 */
function validateAsymmetricKey(algorithm, key) {
  if (!algorithm || !key) return;

  const keyType = key.asymmetricKeyType;
  if (!keyType) return;

  const allowedAlgorithms = allowedAlgorithmsForKeys[keyType];
  if (!allowedAlgorithms) {
    throw new Error(`Unknown key type "${keyType}".`);
  }

  if (!allowedAlgorithms.includes(algorithm)) {
    throw new Error(
      `"alg" parameter for "${keyType}" key type must be one of: ${allowedAlgorithms.join(', ')}.`
    );
  }

  switch (keyType) {
    case 'ec': {
      const keyCurve = key.asymmetricKeyDetails.namedCurve;
      const allowedCurve = allowedCurves[algorithm];
      if (keyCurve !== allowedCurve) {
        throw new Error(`"alg" parameter "${algorithm}" requires curve "${allowedCurve}".`);
      }
      break;
    }
    case 'rsa-pss': {
      const length = parseInt(algorithm.slice(-3), 10);
      const { hashAlgorithm, mgf1HashAlgorithm, saltLength } = key.asymmetricKeyDetails;
      if (hashAlgorithm !== `sha${length}` || mgf1HashAlgorithm !== hashAlgorithm) {
        throw new Error(
          `Invalid key for this operation, its RSA-PSS parameters do not meet the requirements of "alg" ${algorithm}.`
        );
      }
      if (saltLength !== undefined && saltLength > length >> 3) {
        throw new Error(
          `Invalid key for this operation, its RSA-PSS parameter saltLength does not meet the requirements of "alg" ${algorithm}.`
        );
      }
      break;
    }
  }
}

module.exports = validateAsymmetricKey;
