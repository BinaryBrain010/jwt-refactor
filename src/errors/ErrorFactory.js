'use strict';

const JsonWebTokenError = require('./JsonWebTokenError');
const NotBeforeError = require('./NotBeforeError');
const TokenExpiredError = require('./TokenExpiredError');
const SignatureInvalidError = require('./SignatureInvalidError');
const AlgorithmMismatchError = require('./AlgorithmMismatchError');

/**
 * Centralized error construction. Stable `code` strings let callers
 * branch on machine-readable error categories instead of grepping `.message`.
 */
const ErrorFactory = {
  // --- Generic / option / shape errors ---
  generic(message, inner) {
    const err = new JsonWebTokenError(message, inner);
    err.code = 'ERR_JWT_GENERIC';
    return err;
  },

  malformed(reason = 'jwt malformed') {
    const err = new JsonWebTokenError(reason);
    err.code = 'ERR_JWT_MALFORMED';
    return err;
  },

  invalidToken(reason = 'invalid token') {
    const err = new JsonWebTokenError(reason);
    err.code = 'ERR_JWT_INVALID';
    return err;
  },

  missing(field) {
    const err = new JsonWebTokenError(`${field} must be provided`);
    err.code = 'ERR_JWT_MISSING';
    return err;
  },

  badType(field, expected) {
    const err = new JsonWebTokenError(`${field} must be ${expected}`);
    err.code = 'ERR_JWT_BAD_TYPE';
    return err;
  },

  invalidOption(message) {
    const err = new JsonWebTokenError(message);
    err.code = 'ERR_JWT_INVALID_OPTION';
    return err;
  },

  // --- Key errors ---
  invalidKeyMaterial(side = 'secretOrPublicKey') {
    const err = new JsonWebTokenError(`${side} is not valid key material`);
    err.code = 'ERR_JWT_INVALID_KEY';
    return err;
  },

  keyTypeMismatch(side, algorithm, expected) {
    const err = new JsonWebTokenError(`${side} must be ${expected} when using ${algorithm}`);
    err.code = 'ERR_JWT_KEY_TYPE_MISMATCH';
    return err;
  },

  keyTooSmall(side, algorithm, minBits = 2048) {
    const err = new JsonWebTokenError(`${side} has a minimum key size of ${minBits} bits for ${algorithm}`);
    err.code = 'ERR_JWT_KEY_TOO_SMALL';
    return err;
  },

  // --- Algorithm errors ---
  algorithmMismatch(expected, actual) {
    const err = new AlgorithmMismatchError(
      'invalid algorithm',
      expected,
      actual
    );
    err.code = 'ERR_JWT_ALG_MISMATCH';
    return err;
  },

  unknownAlgorithm(actual) {
    const err = new JsonWebTokenError(`unknown algorithm "${actual}"`);
    err.code = 'ERR_JWT_ALG_UNKNOWN';
    return err;
  },

  // --- Signature errors ---
  signatureInvalid(message = 'invalid signature') {
    const err = new SignatureInvalidError(message);
    err.code = 'ERR_JWT_SIG_INVALID';
    return err;
  },

  signatureRequired() {
    const err = new JsonWebTokenError('jwt signature is required');
    err.code = 'ERR_JWT_SIG_REQUIRED';
    return err;
  },

  // --- Claim errors ---
  expired(message, expiredAt) {
    const err = new TokenExpiredError(message, expiredAt);
    err.code = 'ERR_JWT_EXPIRED';
    return err;
  },

  notBefore(message, date) {
    const err = new NotBeforeError(message, date);
    err.code = 'ERR_JWT_NOT_BEFORE';
    return err;
  },

  invalidClaim(claim, expected) {
    const err = new JsonWebTokenError(`jwt ${claim} invalid. expected: ${expected}`);
    err.code = 'ERR_JWT_CLAIM_INVALID';
    return err;
  },

  audienceMismatch(audiences) {
    const err = new JsonWebTokenError(
      `jwt audience invalid. expected: ${Array.isArray(audiences) ? audiences.join(' or ') : audiences}`
    );
    err.code = 'ERR_JWT_AUD_INVALID';
    return err;
  },

  invalidClaimValue(claim) {
    const err = new JsonWebTokenError(`invalid ${claim} value`);
    err.code = 'ERR_JWT_CLAIM_BAD_VALUE';
    return err;
  },

  iatRequiredForMaxAge() {
    const err = new JsonWebTokenError('iat required when maxAge is specified');
    err.code = 'ERR_JWT_IAT_REQUIRED';
    return err;
  },

  // --- Key callback errors ---
  keyCallbackError(inner) {
    const err = new JsonWebTokenError(`error in secret or public key callback: ${inner.message}`);
    err.code = 'ERR_JWT_KEY_CALLBACK';
    return err;
  },

  syncCallbackKey() {
    const err = new JsonWebTokenError(
      'verify must be called asynchronous if secret or public key is provided as a callback'
    );
    err.code = 'ERR_JWT_SYNC_CALLBACK_KEY';
    return err;
  },

  // --- Timespan errors ---
  invalidTimespan(option) {
    const err = new JsonWebTokenError(
      `"${option}" should be a number of seconds or string representing a timespan eg: "1d", "20h", 60`
    );
    err.code = 'ERR_JWT_BAD_TIMESPAN';
    return err;
  }
};

module.exports = ErrorFactory;
