'use strict';

const includes = require('lodash.includes');
const isBoolean = require('lodash.isboolean');
const isInteger = require('lodash.isinteger');
const isNumber = require('lodash.isnumber');
const isPlainObject = require('lodash.isplainobject');
const isString = require('lodash.isstring');
const registry = require('../algorithms/AlgorithmRegistry');

const SUPPORTED_ALGS = registry.list();

const sign_options_schema = {
  expiresIn: { isValid: function(v) { return isInteger(v) || (isString(v) && v); }, message: '"expiresIn" should be a number of seconds or string representing a timespan' },
  notBefore: { isValid: function(v) { return isInteger(v) || (isString(v) && v); }, message: '"notBefore" should be a number of seconds or string representing a timespan' },
  audience:  { isValid: function(v) { return isString(v) || Array.isArray(v); }, message: '"audience" must be a string or array' },
  algorithm: { isValid: includes.bind(null, SUPPORTED_ALGS), message: '"algorithm" must be a valid string enum value' },
  header:    { isValid: isPlainObject, message: '"header" must be an object' },
  encoding:  { isValid: isString,      message: '"encoding" must be a string' },
  issuer:    { isValid: isString,      message: '"issuer" must be a string' },
  subject:   { isValid: isString,      message: '"subject" must be a string' },
  jwtid:     { isValid: isString,      message: '"jwtid" must be a string' },
  noTimestamp: { isValid: isBoolean,   message: '"noTimestamp" must be a boolean' },
  keyid:     { isValid: isString,      message: '"keyid" must be a string' },
  mutatePayload: { isValid: isBoolean, message: '"mutatePayload" must be a boolean' },
  allowInsecureKeySizes: { isValid: isBoolean, message: '"allowInsecureKeySizes" must be a boolean' },
  allowInvalidAsymmetricKeyTypes: { isValid: isBoolean, message: '"allowInvalidAsymmetricKeyTypes" must be a boolean' }
};

const registered_claims_schema = {
  iat: { isValid: isNumber, message: '"iat" should be a number of seconds' },
  exp: { isValid: isNumber, message: '"exp" should be a number of seconds' },
  nbf: { isValid: isNumber, message: '"nbf" should be a number of seconds' }
};

function validate(schema, allowUnknown, object, parameterName) {
  if (!isPlainObject(object)) {
    throw new Error('Expected "' + parameterName + '" to be a plain object.');
  }
  Object.keys(object).forEach(function(key) {
    // Use hasOwnProperty to avoid Object.prototype pollution lookups
    // (e.g. payload `{"__proto__": {...}}` previously crashed the validator).
    const validator = Object.prototype.hasOwnProperty.call(schema, key) ? schema[key] : undefined;
    if (!validator) {
      if (!allowUnknown) {
        throw new Error('"' + key + '" is not allowed in "' + parameterName + '"');
      }
      return;
    }
    if (!validator.isValid(object[key])) {
      throw new Error(validator.message);
    }
  });
}

module.exports = {
  validateOptions(options) {
    return validate(sign_options_schema, false, options, 'options');
  },
  validatePayload(payload) {
    return validate(registered_claims_schema, true, payload, 'payload');
  },
  SUPPORTED_ALGS
};
