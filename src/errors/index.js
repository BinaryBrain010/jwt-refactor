'use strict';

module.exports = {
  JsonWebTokenError: require('./JsonWebTokenError'),
  NotBeforeError: require('./NotBeforeError'),
  TokenExpiredError: require('./TokenExpiredError'),
  SignatureInvalidError: require('./SignatureInvalidError'),
  AlgorithmMismatchError: require('./AlgorithmMismatchError'),
  ErrorFactory: require('./ErrorFactory')
};
