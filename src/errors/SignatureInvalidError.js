'use strict';

const JsonWebTokenError = require('./JsonWebTokenError');

class SignatureInvalidError extends JsonWebTokenError {
  constructor(message = 'invalid signature') {
    super(message);
    this.name = 'SignatureInvalidError';
  }
}

module.exports = SignatureInvalidError;
