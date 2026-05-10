'use strict';

const JsonWebTokenError = require('./JsonWebTokenError');

class TokenExpiredError extends JsonWebTokenError {
  constructor(message, expiredAt) {
    super(message);
    this.name = 'TokenExpiredError';
    this.expiredAt = expiredAt;
  }
}

module.exports = TokenExpiredError;
