'use strict';

const JsonWebTokenError = require('./JsonWebTokenError');

class AlgorithmMismatchError extends JsonWebTokenError {
  constructor(message, expected, actual) {
    super(message);
    this.name = 'AlgorithmMismatchError';
    if (expected !== undefined) this.expected = expected;
    if (actual !== undefined) this.actual = actual;
  }
}

module.exports = AlgorithmMismatchError;
