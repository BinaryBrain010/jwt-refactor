'use strict';

const AlgorithmStrategy = require('./AlgorithmStrategy');
const jwsAdapter = require('./jwsAdapter');
const ErrorFactory = require('../errors/ErrorFactory');

class HmacAlgorithm extends AlgorithmStrategy {
  constructor(name) {
    super(name, 'HMAC');
    this.signKeyType = 'secret';
    this.verifyKeyType = 'secret';
  }

  validateKeyForSign(key) {
    if (key.type !== 'secret') {
      throw ErrorFactory.keyTypeMismatch('secretOrPrivateKey', this.name, 'a symmetric key');
    }
  }

  validateKeyForVerify(key) {
    if (key.type !== 'secret') {
      throw ErrorFactory.keyTypeMismatch('secretOrPublicKey', this.name, 'a symmetric key');
    }
  }

  sign(args) {
    return jwsAdapter.sign(args);
  }

  createSign(args) {
    return jwsAdapter.createSign(args);
  }

  verify(jwt, key) {
    return jwsAdapter.verify(jwt, this.name, key);
  }
}

module.exports = HmacAlgorithm;
