'use strict';

const AlgorithmStrategy = require('./AlgorithmStrategy');
const jwsAdapter = require('./jwsAdapter');
const ErrorFactory = require('../errors/ErrorFactory');

class EcdsaAlgorithm extends AlgorithmStrategy {
  constructor(name) {
    super(name, 'ECDSA');
    this.signKeyType = 'private';
    this.verifyKeyType = 'public';
  }

  validateKeyForSign(key) {
    if (key.type !== 'private') {
      throw ErrorFactory.keyTypeMismatch('secretOrPrivateKey', this.name, 'an asymmetric key');
    }
  }

  validateKeyForVerify(key) {
    if (key.type !== 'public') {
      throw ErrorFactory.keyTypeMismatch('secretOrPublicKey', this.name, 'an asymmetric key');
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

module.exports = EcdsaAlgorithm;
