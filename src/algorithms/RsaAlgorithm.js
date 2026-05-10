'use strict';

const AlgorithmStrategy = require('./AlgorithmStrategy');
const jwsAdapter = require('./jwsAdapter');
const ErrorFactory = require('../errors/ErrorFactory');

class RsaAlgorithm extends AlgorithmStrategy {
  constructor(name) {
    super(name, 'RSA');
    this.signKeyType = 'private';
    this.verifyKeyType = 'public';
    this.minModulusBits = 2048;
  }

  validateKeyForSign(key, options = {}) {
    if (key.type !== 'private') {
      throw ErrorFactory.keyTypeMismatch('secretOrPrivateKey', this.name, 'an asymmetric key');
    }
    if (!options.allowInsecureKeySizes &&
        key.asymmetricKeyDetails !== undefined &&
        key.asymmetricKeyDetails.modulusLength < this.minModulusBits) {
      throw ErrorFactory.keyTooSmall('secretOrPrivateKey', this.name, this.minModulusBits);
    }
  }

  validateKeyForVerify(key) {
    if (key.type !== 'public') {
      throw ErrorFactory.keyTypeMismatch('secretOrPublicKey', this.name, 'an asymmetric key');
    }
  }

  validateSignature(signature, options = {}) {
    // Legacy belt-and-braces check: short signatures imply weak key size,
    // even when asymmetricKeyDetails was unavailable at sign time.
    if (!options.allowInsecureKeySizes && signature.length < 256) {
      throw ErrorFactory.keyTooSmall('secretOrPrivateKey', this.name, this.minModulusBits);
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

module.exports = RsaAlgorithm;
