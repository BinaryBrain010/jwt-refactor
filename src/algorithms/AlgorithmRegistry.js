'use strict';

const HmacAlgorithm = require('./HmacAlgorithm');
const RsaAlgorithm = require('./RsaAlgorithm');
const RsaPssAlgorithm = require('./RsaPssAlgorithm');
const EcdsaAlgorithm = require('./EcdsaAlgorithm');
const NoneAlgorithm = require('./NoneAlgorithm');
const ErrorFactory = require('../errors/ErrorFactory');

/**
 * Singleton registry of AlgorithmStrategy instances, keyed by JOSE alg name.
 *
 * Default registrations cover RFC 7518 §3 (apart from EdDSA, which the
 * underlying `jws` package does not support out of the box). Consumers can
 * `register()` custom algorithms — useful for downstream extensions or
 * fixtures in tests.
 */
class AlgorithmRegistry {
  constructor() {
    this._strategies = new Map();
    this._registerDefaults();
  }

  _registerDefaults() {
    this.register(new HmacAlgorithm('HS256'));
    this.register(new HmacAlgorithm('HS384'));
    this.register(new HmacAlgorithm('HS512'));
    this.register(new RsaAlgorithm('RS256'));
    this.register(new RsaAlgorithm('RS384'));
    this.register(new RsaAlgorithm('RS512'));
    this.register(new RsaPssAlgorithm('PS256'));
    this.register(new RsaPssAlgorithm('PS384'));
    this.register(new RsaPssAlgorithm('PS512'));
    this.register(new EcdsaAlgorithm('ES256'));
    this.register(new EcdsaAlgorithm('ES384'));
    this.register(new EcdsaAlgorithm('ES512'));
    this.register(new NoneAlgorithm());
  }

  register(strategy) {
    if (!strategy || !strategy.name) {
      throw new Error('AlgorithmRegistry.register requires a strategy with a name');
    }
    this._strategies.set(strategy.name, strategy);
    return this;
  }

  has(name) {
    return this._strategies.has(name);
  }

  get(name) {
    const strategy = this._strategies.get(name);
    if (!strategy) {
      throw ErrorFactory.unknownAlgorithm(name);
    }
    return strategy;
  }

  list() {
    return Array.from(this._strategies.keys());
  }

  /** Algorithms whose `family` matches; useful for default-allowlist generation. */
  listByFamily(family) {
    const out = [];
    for (const s of this._strategies.values()) {
      if (s.family === family) out.push(s.name);
    }
    return out;
  }
}

module.exports = new AlgorithmRegistry();
module.exports.AlgorithmRegistry = AlgorithmRegistry; // expose class for tests
