'use strict';

/**
 * Builder for the JOSE header. Output is a plain object (not frozen,
 * so the underlying jws.sign / jws.createSign call is unaffected).
 *
 * Usage:
 *   new HeaderBuilder()
 *     .withAlgorithm(opts.algorithm)
 *     .withType(isObjectPayload ? 'JWT' : undefined)
 *     .withKid(opts.keyid)
 *     .withCustom(opts.header)
 *     .build();
 */
class HeaderBuilder {
  constructor() {
    this._header = {};
  }

  withAlgorithm(alg) {
    this._header.alg = alg || 'HS256';
    return this;
  }

  withType(typ) {
    this._header.typ = typ;
    return this;
  }

  withKid(kid) {
    this._header.kid = kid;
    return this;
  }

  withCustom(custom) {
    if (custom) Object.assign(this._header, custom);
    return this;
  }

  build() {
    return this._header;
  }
}

module.exports = HeaderBuilder;
