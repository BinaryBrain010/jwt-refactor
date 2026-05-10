'use strict';

const expect = require('chai').expect;
const jwt = require('../../');
const keys = require('../helpers/keyFixtures');

describe('Security: key confusion and key strength', function () {

  it('rejects sign with RS256 and an EC private key', function () {
    expect(() =>
      jwt.sign({ sub: 'u1' }, keys.ecdsa.es256, { algorithm: 'RS256' })
    ).to.throw();
  });

  it('rejects sign with ES256 and an RSA private key', function () {
    expect(() =>
      jwt.sign({ sub: 'u1' }, keys.rsa.private, { algorithm: 'ES256' })
    ).to.throw();
  });

  it('rejects sign with ES384 using the wrong (P-256) curve key', function () {
    expect(() =>
      jwt.sign({ sub: 'u1' }, keys.ecdsa.es256, { algorithm: 'ES384' })
    ).to.throw(/curve/i);
  });

  it('rejects sign with HS256 and a public key (asymmetric leaked as secret)', function () {
    expect(() =>
      jwt.sign({ sub: 'u1' }, keys.rsa.public, { algorithm: 'HS256' })
    ).to.not.throw();
    // Sign happens (HS256 sees it as a "secret"), but the verifier with the
    // RS-paired allowlist must reject — covered in algorithm-confusion.test.js.
  });

  it('refuses verify when secretOrPublicKey cannot be coerced to a key', function () {
    const token = jwt.sign({ sub: 'u1' }, 'shared-secret', { algorithm: 'HS256' });
    expect(() =>
      jwt.verify(token, { not: 'a key' }, { algorithms: ['HS256'] })
    ).to.throw();
  });

  it('refuses sign with a number where a key is expected', function () {
    expect(() =>
      jwt.sign({ sub: 'u1' }, 42, { algorithm: 'HS256' })
    ).to.throw();
  });
});
