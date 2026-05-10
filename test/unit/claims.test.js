'use strict';

const expect = require('chai').expect;
const ClaimValidationChain = require('../../src/claims/ClaimValidationChain');
const ExpClaimValidator = require('../../src/claims/ExpClaimValidator');
const NbfClaimValidator = require('../../src/claims/NbfClaimValidator');
const AudClaimValidator = require('../../src/claims/AudClaimValidator');
const IssClaimValidator = require('../../src/claims/IssClaimValidator');
const SubClaimValidator = require('../../src/claims/SubClaimValidator');
const JtiClaimValidator = require('../../src/claims/JtiClaimValidator');
const NonceClaimValidator = require('../../src/claims/NonceClaimValidator');
const IatClaimValidator = require('../../src/claims/IatClaimValidator');
const TokenExpiredError = require('../../src/errors/TokenExpiredError');
const NotBeforeError = require('../../src/errors/NotBeforeError');
const JsonWebTokenError = require('../../src/errors/JsonWebTokenError');

const NOW = 1_000_000;
const ctx = { now: NOW, clockTolerance: 0 };

describe('Unit: ClaimValidationChain', function () {

  describe('individual validators', function () {

    it('ExpClaimValidator throws when exp is in the past', function () {
      const v = new ExpClaimValidator();
      expect(() => v.validate({ exp: NOW - 1 }, {}, ctx))
        .to.throw(TokenExpiredError);
    });

    it('ExpClaimValidator passes when exp is in the future', function () {
      const v = new ExpClaimValidator();
      expect(() => v.validate({ exp: NOW + 100 }, {}, ctx)).to.not.throw();
    });

    it('NbfClaimValidator throws when nbf is in the future', function () {
      const v = new NbfClaimValidator();
      expect(() => v.validate({ nbf: NOW + 100 }, {}, ctx))
        .to.throw(NotBeforeError);
    });

    it('AudClaimValidator accepts audience as RegExp', function () {
      const v = new AudClaimValidator();
      expect(() => v.validate({ aud: 'api.example.com' }, { audience: /\.example\.com$/ }, ctx))
        .to.not.throw();
    });

    it('AudClaimValidator rejects when no audience matches', function () {
      const v = new AudClaimValidator();
      expect(() => v.validate({ aud: 'other' }, { audience: 'expected' }, ctx))
        .to.throw(/audience invalid/);
    });

    it('IssClaimValidator throws on issuer mismatch', function () {
      const v = new IssClaimValidator();
      expect(() => v.validate({ iss: 'a' }, { issuer: 'b' }, ctx)).to.throw(/issuer invalid/);
    });

    it('IssClaimValidator accepts array of allowed issuers', function () {
      const v = new IssClaimValidator();
      expect(() => v.validate({ iss: 'a' }, { issuer: ['a', 'b'] }, ctx)).to.not.throw();
    });

    it('SubClaimValidator throws on subject mismatch', function () {
      const v = new SubClaimValidator();
      expect(() => v.validate({ sub: 'x' }, { subject: 'y' }, ctx)).to.throw(/subject invalid/);
    });

    it('JtiClaimValidator throws on jwtid mismatch', function () {
      const v = new JtiClaimValidator();
      expect(() => v.validate({ jti: 'a' }, { jwtid: 'b' }, ctx)).to.throw(/jwtid invalid/);
    });

    it('NonceClaimValidator throws on nonce mismatch', function () {
      const v = new NonceClaimValidator();
      expect(() => v.validate({ nonce: 'a' }, { nonce: 'b' }, ctx)).to.throw(/nonce invalid/);
    });

    it('IatClaimValidator throws when iat missing and maxAge is set', function () {
      const v = new IatClaimValidator();
      expect(() => v.validate({}, { maxAge: '1h' }, ctx))
        .to.throw(/iat required/);
    });
  });

  describe('chain composition', function () {

    it('runs validators in fixed order: nbf → exp → ...', function () {
      const order = [];
      const fakeValidator = (name) => ({
        name,
        applies: () => true,
        validate: () => order.push(name)
      });
      const chain = new ClaimValidationChain([
        fakeValidator('a'), fakeValidator('b'), fakeValidator('c')
      ]);
      chain.run({}, {}, ctx);
      expect(order).to.deep.equal(['a', 'b', 'c']);
    });

    it('short-circuits on the first error', function () {
      const order = [];
      const chain = new ClaimValidationChain([
        { name: 'a', applies: () => true, validate: () => order.push('a') },
        { name: 'b', applies: () => true, validate: () => { throw new JsonWebTokenError('boom'); } },
        { name: 'c', applies: () => true, validate: () => order.push('c') }
      ]);
      expect(() => chain.run({}, {}, ctx)).to.throw('boom');
      expect(order).to.deep.equal(['a']);
    });

    it('skips validators whose applies() returns false', function () {
      const order = [];
      const chain = new ClaimValidationChain([
        { name: 'a', applies: () => false, validate: () => order.push('a') },
        { name: 'b', applies: () => true,  validate: () => order.push('b') }
      ]);
      chain.run({}, {}, ctx);
      expect(order).to.deep.equal(['b']);
    });

    it('default chain runs the canonical 8 validators', function () {
      const validators = ClaimValidationChain.defaultValidators();
      const names = validators.map(v => v.name);
      expect(names).to.deep.equal(['nbf', 'exp', 'aud', 'iss', 'sub', 'jti', 'nonce', 'maxAge']);
    });
  });
});
