'use strict';

const expect = require('chai').expect;
const ErrorFactory = require('../../src/errors/ErrorFactory');
const JsonWebTokenError = require('../../src/errors/JsonWebTokenError');
const TokenExpiredError = require('../../src/errors/TokenExpiredError');
const NotBeforeError = require('../../src/errors/NotBeforeError');
const SignatureInvalidError = require('../../src/errors/SignatureInvalidError');
const AlgorithmMismatchError = require('../../src/errors/AlgorithmMismatchError');

describe('Unit: error class hierarchy', function () {

  it('all errors inherit JsonWebTokenError → Error', function () {
    const cases = [
      new JsonWebTokenError('a'),
      new TokenExpiredError('b', new Date()),
      new NotBeforeError('c', new Date()),
      new SignatureInvalidError(),
      new AlgorithmMismatchError('e', ['HS256'], 'RS256')
    ];
    for (const err of cases) {
      expect(err).to.be.an.instanceof(Error);
      expect(err).to.be.an.instanceof(JsonWebTokenError);
      expect(err.stack).to.be.a('string');
    }
  });

  it('TokenExpiredError carries expiredAt', function () {
    const d = new Date('2026-01-01');
    const err = new TokenExpiredError('expired', d);
    expect(err.name).to.equal('TokenExpiredError');
    expect(err.expiredAt).to.equal(d);
  });

  it('NotBeforeError carries date', function () {
    const d = new Date('2027-01-01');
    const err = new NotBeforeError('not yet', d);
    expect(err.name).to.equal('NotBeforeError');
    expect(err.date).to.equal(d);
  });

  it('AlgorithmMismatchError carries expected/actual', function () {
    const err = new AlgorithmMismatchError('boom', ['HS256'], 'none');
    expect(err.expected).to.deep.equal(['HS256']);
    expect(err.actual).to.equal('none');
  });
});

describe('Unit: ErrorFactory', function () {

  it('expired() returns a TokenExpiredError with code', function () {
    const d = new Date();
    const err = ErrorFactory.expired('jwt expired', d);
    expect(err).to.be.an.instanceof(TokenExpiredError);
    expect(err.code).to.equal('ERR_JWT_EXPIRED');
    expect(err.expiredAt).to.equal(d);
  });

  it('notBefore() returns a NotBeforeError with code', function () {
    const err = ErrorFactory.notBefore('not yet', new Date());
    expect(err).to.be.an.instanceof(NotBeforeError);
    expect(err.code).to.equal('ERR_JWT_NOT_BEFORE');
  });

  it('algorithmMismatch() returns AlgorithmMismatchError with code', function () {
    const err = ErrorFactory.algorithmMismatch(['HS256'], 'none');
    expect(err).to.be.an.instanceof(AlgorithmMismatchError);
    expect(err.code).to.equal('ERR_JWT_ALG_MISMATCH');
  });

  it('signatureInvalid() returns SignatureInvalidError with code', function () {
    const err = ErrorFactory.signatureInvalid();
    expect(err).to.be.an.instanceof(SignatureInvalidError);
    expect(err.code).to.equal('ERR_JWT_SIG_INVALID');
  });

  it('all factory methods produce errors with stable code strings', function () {
    expect(ErrorFactory.malformed().code).to.equal('ERR_JWT_MALFORMED');
    expect(ErrorFactory.unknownAlgorithm('X').code).to.equal('ERR_JWT_ALG_UNKNOWN');
    expect(ErrorFactory.invalidKeyMaterial().code).to.equal('ERR_JWT_INVALID_KEY');
    expect(ErrorFactory.keyTooSmall('s', 'RS256').code).to.equal('ERR_JWT_KEY_TOO_SMALL');
    expect(ErrorFactory.iatRequiredForMaxAge().code).to.equal('ERR_JWT_IAT_REQUIRED');
    expect(ErrorFactory.invalidTimespan('expiresIn').code).to.equal('ERR_JWT_BAD_TIMESPAN');
  });
});
