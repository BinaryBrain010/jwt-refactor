'use strict';

const expect = require('chai').expect;
const registry = require('../../src/algorithms/AlgorithmRegistry');
const HmacAlgorithm = require('../../src/algorithms/HmacAlgorithm');
const RsaAlgorithm = require('../../src/algorithms/RsaAlgorithm');
const RsaPssAlgorithm = require('../../src/algorithms/RsaPssAlgorithm');
const EcdsaAlgorithm = require('../../src/algorithms/EcdsaAlgorithm');
const NoneAlgorithm = require('../../src/algorithms/NoneAlgorithm');
const AlgorithmStrategy = require('../../src/algorithms/AlgorithmStrategy');

describe('Unit: AlgorithmRegistry', function () {

  it('registers all RFC 7518 §3 algorithms (sans EdDSA) by default', function () {
    const expected = [
      'HS256', 'HS384', 'HS512',
      'RS256', 'RS384', 'RS512',
      'PS256', 'PS384', 'PS512',
      'ES256', 'ES384', 'ES512',
      'none'
    ];
    for (const alg of expected) {
      expect(registry.has(alg), `missing ${alg}`).to.be.true;
    }
  });

  it('returns the right strategy class per algorithm family', function () {
    expect(registry.get('HS256')).to.be.an.instanceof(HmacAlgorithm);
    expect(registry.get('RS256')).to.be.an.instanceof(RsaAlgorithm);
    expect(registry.get('PS256')).to.be.an.instanceof(RsaPssAlgorithm);
    expect(registry.get('ES256')).to.be.an.instanceof(EcdsaAlgorithm);
    expect(registry.get('none')).to.be.an.instanceof(NoneAlgorithm);
  });

  it('throws JsonWebTokenError for unknown algorithm names', function () {
    expect(() => registry.get('FOO256')).to.throw(/unknown algorithm/);
  });

  it('lists registered algorithms', function () {
    const list = registry.list();
    expect(list).to.include('HS256');
    expect(list).to.include('none');
    expect(list.length).to.be.at.least(13);
  });

  it('listByFamily returns members of one family only', function () {
    const hmac = registry.listByFamily('HMAC');
    expect(hmac).to.have.members(['HS256', 'HS384', 'HS512']);

    const rsa = registry.listByFamily('RSA');
    expect(rsa).to.have.members(['RS256', 'RS384', 'RS512']);

    const ecdsa = registry.listByFamily('ECDSA');
    expect(ecdsa).to.have.members(['ES256', 'ES384', 'ES512']);
  });

  it('register() accepts a custom strategy', function () {
    class FakeAlg extends AlgorithmStrategy {
      constructor() { super('FAKE1', 'CUSTOM'); }
      sign() { return 'sig'; }
      verify() { return true; }
    }
    const fake = new FakeAlg();
    registry.register(fake);
    expect(registry.get('FAKE1')).to.equal(fake);
    expect(registry.list()).to.include('FAKE1');
    // Cleanup so other tests don't see this strategy
    registry._strategies.delete('FAKE1');
  });

  it('register() rejects strategies missing a name', function () {
    expect(() => registry.register({})).to.throw(/requires a strategy with a name/);
  });
});
