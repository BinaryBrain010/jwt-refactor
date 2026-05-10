'use strict';

const expect = require('chai').expect;
const jwt = require('../../');
const fixtures = require('../helpers/algorithmFixtures');

/**
 * Property: for every supported algorithm, sign(payload) followed by verify
 * MUST return a payload that deep-equals the input (modulo iat/exp claims
 * the signer adds). Run with random payloads so encoding/edge cases get
 * exercised.
 *
 * Implemented with plain JS randomization to avoid a fast-check dependency.
 * Set PROPERTY_RUNS env var to scale up the number of iterations per algorithm.
 */
const RUNS = Number(process.env.PROPERTY_RUNS || 25);

function randomPayload() {
  const fields = {
    sub:  'user-' + Math.floor(Math.random() * 1e6),
    role: ['admin', 'user', 'guest'][Math.floor(Math.random() * 3)],
    n:    Math.random() * 1e9,
    bool: Math.random() < 0.5,
    nested: { a: Math.random(), b: 'string-' + Math.random().toString(36).slice(2) }
  };
  if (Math.random() < 0.5) fields.extra = 'unicode: 🔐 ☃ café';
  if (Math.random() < 0.3) fields.list = [1, 2, 3, Math.random()];
  return fields;
}

describe('Property: sign/verify round-trip', function () {
  this.timeout(30000);

  fixtures.forEach((fix) => {
    it(`round-trips ${RUNS} random payloads via ${fix.algorithm}`, function () {
      for (let i = 0; i < RUNS; i++) {
        const payload = randomPayload();
        const token = jwt.sign(payload, fix.signingKey, { algorithm: fix.algorithm });
        const decoded = jwt.verify(token, fix.verificationKey, { algorithms: [fix.algorithm] });
        for (const key of Object.keys(payload)) {
          expect(decoded[key]).to.deep.equal(payload[key], `mismatch on key "${key}"`);
        }
      }
    });
  });

  it('preserves payload claims that look like reserved JWT fields', function () {
    const payload = { sub: 'u1', custom_iat: 1234, looks_like_exp: 5678 };
    const token = jwt.sign(payload, 'secret', { algorithm: 'HS256' });
    const decoded = jwt.verify(token, 'secret', { algorithms: ['HS256'] });
    expect(decoded.custom_iat).to.equal(1234);
    expect(decoded.looks_like_exp).to.equal(5678);
  });
});
