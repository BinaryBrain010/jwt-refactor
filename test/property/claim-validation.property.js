'use strict';

const expect = require('chai').expect;
const sinon = require('sinon');
const jwt = require('../../');

const RUNS = Number(process.env.PROPERTY_RUNS || 50);

/**
 * Property: a token with `exp = now + delta` is valid iff `delta > -clockTolerance`.
 * Catches off-by-one and sign errors in clock arithmetic.
 */
describe('Property: clock arithmetic', function () {

  it('exp boundary holds across random tolerances and offsets', function () {
    for (let i = 0; i < RUNS; i++) {
      const baseNow = 1_000_000;
      const delta = Math.floor((Math.random() - 0.5) * 200);   // [-100, 100]
      const tolerance = Math.floor(Math.random() * 50);        // [0, 50]

      const clock = sinon.useFakeTimers({ now: baseNow * 1000 });
      try {
        const token = jwt.sign({ sub: 'u1' }, 'secret', {
          algorithm: 'HS256',
          noTimestamp: true
        });
        // Surgically inject exp via a re-sign; simpler than mutating the token.
        const customToken = jwt.sign(
          { sub: 'u1', exp: baseNow + delta },
          'secret',
          { algorithm: 'HS256', noTimestamp: true }
        );

        let threw = null;
        try {
          jwt.verify(customToken, 'secret', {
            algorithms: ['HS256'],
            clockTolerance: tolerance
          });
        } catch (e) { threw = e; }

        // Token expires when `now >= exp + tolerance`, i.e. `delta + tolerance <= 0`.
        const expectedRejected = (delta + tolerance) <= 0;
        if (expectedRejected) {
          expect(threw, `delta=${delta} tol=${tolerance}`).to.be.an.instanceof(jwt.TokenExpiredError);
        } else {
          expect(threw, `delta=${delta} tol=${tolerance}`).to.be.null;
        }
        // Variable used to silence "unused var" lint warnings on `token`.
        void token;
      } finally {
        clock.restore();
      }
    }
  });
});
