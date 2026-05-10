'use strict';

const expect = require('chai').expect;
const jwt = require('../../');

/**
 * Specific coverage for the `none` algorithm — the most dangerous corner of
 * the JWT spec. Sister suite to `algorithm-confusion.test.js`.
 */
describe('Security: none algorithm', function () {

  it('rejects unsigned token by default (no algorithms option)', function () {
    const noneToken = jwt.sign({}, null, { algorithm: 'none' });
    expect(() =>
      jwt.verify(noneToken, undefined)
    ).to.throw(/please specify "none" in "algorithms"|jwt signature is required/);
  });

  it('accepts unsigned token only when caller explicitly opts in', function () {
    const noneToken = jwt.sign({ user: 'public' }, null, { algorithm: 'none' });
    const out = jwt.verify(noneToken, undefined, { algorithms: ['none'] });
    expect(out).to.have.property('user', 'public');
  });

  it('rejects an unsigned token when allowlist excludes "none"', function () {
    const noneToken = jwt.sign({}, null, { algorithm: 'none' });
    // Either structural rejection ("jwt signature is required" — verifier
    // got an unsigned token while expecting one with a signature) or
    // algorithmic rejection ("invalid algorithm") is acceptable security
    // behavior; both refuse to validate the attacker-supplied token.
    expect(() =>
      jwt.verify(noneToken, 'secret', { algorithms: ['HS256'] })
    ).to.throw(/invalid algorithm|signature is required/);
  });

  it('rejects a signed token claiming alg=none', function () {
    // Build a token with header alg=none but include a non-empty signature.
    const noneToken = jwt.sign({}, null, { algorithm: 'none' });
    const tampered = noneToken + 'fakesignaturedata';
    expect(() =>
      jwt.verify(tampered, 'secret', { algorithms: ['none'] })
    ).to.throw();
  });

  it('does not silently accept "alg" case variants like "None" or "NONE"', function () {
    // Hand-roll header so jws.sign doesn't normalize it.
    const headerCases = ['None', 'NONE', 'nOnE'];
    for (const alg of headerCases) {
      const headerSeg = Buffer.from(JSON.stringify({ alg, typ: 'JWT' }))
        .toString('base64url').replace(/=+$/, '');
      const payloadSeg = Buffer.from(JSON.stringify({ user: 'attacker' }))
        .toString('base64url').replace(/=+$/, '');
      const tampered = `${headerSeg}.${payloadSeg}.`;
      expect(() =>
        jwt.verify(tampered, undefined, { algorithms: ['none'] })
      ).to.throw();
    }
  });
});
