'use strict';

const expect = require('chai').expect;
const jwt = require('../../');

/**
 * Cryptographic-tampering robustness. Every byte mutation of a valid token
 * must result in a verification failure.
 */
describe('Security: token tampering', function () {

  it('rejects every single-byte mutation of a valid HS256 token', function () {
    this.timeout(15000);
    const token = jwt.sign({ user: 'u1', role: 'admin' }, 'secret', { algorithm: 'HS256' });

    let attempted = 0;
    let rejected = 0;
    for (let i = 0; i < token.length; i++) {
      // Skip the two `.` separators — those are structural, not signature data.
      if (token[i] === '.') continue;
      const mutated = token.slice(0, i) + (token[i] === 'A' ? 'B' : 'A') + token.slice(i + 1);
      if (mutated === token) continue;
      attempted++;
      try {
        jwt.verify(mutated, 'secret', { algorithms: ['HS256'] });
        // If verify returned without throwing, the mutation slipped through.
      } catch (e) {
        rejected++;
      }
    }
    expect(attempted).to.be.greaterThan(0);
    expect(rejected).to.equal(attempted);
  });

  it('rejects truncation at every prefix length', function () {
    const token = jwt.sign({ user: 'u1' }, 'secret', { algorithm: 'HS256' });
    for (let len = 0; len < token.length - 1; len++) {
      const truncated = token.slice(0, len);
      expect(() =>
        jwt.verify(truncated, 'secret', { algorithms: ['HS256'] })
      ).to.throw();
    }
  });

  it('rejects payload tampering even when signature is unchanged', function () {
    const original = jwt.sign({ user: 'u1' }, 'secret', { algorithm: 'HS256' });
    const [h, p, s] = original.split('.');
    // Replace payload with a different one, keep the original signature.
    const tampered = `${h}.${Buffer.from(JSON.stringify({ user: 'admin' })).toString('base64url').replace(/=+$/, '')}.${s}`;
    expect(() =>
      jwt.verify(tampered, 'secret', { algorithms: ['HS256'] })
    ).to.throw(/invalid signature|jwt malformed/);
  });

  it('rejects header tampering even when signature is unchanged', function () {
    const original = jwt.sign({ user: 'u1' }, 'secret', { algorithm: 'HS256' });
    const [, p, s] = original.split('.');
    const newHeader = Buffer.from(JSON.stringify({ alg: 'HS512', typ: 'JWT' }))
      .toString('base64url').replace(/=+$/, '');
    const tampered = `${newHeader}.${p}.${s}`;
    expect(() =>
      jwt.verify(tampered, 'secret', { algorithms: ['HS256', 'HS512'] })
    ).to.throw(/invalid signature/);
  });
});
