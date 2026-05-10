'use strict';

const expect = require('chai').expect;
const jwt = require('../../');
const { tokenWith } = require('../helpers/tokenFactory');

describe('Security: header injection', function () {

  it('rejects malformed JSON in header segment', function () {
    const malformed = tokenWith({
      header: Buffer.from('{not-valid-json').toString('base64url').replace(/=+$/, ''),
      payload: { sub: 'x' }
    });
    expect(() =>
      jwt.verify(malformed, 'secret', { algorithms: ['HS256'] })
    ).to.throw();
  });

  it('rejects header that is a JSON array, not an object', function () {
    const arrayHeader = tokenWith({
      header: Buffer.from(JSON.stringify(['HS256'])).toString('base64url').replace(/=+$/, ''),
      payload: {}
    });
    expect(() =>
      jwt.verify(arrayHeader, 'secret', { algorithms: ['HS256'] })
    ).to.throw();
  });

  it('does not pollute Object.prototype via __proto__ in header', function () {
    const before = ({}).polluted;
    const malicious = tokenWith({
      header: { alg: 'HS256', typ: 'JWT', '__proto__': { polluted: 'yes' } },
      payload: {}
    });
    try { jwt.verify(malicious, 'secret', { algorithms: ['HS256'] }); } catch (_) {}
    expect(({}).polluted).to.equal(before);
  });

  it('does not pollute Object.prototype via __proto__ in payload', function () {
    const before = ({}).leaked;
    // Build a JWT with a poisoned payload, signed properly.
    const malicious = jwt.sign(
      JSON.parse('{"sub":"u1","__proto__":{"leaked":"yes"}}'),
      'secret',
      { algorithm: 'HS256' }
    );
    try { jwt.verify(malicious, 'secret', { algorithms: ['HS256'] }); } catch (_) {}
    expect(({}).leaked).to.equal(before);
  });

  it('rejects header missing required "alg" field', function () {
    const noAlg = tokenWith({
      header: { typ: 'JWT' },
      payload: { sub: 'x' }
    });
    expect(() =>
      jwt.verify(noAlg, 'secret', { algorithms: ['HS256'] })
    ).to.throw();
  });
});
