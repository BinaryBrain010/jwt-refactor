'use strict';

const expect = require('chai').expect;
const jwt = require('../../');
const keys = require('../helpers/keyFixtures');

/**
 * Algorithm-confusion attacks (the CVE-2015-9235 family).
 *
 * The classic attack: the verifier was set up to use an RSA *public* key,
 * but the attacker signs a token with HS256 using that public key as the
 * shared HMAC secret. If the verifier trusts header.alg, signature passes.
 *
 * Defense: the verifier MUST require a `algorithms` allowlist that excludes
 * the wrong family for the supplied key.
 */
describe('Security: algorithm confusion', function () {

  it('rejects HS256 token signed with RSA public key when allowlist forbids HS', function () {
    // Forge a token using the RSA public key as the HMAC "secret".
    const forged = jwt.sign({ user: 'attacker' }, keys.rsa.public, { algorithm: 'HS256' });

    // Verifier expects RSA — must reject the forged HS256 token.
    expect(() =>
      jwt.verify(forged, keys.rsa.public, { algorithms: ['RS256'] })
    ).to.throw(jwt.JsonWebTokenError);
  });

  it('rejects token whose header.alg is not in options.algorithms', function () {
    const token = jwt.sign({ user: 'u1' }, 'secret', { algorithm: 'HS256' });
    expect(() =>
      jwt.verify(token, 'secret', { algorithms: ['HS384'] })
    ).to.throw(/invalid algorithm/);
  });

  it('rejects header.alg = "none" when allowlist requires HS256', function () {
    const noneToken = jwt.sign({ user: 'attacker' }, null, { algorithm: 'none' });
    // Two acceptable error paths: structural ("jwt signature is required" because
    // verifier received an unsigned token while expecting a signed one) OR
    // algorithmic ("invalid algorithm" because none isn't in the allowlist).
    // Either is a refusal to validate the attacker-controlled token.
    expect(() =>
      jwt.verify(noneToken, 'secret', { algorithms: ['HS256'] })
    ).to.throw(/invalid algorithm|signature is required/);
  });

  it('rejects header.alg = "none" with a non-empty signature segment', function () {
    // Tamper: keep header alg=none but pretend there's a signature.
    const tamperToken = jwt.sign({}, null, { algorithm: 'none' }) + 'AAAA';
    expect(() =>
      jwt.verify(tamperToken, 'secret', { algorithms: ['none'] })
    ).to.throw(/jwt signature is required|invalid signature|jwt malformed/);
  });

  it('rejects mismatched RS256 token verified with HS256 allowlist', function () {
    const rsToken = jwt.sign({ user: 'u1' }, keys.rsa.private, { algorithm: 'RS256' });
    expect(() =>
      jwt.verify(rsToken, 'secret', { algorithms: ['HS256'] })
    ).to.throw(jwt.JsonWebTokenError);
  });

  it('rejects mismatched ES256 token verified with RS256 allowlist', function () {
    const esToken = jwt.sign({ user: 'u1' }, keys.ecdsa.es256, { algorithm: 'ES256' });
    expect(() =>
      jwt.verify(esToken, keys.rsa.public, { algorithms: ['RS256'] })
    ).to.throw(jwt.JsonWebTokenError);
  });
});
