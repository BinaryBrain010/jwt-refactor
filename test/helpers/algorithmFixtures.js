'use strict';

const fs = require('fs');
const path = require('path');

const TEST_DIR = path.join(__dirname, '..');

function readPem(name) {
  return fs.readFileSync(path.join(TEST_DIR, name));
}

/**
 * Centralized algorithm fixtures. Replaces the ad-hoc copy-paste of
 * algorithm/key pairs across HS/RS/ES/PS test files.
 *
 * Each entry has:
 *   - algorithm: JOSE alg identifier
 *   - signingKey: secret (HMAC) or PEM (asymmetric private)
 *   - verificationKey: same as signingKey for HMAC; PEM public for asymmetric
 *   - family: 'HMAC' | 'RSA' | 'ECDSA' | 'RSA-PSS'
 */
module.exports = [
  // HMAC
  { algorithm: 'HS256', family: 'HMAC',
    signingKey: 'shared-secret', verificationKey: 'shared-secret' },
  { algorithm: 'HS384', family: 'HMAC',
    signingKey: 'shared-secret', verificationKey: 'shared-secret' },
  { algorithm: 'HS512', family: 'HMAC',
    signingKey: 'shared-secret', verificationKey: 'shared-secret' },

  // RSA
  { algorithm: 'RS256', family: 'RSA',
    signingKey: readPem('rsa-private.pem'),
    verificationKey: readPem('rsa-public.pem') },
  { algorithm: 'RS384', family: 'RSA',
    signingKey: readPem('rsa-private.pem'),
    verificationKey: readPem('rsa-public.pem') },
  { algorithm: 'RS512', family: 'RSA',
    signingKey: readPem('rsa-private.pem'),
    verificationKey: readPem('rsa-public.pem') },

  // RSA-PSS (uses regular RSA keys)
  { algorithm: 'PS256', family: 'RSA-PSS',
    signingKey: readPem('rsa-private.pem'),
    verificationKey: readPem('rsa-public.pem') },
  { algorithm: 'PS384', family: 'RSA-PSS',
    signingKey: readPem('rsa-private.pem'),
    verificationKey: readPem('rsa-public.pem') },
  { algorithm: 'PS512', family: 'RSA-PSS',
    signingKey: readPem('rsa-private.pem'),
    verificationKey: readPem('rsa-public.pem') },

  // ECDSA — each variant has its own curve fixture
  { algorithm: 'ES256', family: 'ECDSA',
    signingKey: readPem('prime256v1-private.pem'),
    verificationKey: readPem('prime256v1-private.pem') },
  { algorithm: 'ES384', family: 'ECDSA',
    signingKey: readPem('secp384r1-private.pem'),
    verificationKey: readPem('secp384r1-private.pem') },
  { algorithm: 'ES512', family: 'ECDSA',
    signingKey: readPem('secp521r1-private.pem'),
    verificationKey: readPem('secp521r1-private.pem') }
];
