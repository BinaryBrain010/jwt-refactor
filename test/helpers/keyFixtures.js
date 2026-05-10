'use strict';

const fs = require('fs');
const path = require('path');

const TEST_DIR = path.join(__dirname, '..');
const read = (n) => fs.readFileSync(path.join(TEST_DIR, n));

/**
 * Pre-loaded key fixtures keyed by purpose. Replaces the scattered
 * `fs.readFileSync(__dirname + '/rsa-private.pem')` lines across the suite.
 */
module.exports = {
  rsa: {
    private: read('rsa-private.pem'),
    public:  read('rsa-public.pem'),
    publicKey: read('rsa-public-key.pem')
  },
  rsaPss: {
    private: read('rsa-pss-private.pem')
  },
  ecdsa: {
    es256: read('prime256v1-private.pem'),
    es384: read('secp384r1-private.pem'),
    es512: read('secp521r1-private.pem'),
    publicX509: read('ecdsa-public-x509.pem')
  },
  hmac: {
    weak: 'short',                  // < 256 bits
    standard: 'a-shared-secret-32-chars-long!!',
    strong: 'a'.repeat(64)          // 64 bytes
  }
};
