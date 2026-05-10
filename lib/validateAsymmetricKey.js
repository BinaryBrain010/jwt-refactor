// Backward-compat shim: implementation now lives at
// src/keys/AsymmetricKeyInspector.js. Kept here so consumers using the
// deep require path `require('jsonwebtoken/lib/validateAsymmetricKey')`
// continue to work. Removed in v11.
module.exports = require('../src/keys/AsymmetricKeyInspector');
