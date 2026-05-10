'use strict';

const jws = require('jws');

/**
 * The single point of contact between this library and the external `jws`
 * package. If we ever swap crypto providers, this is the only file that
 * needs to change.
 */
module.exports = {
  sign({ header, payload, key, encoding }) {
    return jws.sign({ header, payload, secret: key, encoding });
  },

  /**
   * Returns the EventEmitter from `jws.createSign`. Caller wires `.once('error')`
   * and `.once('done')`. We keep this here (instead of promisifying inline) so
   * the legacy callback path can use the streaming behavior unchanged.
   */
  createSign({ header, payload, key, encoding }) {
    return jws.createSign({ header, privateKey: key, payload, encoding });
  },

  verify(jwt, algorithm, key) {
    return jws.verify(jwt, algorithm, key);
  },

  decode(jwt, options) {
    return jws.decode(jwt, options);
  }
};
