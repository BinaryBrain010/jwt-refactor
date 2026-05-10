'use strict';

/**
 * Convert a Node-style `(...args, cb)` function into a Promise-returning one.
 *
 * Used to bridge the legacy callback-style sign/verify into the new
 * Pipeline API without re-implementing them.
 */
function promisify(fn, thisArg) {
  return function (...args) {
    return new Promise((resolve, reject) => {
      fn.call(thisArg, ...args, (err, value) => {
        if (err) reject(err);
        else resolve(value);
      });
    });
  };
}

module.exports = promisify;
