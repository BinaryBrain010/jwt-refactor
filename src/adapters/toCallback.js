'use strict';

/**
 * Adapter: invoke a Promise-returning function and route its result to a
 * Node-style `(err, value)` callback. The callback is wrapped to fire
 * exactly once even on multiple settle attempts.
 */
function toCallback(promise, cb) {
  let fired = false;
  const fire = (err, val) => {
    if (fired) return;
    fired = true;
    cb(err, val);
  };
  promise.then(v => fire(null, v), e => fire(e));
}

module.exports = toCallback;
