'use strict';

const ms = require('ms');

/**
 * Convert a duration (number of seconds OR a `ms`-parseable string like "1d")
 * into an absolute UNIX timestamp relative to `iat`.
 *
 * @param {string|number} time
 * @param {number} [iat] Reference timestamp; defaults to now.
 * @returns {number|undefined} The resulting timestamp, or undefined if `time` is unparseable.
 */
module.exports = function timespan(time, iat) {
  const timestamp = iat || Math.floor(Date.now() / 1000);

  if (typeof time === 'string') {
    const milliseconds = ms(time);
    if (typeof milliseconds === 'undefined') return;
    return Math.floor(timestamp + milliseconds / 1000);
  }
  if (typeof time === 'number') {
    return timestamp + time;
  }
  return;
};
