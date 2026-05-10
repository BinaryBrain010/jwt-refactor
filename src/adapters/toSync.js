'use strict';

/**
 * Adapter: unwrap a Promise that the caller asserts has already resolved
 * (the pipeline tracks this via a synchronous resolution flag). Throws on
 * rejection so the caller sees a normal `try { ... } catch (e) { ... }`.
 *
 * Important: this only works because our pipelines complete synchronously
 * when no async key provider is involved. If the pipeline ever needs to
 * actually await something, the public sync entry point throws — matching
 * the legacy "verify must be called asynchronous if secret or public key
 * is provided as a callback" behavior.
 */
function toSync(syncResult) {
  if (syncResult && typeof syncResult.then === 'function') {
    throw new Error(
      'Cannot return synchronously: pipeline produced a Promise. ' +
      'Use the callback-style API for asynchronous key resolvers.'
    );
  }
  return syncResult;
}

module.exports = toSync;
