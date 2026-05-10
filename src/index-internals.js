'use strict';

/**
 * Opt-in entry point for the new internal architecture.
 *
 * Public API consumers (`require('jsonwebtoken')`) get the legacy `sign`,
 * `verify`, `decode`, and error classes — preserved exactly.
 *
 * Power users who want to register custom algorithms, swap the claim chain,
 * or use the Promise-returning Pipeline classes can import here:
 *
 *   const internals = require('jsonwebtoken/internals');
 *   internals.algorithms.registry.register(myCustomStrategy);
 *   const pipeline = new internals.core.SignPipeline();
 *   const token = await pipeline.execute(payload, key, opts);
 *
 * @unstable Subject to change between minor versions until v10.
 */
module.exports = {
  algorithms: require('./algorithms'),
  claims:     require('./claims'),
  core:       require('./core'),
  errors:     require('./errors'),
  keys:       require('./keys'),
  options: {
    SignOptionsSchema:   require('./options/SignOptionsSchema'),
    VerifyOptionsSchema: require('./options/VerifyOptionsSchema'),
    optionDefaults:      require('./options/optionDefaults')
  },
  adapters: {
    promisify:  require('./adapters/promisify'),
    toCallback: require('./adapters/toCallback'),
    toSync:     require('./adapters/toSync')
  },
  util: {
    base64url:           require('./util/base64url'),
    timespan:            require('./util/timespan'),
    constantTimeEquals:  require('./util/constantTimeEquals')
  }
};
