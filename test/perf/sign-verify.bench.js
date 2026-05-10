'use strict';

/**
 * Lightweight performance benchmark for sign + verify across algorithms.
 * Stand-alone script — run via `npm run bench` (NOT part of `npm test`).
 *
 * Avoids the `benchmark` package dependency; uses high-resolution timers and
 * a fixed iteration count. Output is human-readable for comparison across
 * versions (e.g. before vs after the refactor).
 */

const jwt = require('../../');
const fixtures = require('../helpers/algorithmFixtures');

const ITERATIONS = Number(process.env.BENCH_ITER || 1000);

function timed(label, fn) {
  const start = process.hrtime.bigint();
  for (let i = 0; i < ITERATIONS; i++) fn();
  const end = process.hrtime.bigint();
  const totalMs = Number(end - start) / 1e6;
  const opsPerSec = (ITERATIONS / (totalMs / 1000)).toFixed(1);
  console.log(
    `  ${label.padEnd(28)}  ${totalMs.toFixed(1).padStart(8)} ms total  ${opsPerSec.padStart(10)} ops/sec`
  );
}

console.log(`\nJWT sign/verify benchmark — ${ITERATIONS} iterations per case\n`);

for (const fix of fixtures) {
  console.log(`-- ${fix.algorithm} (${fix.family}) --`);
  const payload = { sub: 'user-1', role: 'admin', iat: Math.floor(Date.now() / 1000) };
  let token;
  timed(`sign ${fix.algorithm}`, () => {
    token = jwt.sign(payload, fix.signingKey, { algorithm: fix.algorithm, noTimestamp: true });
  });
  timed(`verify ${fix.algorithm}`, () => {
    jwt.verify(token, fix.verificationKey, { algorithms: [fix.algorithm] });
  });
  console.log();
}
