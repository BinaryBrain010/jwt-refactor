# Architecture — refactored `node-jsonwebtoken`

This document describes the internal structure of the package. The **public
API is unchanged** from v9 (`jwt.sign`, `jwt.verify`, `jwt.decode`, plus the
three error classes); everything below is internal-but-documented for
contributors and for power users opting into `require('jsonwebtoken/internals')`.

---

## Layered structure

```
                           ┌─────────────────────────────────┐
                           │  index.js / index.mjs           │ ◄── PUBLIC API
                           │  (Facade — unchanged signature) │
                           └────────┬────────────────────────┘
                                    │
                  ┌─────────────────┼─────────────────┐
                  ▼                 ▼                 ▼
           sign.js           verify.js          decode.js   ◄── Top-level entry points
                                                            (legacy callback/sync API)
                  │                 │
                  └────────┬────────┘
                           │
              ┌────────────┼────────────────────────────────────┐
              ▼            ▼                  ▼                 ▼
    ┌───────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐
    │   src/core/   │ │ src/algorithms│ │  src/claims/ │ │  src/options │
    │  Pipelines &  │ │   (Strategy)  │ │  (Chain of   │ │   (Schema    │
    │   Builders    │ │               │ │ Responsibility)│ │  validation) │
    └───────────────┘ └──────┬───────┘ └──────────────┘ └──────────────┘
                             ▼
                    ┌──────────────┐    ┌──────────────┐    ┌──────────────┐
                    │  src/keys/   │    │  src/errors/ │    │ src/adapters/│
                    │ (Resolver +  │    │  (Factory +  │    │ (sync/cb     │
                    │  Validator)  │    │  Hierarchy)  │    │  shims)      │
                    └──────────────┘    └──────────────┘    └──────────────┘
                             │
                             ▼
                    ┌──────────────┐
                    │   src/util/  │
                    │  (timespan,  │
                    │  base64url)  │
                    └──────────────┘
```

## Key design patterns

| Pattern | Where | Why |
|---|---|---|
| **Strategy** | `src/algorithms/{Hmac,Rsa,RsaPss,Ecdsa,None}Algorithm.js` selected via `AlgorithmRegistry` | Pluggable algorithm dispatch; new algorithms = one file + one register call |
| **Chain of Responsibility** | `src/claims/ClaimValidationChain.js` composing 8 `ClaimValidator` impls | Each registered claim (exp/nbf/aud/iss/sub/jti/nonce/maxAge) is unit-testable in isolation |
| **Builder** | `src/core/HeaderBuilder.js`, `src/core/PayloadBuilder.js` | Fluent JOSE header & payload construction; `mutatePayload` semantics handled in one place |
| **Factory** | `src/errors/ErrorFactory.js` | Centralized error construction with stable machine-readable `code` strings (`ERR_JWT_EXPIRED`, `ERR_JWT_ALG_MISMATCH`, …) |
| **Facade** | `index.js` + top-level `sign.js`/`verify.js`/`decode.js` | Preserves legacy `(payload, key, opts, callback)` signature exactly |
| **Adapter** | `src/adapters/{toCallback, toSync, promisify}.js` | Bridges Promise-returning Pipelines to the legacy callback/sync API |
| **Singleton** | `src/algorithms/AlgorithmRegistry.js` (single shared instance) | One source of truth for "which algorithms exist" |

## Module responsibilities

### Public API layer (root)
- **`index.js`** — re-exports the legacy callable API plus error classes.
- **`index.mjs`** — ESM wrapper providing named exports.
- **`index.d.ts`** — hand-maintained TypeScript types.
- **`sign.js`, `verify.js`, `decode.js`** — top-level entry points preserving the v9 signatures and error messages exactly. They orchestrate the new internals.

### Core pipelines (`src/core/`)
- **`SignPipeline.js`** — Promise-returning sign orchestrator (wraps top-level `sign.js`).
- **`VerifyPipeline.js`** — Promise-returning verify orchestrator.
- **`HeaderBuilder.js`** — fluent JOSE header construction.
- **`PayloadBuilder.js`** — fluent JWT payload construction; honors `mutatePayload`.
- **`TokenParser.js`** — pure-function "h.p.s" parser; validates structural shape.

### Algorithms (`src/algorithms/`)
- **`AlgorithmStrategy.js`** — abstract base contract (sign / verify / validateKeyForSign / validateKeyForVerify).
- **`AlgorithmRegistry.js`** — singleton lookup by JOSE alg name.
- **Concrete strategies**: `HmacAlgorithm`, `RsaAlgorithm`, `RsaPssAlgorithm`, `EcdsaAlgorithm`, `NoneAlgorithm`.
- **`jwsAdapter.js`** — single integration point with the underlying `jws` package.

### Claim validation (`src/claims/`)
- **`ClaimValidator.js`** — abstract base.
- **`ClaimValidationChain.js`** — Chain of Responsibility composer; runs validators in fixed order, short-circuits on first failure.
- **8 concrete validators**: `Nbf`, `Exp`, `Aud`, `Iss`, `Sub`, `Jti`, `Nonce`, `Iat` (for maxAge).

### Keys (`src/keys/`)
- **`KeyResolver.js`** — normalizes raw key material (string/Buffer/KeyObject/callback) into `KeyObject`; supports JWKS-style async providers.
- **`KeyValidator.js`** — composes strategy-driven type check + asymmetric inspection.
- **`KeyTypeDetector.js`** — `KeyObject` → `{kind, subtype}` descriptor.
- **`AsymmetricKeyInspector.js`** — algorithm/key family + curve + RSA-PSS parameter validation.

### Errors (`src/errors/`)
- **`JsonWebTokenError.js`** — base, `class extends Error` (modernized from v9's `Object.create`).
- **`TokenExpiredError.js`, `NotBeforeError.js`** — claim-validation errors (back-compat).
- **`SignatureInvalidError.js`, `AlgorithmMismatchError.js`** — new, more specific subclasses.
- **`ErrorFactory.js`** — centralized construction with stable `code` fields.

### Options (`src/options/`)
- **`SignOptionsSchema.js`** — sign-side option/payload validation (uses `hasOwnProperty` to avoid `__proto__` pollution).
- **`VerifyOptionsSchema.js`** — verify-side option-shape validation.
- **`optionDefaults.js`** — default constants.

### Adapters (`src/adapters/`)
- **`promisify.js`** — `(args, cb) ⇒ Promise`.
- **`toCallback.js`** — `Promise ⇒ (err, val)`.
- **`toSync.js`** — `Promise ⇒ value`, with detection of "synchronously resolved" pipelines.

### Utilities (`src/util/`)
- **`timespan.js`** — number/`ms`-string → UNIX timestamp.
- **`base64url.js`** — URL-safe base64 encode/decode.
- **`constantTimeEquals.js`** — timing-safe string/Buffer equality.

## Subpath exports

```js
// Default (v9-compatible) entry point
const jwt = require('jsonwebtoken');

// Opt-in opt-in to the new internals (unstable across minors)
const internals = require('jsonwebtoken/internals');
internals.algorithms.registry.register(myCustomStrategy);

// Targeted subpaths
const { ClaimValidationChain } = require('jsonwebtoken/claims');
const { JsonWebTokenError, ErrorFactory } = require('jsonwebtoken/errors');
const { KeyResolver, KeyValidator } = require('jsonwebtoken/keys');
const { registry } = require('jsonwebtoken/algorithms');
```

## Test structure

- **`test/*.{tests,test}.js`** — original v9 test suite (511 tests), still green.
- **`test/unit/*.test.js`** — new pure-function unit tests for each new module (52 tests).
- **`test/security/*.test.js`** — algorithm confusion, none-algorithm, key confusion, header injection, token tampering (26 tests).
- **`test/property/*.property.js`** — sign/verify round-trip and clock arithmetic across random inputs (14 tests).
- **`test/fuzz/decode.fuzz.js`** — decode/verify never crash on garbage input (4 tests).
- **`test/perf/sign-verify.bench.js`** — opt-in benchmark; `npm run bench`.
- **`test/types/api.test-d.ts`** — `tsd` type-level assertions against `index.d.ts`.
- **`test/helpers/`** — `algorithmFixtures`, `keyFixtures`, `timeFreeze`, `tokenFactory`.

## Security hardening

- `process.emitWarning` (one-shot, code `JWT_NO_ALGORITHMS_ALLOWLIST`) when `verify` is called without an explicit `algorithms` option. Becomes a hard error in v10.
- Schema validators use `Object.prototype.hasOwnProperty.call` to prevent `__proto__` lookup confusion.
- `NoneAlgorithm` is its own strategy file, making the unsigned-token code path easy to audit.
- New `SignatureInvalidError` and `AlgorithmMismatchError` types let callers branch on category instead of grepping `.message`.

## Suppressing the deprecation warning during legacy testing

The legacy test suite calls `verify` without `algorithms` in many places. To keep the test output clean, set:

```sh
JWT_SUPPRESS_DEPRECATIONS=1 npm test
```
