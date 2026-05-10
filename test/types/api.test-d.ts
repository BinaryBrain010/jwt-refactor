// Type-level smoke tests. Run via `npm run test:types` (requires `tsd`).
// Each `expectType<...>` line is a runtime no-op but a compile-time assertion.
// If the public API drifts, `tsd` exits non-zero.

import { expectType, expectError, expectAssignable } from "tsd";
import jwt, {
  sign, verify, decode,
  JsonWebTokenError, TokenExpiredError, NotBeforeError,
  Algorithm, JwtPayload, JwtHeader,
  SignOptions, VerifyOptions
} from "../..";

// ------------- sign ----------------------------------------------------------

// Sync overload: returns string
expectType<string>(sign({ sub: "u1" }, "secret"));
expectType<string>(sign({ sub: "u1" }, "secret", { algorithm: "HS256" }));

// Callback overload: returns void
expectType<void>(
  sign({ sub: "u1" }, "secret", (_e, _t) => {})
);
expectType<void>(
  sign({ sub: "u1" }, "secret", { algorithm: "RS256" }, (_e, _t) => {})
);

// Payload accepts string, Buffer, or object
expectType<string>(sign("a-string-payload", "secret"));
expectType<string>(sign(Buffer.from("buffer-payload"), "secret"));
expectType<string>(sign({ custom: 1 }, "secret"));

// Bad algorithm string is a type error
expectError(sign({}, "secret", { algorithm: "BOGUS" }));

// ------------- verify --------------------------------------------------------

// Sync overload: returns JwtPayload | string
expectAssignable<JwtPayload | string>(verify("token", "secret"));

// With complete: true returns the full structure
const completeResult = verify("token", "secret", { complete: true, algorithms: ["HS256"] });
expectType<{ header: JwtHeader; payload: JwtPayload | string; signature: string }>(completeResult);

// Callback overload returns void
expectType<void>(
  verify("token", "secret", (_e, _p) => {})
);
expectType<void>(
  verify("token", "secret", { algorithms: ["HS256"] }, (_e, _p) => {})
);

// Async key provider
verify("token", (_header, cb) => cb(null, "secret"), (_e, _p) => {});

// ------------- decode --------------------------------------------------------

expectAssignable<JwtPayload | string | null>(decode("token"));
const completeDecoded = decode("token", { complete: true });
expectType<
  { header: JwtHeader; payload: JwtPayload | string; signature: string } | null
>(completeDecoded);

// ------------- error narrowing -----------------------------------------------

const e = new JsonWebTokenError("nope");
expectAssignable<Error>(e);
expectAssignable<JsonWebTokenError>(new TokenExpiredError("expired", new Date()));
expectAssignable<JsonWebTokenError>(new NotBeforeError("not yet", new Date()));

// ------------- algorithm enum ------------------------------------------------

const algs: Algorithm[] = ["HS256", "RS256", "ES256", "PS256", "none"];
expectAssignable<Algorithm[]>(algs);

// ------------- default export ------------------------------------------------

expectType<typeof sign>(jwt.sign);
expectType<typeof verify>(jwt.verify);
expectType<typeof decode>(jwt.decode);
