// TypeScript declarations for the jsonwebtoken refactored core.
// Hand-maintained — keep in sync with src/api/* and src/errors/*.
// For the new internals (Pipeline, AlgorithmRegistry, ClaimValidationChain),
// import from "jsonwebtoken/internals".

import type { KeyObject } from "crypto";

export type Algorithm =
  | "HS256" | "HS384" | "HS512"
  | "RS256" | "RS384" | "RS512"
  | "ES256" | "ES384" | "ES512"
  | "PS256" | "PS384" | "PS512"
  | "none";

export type SecretOrPrivateKey = string | Buffer | KeyObject;
export type SecretOrPublicKey  = string | Buffer | KeyObject;

export type JwtPayload = {
  iss?: string;
  sub?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  iat?: number;
  jti?: string;
  [propName: string]: unknown;
};

export type JwtHeader = {
  alg: Algorithm | string;
  typ?: string;
  kid?: string;
  [propName: string]: unknown;
};

export interface SignOptions {
  algorithm?: Algorithm;
  expiresIn?: string | number;
  notBefore?: string | number;
  audience?: string | string[];
  subject?: string;
  issuer?: string;
  jwtid?: string;
  noTimestamp?: boolean;
  header?: object;
  encoding?: string;
  keyid?: string;
  mutatePayload?: boolean;
  allowInsecureKeySizes?: boolean;
  allowInvalidAsymmetricKeyTypes?: boolean;
}

export interface VerifyOptions {
  algorithms?: Algorithm[];
  audience?: string | RegExp | (string | RegExp)[];
  clockTimestamp?: number;
  clockTolerance?: number;
  complete?: boolean;
  issuer?: string | string[];
  ignoreExpiration?: boolean;
  ignoreNotBefore?: boolean;
  jwtid?: string;
  nonce?: string;
  subject?: string;
  maxAge?: string | number;
  allowInvalidAsymmetricKeyTypes?: boolean;
}

export interface DecodeOptions {
  complete?: boolean;
  json?: boolean;
}

export type SignCallback = (
  err: Error | null,
  encoded: string | undefined
) => void;

export type VerifyCallback<T = JwtPayload | string> = (
  err: JsonWebTokenError | null,
  decoded: T | undefined
) => void;

export type GetPublicKeyOrSecret = (
  header: JwtHeader,
  callback: (err: Error | null, secret?: SecretOrPublicKey) => void
) => void;

// --- Error classes -----------------------------------------------------------

export class JsonWebTokenError extends Error {
  name: "JsonWebTokenError" |
        "TokenExpiredError" |
        "NotBeforeError" |
        "SignatureInvalidError" |
        "AlgorithmMismatchError";
  message: string;
  inner?: Error;
  code?: string;
  constructor(message: string, inner?: Error);
}

export class TokenExpiredError extends JsonWebTokenError {
  name: "TokenExpiredError";
  expiredAt: Date;
  constructor(message: string, expiredAt: Date);
}

export class NotBeforeError extends JsonWebTokenError {
  name: "NotBeforeError";
  date: Date;
  constructor(message: string, date: Date);
}

// --- sign --------------------------------------------------------------------

export function sign(
  payload: string | Buffer | object,
  secretOrPrivateKey: SecretOrPrivateKey,
  options?: SignOptions
): string;

export function sign(
  payload: string | Buffer | object,
  secretOrPrivateKey: SecretOrPrivateKey,
  options: SignOptions,
  callback: SignCallback
): void;

export function sign(
  payload: string | Buffer | object,
  secretOrPrivateKey: SecretOrPrivateKey,
  callback: SignCallback
): void;

// --- verify ------------------------------------------------------------------

export function verify(
  token: string,
  secretOrPublicKey: SecretOrPublicKey | GetPublicKeyOrSecret
): JwtPayload | string;

export function verify(
  token: string,
  secretOrPublicKey: SecretOrPublicKey | GetPublicKeyOrSecret,
  options: VerifyOptions & { complete: true }
): { header: JwtHeader; payload: JwtPayload | string; signature: string };

export function verify(
  token: string,
  secretOrPublicKey: SecretOrPublicKey | GetPublicKeyOrSecret,
  options?: VerifyOptions
): JwtPayload | string;

export function verify(
  token: string,
  secretOrPublicKey: SecretOrPublicKey | GetPublicKeyOrSecret,
  callback: VerifyCallback
): void;

export function verify(
  token: string,
  secretOrPublicKey: SecretOrPublicKey | GetPublicKeyOrSecret,
  options: VerifyOptions,
  callback: VerifyCallback
): void;

// --- decode ------------------------------------------------------------------

export function decode(
  token: string,
  options: DecodeOptions & { complete: true }
): { header: JwtHeader; payload: JwtPayload | string; signature: string } | null;

export function decode(
  token: string,
  options?: DecodeOptions
): JwtPayload | string | null;
