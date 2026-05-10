// ESM wrapper around the CommonJS entry point. Re-exports every named
// member so consumers can `import { sign, verify } from 'jsonwebtoken'`
// directly instead of unpacking the default export.
import jwt from './index.js';

export const sign = jwt.sign;
export const verify = jwt.verify;
export const decode = jwt.decode;
export const JsonWebTokenError = jwt.JsonWebTokenError;
export const NotBeforeError = jwt.NotBeforeError;
export const TokenExpiredError = jwt.TokenExpiredError;
export default jwt;
