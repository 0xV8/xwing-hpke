import native from "../../native.cjs";

/** Stable error codes (Contract 00 section 12), read from the core. */
export const ERROR_CODES = native.NativeUtil.constants().errorCodes as readonly ErrorCode[];

/** Codes the core can produce. */
export type ErrorCode =
  | "invalid_format"
  | "unsupported_version"
  | "unsupported_suite"
  | "invalid_key"
  | "unknown_key"
  | "decryption_failed"
  | "request_expired"
  | "replay_detected"
  | "replay_store_full"
  | "invalid_argument"
  | "rng_failure";

/** The single error class of the package; `.code` is one of {@link ERROR_CODES}. */
export class XWingHPKEError extends Error {
  readonly code: ErrorCode;

  constructor(code: ErrorCode, message: string = code) {
    super(message);
    this.name = "XWingHPKEError";
    this.code = code;
  }
}

function isErrorCode(value: unknown): value is ErrorCode {
  return ERROR_CODES.includes(value as ErrorCode);
}

/** Converts an error thrown by the native layer. Anything without a known code is a bad argument. */
export function translate(err: unknown): XWingHPKEError {
  const { code, message } = err as { code?: unknown; message?: unknown };
  const text = String(message);
  return isErrorCode(code) ? new XWingHPKEError(code, text) : new XWingHPKEError("invalid_argument", text);
}

/** Runs a native call and re-throws its failure as a {@link XWingHPKEError}. */
export function guard<T>(fn: () => T): T {
  try {
    return fn();
  } catch (err) {
    throw translate(err);
  }
}
