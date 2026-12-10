import native from "../../native.cjs";
import { guard, XWingHPKEError } from "./errors.js";

export { native };

/** The core's HTTP constants and error codes (Contract 01 A7, A10), read once. */
export const constants = native.NativeUtil.constants();

/** Inputs that carry bytes. */
export type BytesLike = Buffer | Uint8Array | string;
/** One element of a structured AAD or context list. */
export type AadPart = string | Uint8Array | number | bigint;
/** `aad` / `context` argument: raw bytes, a UTF-8 string, or a list encoded with `encodeAad`. */
export type AadInput = BytesLike | readonly AadPart[];

const EMPTY = Buffer.alloc(0);

/** Wrapper to native handle registry: wrappers expose nothing but their id. */
const handles = new WeakMap<object, unknown>();

export function register<T extends object>(wrapper: T, handle: unknown): T {
  handles.set(wrapper, handle);
  return wrapper;
}

export function handleOf<N>(wrapper: unknown, type: { prototype: object; name: string }): N {
  if (
    typeof wrapper !== "object" ||
    wrapper === null ||
    !Object.prototype.isPrototypeOf.call(type.prototype, wrapper) ||
    !handles.has(wrapper)
  ) {
    throw new TypeError(`expected a ${type.name}`);
  }
  return handles.get(wrapper) as N;
}

/**
 * Text must be well-formed Unicode: a lone surrogate would be silently replaced by U+FFFD when
 * encoded, so it is refused (`invalid_argument`) instead. The text is never echoed. Anything
 * that is not a string is returned as it is, for the caller's own type check.
 */
export function wellFormed<T>(value: T, what: string): T {
  if (typeof value === "string" && !value.isWellFormed()) {
    throw new XWingHPKEError("invalid_argument", `${what} is not well-formed Unicode text`);
  }
  return value;
}

export function toBuffer(value: unknown, what = "value"): Buffer {
  if (typeof value === "string") return Buffer.from(wellFormed(value, what), "utf8");
  if (Buffer.isBuffer(value)) return value;
  if (value instanceof Uint8Array) return Buffer.from(value.buffer, value.byteOffset, value.byteLength);
  throw new TypeError(`${what} must be a Buffer, Uint8Array or string`);
}

function partToBuffer(part: unknown): Buffer {
  if (typeof part === "number" && !Number.isInteger(part)) {
    throw new TypeError("numeric AAD parts must be integers");
  }
  if (typeof part === "number" || typeof part === "bigint") return Buffer.from(String(part), "ascii");
  return toBuffer(part, "AAD part");
}

/** Normalises an `aad` or `context` argument to the bytes the core expects. */
export function aadBytes(input: AadInput | undefined, what = "aad"): Buffer {
  if (input === undefined) return EMPTY;
  if (Array.isArray(input)) {
    const parts = input.map(partToBuffer);
    return guard(() => native.NativeUtil.encodeAad(parts));
  }
  return toBuffer(input, what);
}

/** Non-negative integer seconds. */
export function seconds(value: number, what: string): number {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${what} must be a non-negative integer`);
  }
  return value;
}

/** The deepest nesting of arrays and objects the JSON helpers accept (Contract 02, one JSON profile). */
export const JSON_MAX_DEPTH = 512;

/**
 * Whether JSON text nests arrays or objects deeper than {@link JSON_MAX_DEPTH}. It scans the text
 * once with a counter, so a hostile document cannot overflow the stack. Brackets inside strings
 * are skipped.
 */
export function jsonTooDeep(text: string): boolean {
  let depth = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inString) {
      if (c === 0x5c) i++;
      else if (c === 0x22) inString = false;
    } else if (c === 0x22) inString = true;
    else if (c === 0x5b || c === 0x7b) {
      if (++depth > JSON_MAX_DEPTH) return true;
    } else if (c === 0x5d || c === 0x7d) depth--;
  }
  return false;
}
