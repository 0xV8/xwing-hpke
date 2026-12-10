import { XWingHPKEError } from "./errors.js";
import type { AadPart } from "./internal.js";
import type { Keyring } from "./keyring.js";

/** Context string used by every database adapter. */
export const DB_CONTEXT = "xwing-hpke:db";

export type ColumnMode = "text" | "binary" | "json";

/** Options of the database adapters. `aad` is `[table, column, ...extra]`. */
export interface EncryptedColumnOptions {
  keyring: Keyring;
  aad: readonly AadPart[];
}

/** Encodes and decodes one column: text, binary or JSON. NULL passes through unchanged. */
export interface ColumnCodec {
  encode(value: unknown): unknown;
  decode(value: unknown): unknown;
}

function requireAad(aad: readonly AadPart[] | undefined): readonly AadPart[] {
  if (!Array.isArray(aad) || aad.length < 2) {
    throw new XWingHPKEError("invalid_argument", "aad must be [table, column, ...extra]");
  }
  return aad;
}

function isNull(value: unknown): value is null | undefined {
  return value === null || value === undefined;
}

function strictString(value: unknown): string {
  if (typeof value !== "string") {
    throw new XWingHPKEError("invalid_argument", "this column holds text: expected a string");
  }
  return value;
}

function strictBytes(value: unknown): Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new XWingHPKEError("invalid_argument", "this column holds bytes: expected a Buffer or Uint8Array");
  }
  return value;
}

/** Values are never coerced: text mode takes strings, binary mode takes bytes (else `invalid_argument`). */
export function columnCodec(mode: ColumnMode, options: EncryptedColumnOptions): ColumnCodec {
  const { keyring } = options;
  const aad = requireAad(options.aad);
  if (mode === "text") {
    return {
      encode: (v) => (isNull(v) ? v : keyring.encryptText(strictString(v), aad, DB_CONTEXT)),
      decode: (v) => (isNull(v) ? v : keyring.decryptText(strictString(v), aad, DB_CONTEXT).toString("utf8")),
    };
  }
  if (mode === "binary") {
    return {
      encode: (v) => (isNull(v) ? v : keyring.encrypt(strictBytes(v), aad, DB_CONTEXT)),
      decode: (v) => (isNull(v) ? v : keyring.decrypt(strictBytes(v), aad, DB_CONTEXT)),
    };
  }
  return {
    encode: (v) => (isNull(v) ? v : keyring.encryptJson(v, aad, DB_CONTEXT)),
    decode: (v) => (isNull(v) ? v : keyring.decryptJson(strictString(v), aad, DB_CONTEXT)),
  };
}
