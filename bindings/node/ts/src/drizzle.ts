import { customType } from "drizzle-orm/sqlite-core";
import { type ColumnMode, columnCodec, type EncryptedColumnOptions } from "./db.js";

export type { EncryptedColumnOptions } from "./db.js";

function encrypted<TData>(mode: ColumnMode, dataType: string, name: string, options: EncryptedColumnOptions) {
  const codec = columnCodec(mode, options);
  return customType<{ data: TData; driverData: unknown }>({
    dataType: () => dataType,
    toDriver: (value) => codec.encode(value),
    fromDriver: (value) => codec.decode(value) as TData,
  })(name);
}

/** Text column holding `pqe1f:`/`pqe1m:` armor. `aad` is required: `[table, column, ...extra]`. */
export function encryptedText(name: string, options: EncryptedColumnOptions) {
  return encrypted<string>("text", "text", name, options);
}

/** Binary column holding the raw encrypted bytes. */
export function encryptedBytes(name: string, options: EncryptedColumnOptions) {
  return encrypted<Buffer>("binary", "blob", name, options);
}

/** JSON column: serialised, then stored as encrypted text. */
export function encryptedJson<T = unknown>(name: string, options: EncryptedColumnOptions) {
  return encrypted<T>("json", "text", name, options);
}
