import type { ValueTransformer } from "typeorm";
import { type ColumnMode, columnCodec, type EncryptedColumnOptions } from "./db.js";

export interface EncryptedTransformerOptions extends EncryptedColumnOptions {
  mode: ColumnMode;
}

/**
 * TypeORM `transformer` for an encrypted column. `aad` is `[table, column, ...extra]`.
 *
 * An encrypt-only keyring (public keys only) can `insert()` and `update()`. Every read with a
 * keyring that lacks the row's secret key raises `unknown_key`. `save()` of an existing row
 * reads it back first, so it raises `unknown_key` too: use `update()` or `insert()`.
 */
export function encryptedTransformer(options: EncryptedTransformerOptions): ValueTransformer {
  const codec = columnCodec(options.mode, options);
  return {
    to: (value) => codec.encode(value),
    from: (value) => codec.decode(value),
  };
}
