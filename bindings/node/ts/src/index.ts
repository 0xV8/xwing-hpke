import { guard } from "./errors.js";
import { type AadInput, aadBytes, type BytesLike, native, toBuffer } from "./internal.js";

export { ERROR_CODES, type ErrorCode, XWingHPKEError } from "./errors.js";
export {
  type Content,
  DEFAULT_MAX_BODY_BYTES,
  DEFAULT_WINDOW_SECONDS,
  isBodyless,
  MEDIA_TYPE,
  nowUnix,
  type OpenedRequest,
  type OpenRequestOptions,
  openRequest,
  REQUEST_HEADER,
  type SealedRequest,
  sealRequest,
} from "./http.js";
export type { AadInput, AadPart, BytesLike } from "./internal.js";
export { Keyring, type KeyringItem } from "./keyring.js";
export { DataKey, PublicKey, SecretKey } from "./keys.js";
export { DEFAULT_REPLAY_CAPACITY, MemoryReplayStore, type ReplayStore } from "./replay.js";

/** Non-secret description of an object. */
export interface Inspection {
  kind: string;
  version: number;
  suite: number;
  keyId?: string;
  len: number;
}

/** `lp(p1) || lp(p2) || ...` (Contract 00 section 10). */
export function encodeAad(parts: readonly (string | Uint8Array | number | bigint)[]): Buffer {
  return aadBytes(parts);
}

/** Describes raw bytes or a text armor. Never reveals secrets. */
export function inspect(input: BytesLike): Inspection {
  const b = toBuffer(input, "input");
  const out = guard(() => native.NativeUtil.inspect(b));
  return out.keyId === undefined || out.keyId === null
    ? { kind: out.kind, version: out.version, suite: out.suite, len: out.len }
    : { kind: out.kind, version: out.version, suite: out.suite, keyId: out.keyId, len: out.len };
}

export type { AadInput as Aad };
