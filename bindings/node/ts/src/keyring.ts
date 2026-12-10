import { guard, XWingHPKEError } from "./errors.js";
import {
  type AadInput,
  aadBytes,
  type BytesLike,
  handleOf,
  jsonTooDeep,
  native,
  register,
  toBuffer,
  wellFormed,
} from "./internal.js";
import { DataKey, PublicKey, publicKeyFromHandle, SecretKey } from "./keys.js";

type NativeRing = InstanceType<typeof native.NativeKeyring>;

/** Anything a keyring can be built from. */
export type KeyringItem = SecretKey | PublicKey | DataKey | string;

const DEFAULT_ENV = "XWING_HPKE_KEYS";
const NOT_SERIALISABLE = "value cannot be serialised as JSON";
const TOO_DEEP = "value is nested too deeply for JSON";
const NOT_JSON = "decrypted payload is not valid JSON";

/** Rotation-aware set of keys: the first key is primary, later keys only decrypt. */
export class Keyring {
  /**
   * Behaves exactly like `Keyring.fromText` of the items' texts joined in argument order: the
   * first secret or public key (object or text) is primary, wrapped data keys (`pqe1wk:`) are
   * processed last, and `DataKey` objects are added after everything else. The joined text is
   * built inside the native module, so secret key text never becomes a JavaScript string. All
   * or nothing: an error leaves no keyring.
   */
  constructor(items: readonly KeyringItem[] = []) {
    const handles = items.map((item) => {
      if (typeof item === "string") return wellFormed(item, "key text");
      if (item instanceof SecretKey) return handleOf<InstanceType<typeof native.NativeSecretKey>>(item, SecretKey);
      if (item instanceof PublicKey) return handleOf<InstanceType<typeof native.NativePublicKey>>(item, PublicKey);
      if (item instanceof DataKey) return handleOf<InstanceType<typeof native.NativeDataKey>>(item, DataKey);
      throw new TypeError("expected a key or key text");
    });
    register(
      this,
      guard(() => native.NativeKeyring.fromItems(handles)),
    );
  }

  static #fromHandle(handle: NativeRing): Keyring {
    const ring = new Keyring();
    register(ring, handle);
    return ring;
  }

  static fromText(text: string): Keyring {
    return Keyring.#fromHandle(guard(() => native.NativeKeyring.fromText(wellFormed(text, "keyring text"))));
  }

  static fromEnv(name: string = DEFAULT_ENV): Keyring {
    return Keyring.#fromHandle(guard(() => native.NativeKeyring.fromEnv(wellFormed(name, "variable name"))));
  }

  get #h(): NativeRing {
    return handleOf<NativeRing>(this, Keyring);
  }

  /**
   * Adds `pqe1sk:`, `pqe1pk:` and `pqe1wk:` tokens (comma or whitespace separated). Atomic:
   * on any error the keyring is unchanged.
   */
  addText(text: string): this {
    guard(() => this.#h.addText(wellFormed(text, "keyring text")));
    return this;
  }

  addSecretKey(key: SecretKey): this {
    const k = handleOf<InstanceType<typeof native.NativeSecretKey>>(key, SecretKey);
    guard(() => this.#h.addSecretKey(k));
    return this;
  }

  addPublicKey(key: PublicKey): this {
    const k = handleOf<InstanceType<typeof native.NativePublicKey>>(key, PublicKey);
    guard(() => this.#h.addPublicKey(k));
    return this;
  }

  addDataKey(key: DataKey): this {
    const k = handleOf<InstanceType<typeof native.NativeDataKey>>(key, DataKey);
    guard(() => this.#h.addDataKey(k));
    return this;
  }

  /**
   * Unwraps a `W` object (bytes) or one `pqe1wk:` text with a secret key already in the ring.
   * Anything else (public or secret keys, several tokens) is `invalid_format`.
   */
  addWrappedDataKey(wrapped: BytesLike): this {
    if (typeof wrapped === "string") {
      guard(() => this.#h.addWrappedText(wellFormed(wrapped, "wrapped key")));
      return this;
    }
    const b = toBuffer(wrapped, "wrapped");
    guard(() => this.#h.addWrappedDataKey(b));
    return this;
  }

  get primaryPublicKey(): PublicKey | undefined {
    const k = this.#h.primaryPublicKey();
    return k === null ? undefined : publicKeyFromHandle(k);
  }

  get publicKeys(): PublicKey[] {
    return this.#h.publicKeys().map((k) => publicKeyFromHandle(k));
  }

  encrypt(plaintext: BytesLike, aad?: AadInput, context?: AadInput): Buffer {
    const [p, a, c] = [toBuffer(plaintext, "plaintext"), aadBytes(aad), aadBytes(context, "context")];
    return guard(() => this.#h.encrypt(p, a, c));
  }

  decrypt(message: BytesLike, aad?: AadInput, context?: AadInput): Buffer {
    const [m, a, c] = [toBuffer(message, "message"), aadBytes(aad), aadBytes(context, "context")];
    return guard(() => this.#h.decrypt(m, a, c));
  }

  encryptText(plaintext: BytesLike, aad?: AadInput, context?: AadInput): string {
    const [p, a, c] = [toBuffer(plaintext, "plaintext"), aadBytes(aad), aadBytes(context, "context")];
    return guard(() => this.#h.encryptText(p, a, c));
  }

  decryptText(text: BytesLike, aad?: AadInput, context?: AadInput): Buffer {
    const t = typeof text === "string" ? wellFormed(text, "text") : toBuffer(text, "text").toString("utf8");
    const [a, c] = [aadBytes(aad), aadBytes(context, "context")];
    return guard(() => this.#h.decryptText(t, a, c));
  }

  /** Serialises with `JSON.stringify` (UTF-8) and encrypts to text armor. */
  encryptJson(value: unknown, aad?: AadInput, context?: AadInput): string {
    // every key and string value is checked: JSON.stringify would escape a lone surrogate (\ud800),
    // which another binding's strict reader refuses
    let json: string | undefined;
    try {
      json = JSON.stringify(value, (key, item: unknown) => {
        wellFormed(key, "JSON key");
        return wellFormed(item, "JSON string");
      });
    } catch (err) {
      // the stack overflowed (a very deep value), or the text grew past the engine's limit
      if (err instanceof RangeError) throw new XWingHPKEError("invalid_argument", NOT_SERIALISABLE);
      throw err;
    }
    if (json === undefined) {
      throw new XWingHPKEError("invalid_argument", "value is not JSON serialisable");
    }
    if (jsonTooDeep(json)) throw new XWingHPKEError("invalid_argument", TOO_DEEP);
    return this.encryptText(json, aad, context);
  }

  /** Decrypts armored text (the output of {@link Keyring.encryptJson}) and parses the JSON. */
  decryptJson(text: string, aad?: AadInput, context?: AadInput): unknown {
    if (typeof text !== "string") throw new TypeError("text must be a string");
    const plain = this.decryptText(text, aad, context);
    let decoded: string;
    try {
      decoded = new TextDecoder("utf-8", { fatal: true }).decode(plain);
    } catch {
      throw new XWingHPKEError("invalid_format", NOT_JSON);
    }
    // checked before parsing, so a hostile document cannot overflow the stack
    if (jsonTooDeep(decoded)) throw new XWingHPKEError("invalid_format", "JSON is nested too deeply");
    try {
      // a duplicate member name is accepted and the last one wins
      return JSON.parse(decoded);
    } catch {
      throw new XWingHPKEError("invalid_format", NOT_JSON);
    }
  }

  /** Always encrypts to the primary public key (kind M). */
  seal(plaintext: BytesLike, aad?: AadInput, context?: AadInput): Buffer {
    const [p, a, c] = [toBuffer(plaintext, "plaintext"), aadBytes(aad), aadBytes(context, "context")];
    return guard(() => this.#h.seal(p, a, c));
  }

  /** Decrypts an `M` object only (kind `F` is `invalid_format`). */
  open(message: BytesLike, aad?: AadInput, context?: AadInput): Buffer {
    const [m, a, c] = [toBuffer(message, "message"), aadBytes(aad), aadBytes(context, "context")];
    return guard(() => this.#h.open(m, a, c));
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return `Keyring { publicKeys: ${this.publicKeys.length} }`;
  }
}
