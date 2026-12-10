import { inspect as utilInspect } from "node:util";
import { guard } from "./errors.js";
import {
  type AadInput,
  aadBytes,
  type BytesLike,
  handleOf,
  native,
  register,
  toBuffer,
  wellFormed,
} from "./internal.js";

const custom = Symbol.for("nodejs.util.inspect.custom");

type NativePublic = InstanceType<typeof native.NativePublicKey>;
type NativeSecret = InstanceType<typeof native.NativeSecretKey>;
type NativeData = InstanceType<typeof native.NativeDataKey>;

abstract class Identified {
  abstract readonly id: string;

  /** Shows only the id; key material never appears in logs or inspection. */
  [custom](): string {
    return `${this.constructor.name} { id: ${utilInspect(this.id)} }`;
  }

  toString(): string {
    return `${this.constructor.name}(${this.id})`;
  }

  toJSON(): { id: string } {
    return { id: this.id };
  }
}

/** Wraps a native public key; module-private (not reachable through the package exports). */
export let publicKeyFromHandle: (handle: NativePublic) => PublicKey;

/** X-Wing public key (encrypt only). */
export class PublicKey extends Identified {
  private constructor() {
    super();
  }

  static #wrap(handle: NativePublic): PublicKey {
    return register(new PublicKey(), handle);
  }

  static fromText(text: string): PublicKey {
    return PublicKey.#wrap(guard(() => native.NativePublicKey.fromText(wellFormed(text, "key text"))));
  }

  static fromBytes(bytes: BytesLike): PublicKey {
    const b = toBuffer(bytes, "bytes");
    return PublicKey.#wrap(guard(() => native.NativePublicKey.fromBytes(b)));
  }

  static {
    publicKeyFromHandle = (handle) => PublicKey.#wrap(handle);
  }

  get id(): string {
    return handleOf<NativePublic>(this, PublicKey).id;
  }

  toText(): string {
    return handleOf<NativePublic>(this, PublicKey).toText();
  }

  toBytes(): Buffer {
    return handleOf<NativePublic>(this, PublicKey).toBytes();
  }

  seal(plaintext: BytesLike, aad?: AadInput, context?: AadInput): Buffer {
    const pt = toBuffer(plaintext, "plaintext");
    const a = aadBytes(aad);
    const c = aadBytes(context, "context");
    return guard(() => handleOf<NativePublic>(this, PublicKey).seal(pt, a, c));
  }

  /** `seal` in `pqe1m:` text form. */
  sealText(plaintext: BytesLike, aad?: AadInput, context?: AadInput): string {
    const pt = toBuffer(plaintext, "plaintext");
    const a = aadBytes(aad);
    const c = aadBytes(context, "context");
    return guard(() => handleOf<NativePublic>(this, PublicKey).sealText(pt, a, c));
  }
}

/** X-Wing secret key. */
export class SecretKey extends Identified {
  private constructor() {
    super();
  }

  static #wrap(handle: NativeSecret): SecretKey {
    return register(new SecretKey(), handle);
  }

  static generate(): SecretKey {
    return SecretKey.#wrap(guard(() => native.NativeSecretKey.generate()));
  }

  static fromText(text: string): SecretKey {
    return SecretKey.#wrap(guard(() => native.NativeSecretKey.fromText(wellFormed(text, "key text"))));
  }

  static fromBytes(bytes: BytesLike): SecretKey {
    const b = toBuffer(bytes, "bytes");
    return SecretKey.#wrap(guard(() => native.NativeSecretKey.fromBytes(b)));
  }

  get id(): string {
    return handleOf<NativeSecret>(this, SecretKey).id;
  }

  get publicKey(): PublicKey {
    return publicKeyFromHandle(handleOf<NativeSecret>(this, SecretKey).publicKey());
  }

  toText(): string {
    return handleOf<NativeSecret>(this, SecretKey).toText();
  }

  toBytes(): Buffer {
    return handleOf<NativeSecret>(this, SecretKey).toBytes();
  }

  open(message: BytesLike, aad?: AadInput, context?: AadInput): Buffer {
    const m = toBuffer(message, "message");
    const a = aadBytes(aad);
    const c = aadBytes(context, "context");
    return guard(() => handleOf<NativeSecret>(this, SecretKey).open(m, a, c));
  }

  /** Opens a `pqe1m:` text object (the counterpart of `PublicKey.sealText`). */
  openText(text: string, aad?: AadInput, context?: AadInput): Buffer {
    const a = aadBytes(aad);
    const c = aadBytes(context, "context");
    return guard(() => handleOf<NativeSecret>(this, SecretKey).openText(wellFormed(text, "text"), a, c));
  }
}

/** Symmetric data key for field encryption. */
export class DataKey extends Identified {
  private constructor() {
    super();
  }

  static #wrap(handle: NativeData): DataKey {
    return register(new DataKey(), handle);
  }

  static generate(): DataKey {
    return DataKey.#wrap(guard(() => native.NativeDataKey.generate()));
  }

  /** Unwraps a `W` object (bytes) or its `pqe1wk:` text form. */
  static unwrap(wrapped: BytesLike, secretKey: SecretKey): DataKey {
    const sk = handleOf<NativeSecret>(secretKey, SecretKey);
    if (typeof wrapped === "string") {
      return DataKey.#wrap(guard(() => native.NativeDataKey.unwrapText(wellFormed(wrapped, "wrapped key"), sk)));
    }
    const b = toBuffer(wrapped, "wrapped");
    return DataKey.#wrap(guard(() => native.NativeDataKey.unwrap(b, sk)));
  }

  get id(): string {
    return handleOf<NativeData>(this, DataKey).id;
  }

  wrap(publicKey: PublicKey): Buffer {
    const pk = handleOf<NativePublic>(publicKey, PublicKey);
    return guard(() => handleOf<NativeData>(this, DataKey).wrap(pk));
  }

  wrapText(publicKey: PublicKey): string {
    const pk = handleOf<NativePublic>(publicKey, PublicKey);
    return guard(() => handleOf<NativeData>(this, DataKey).wrapText(pk));
  }

  encrypt(plaintext: BytesLike, aad?: AadInput, context?: AadInput): Buffer {
    const pt = toBuffer(plaintext, "plaintext");
    const a = aadBytes(aad);
    const c = aadBytes(context, "context");
    return guard(() => handleOf<NativeData>(this, DataKey).encrypt(pt, a, c));
  }

  decrypt(message: BytesLike, aad?: AadInput, context?: AadInput): Buffer {
    const m = toBuffer(message, "message");
    const a = aadBytes(aad);
    const c = aadBytes(context, "context");
    return guard(() => handleOf<NativeData>(this, DataKey).decrypt(m, a, c));
  }
}
