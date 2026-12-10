import { execFileSync } from "node:child_process";
import { inspect as utilInspect } from "node:util";
import { describe, expect, it, vi } from "vitest";
import { translate } from "../ts/src/errors.js";
import * as api from "../ts/src/index.js";
import {
  DataKey,
  ERROR_CODES,
  encodeAad,
  inspect,
  Keyring,
  MemoryReplayStore,
  PublicKey,
  SecretKey,
  XWingHPKEError,
} from "../ts/src/index.js";
import { expectCode } from "./helpers.js";

const root = new URL("../", import.meta.url).pathname;

describe("API surface", () => {
  it("exports every documented name", () => {
    expect(Object.keys(api).sort()).toEqual(
      [
        "DEFAULT_MAX_BODY_BYTES",
        "DEFAULT_REPLAY_CAPACITY",
        "DEFAULT_WINDOW_SECONDS",
        "DataKey",
        "ERROR_CODES",
        "Keyring",
        "MEDIA_TYPE",
        "MemoryReplayStore",
        "XWingHPKEError",
        "PublicKey",
        "REQUEST_HEADER",
        "SecretKey",
        "encodeAad",
        "inspect",
        "isBodyless",
        "nowUnix",
        "openRequest",
        "sealRequest",
      ].sort(),
    );
  });

  it("exposes the text armor of seal and open (A3)", () => {
    expect(typeof PublicKey.prototype.sealText).toBe("function");
    expect(typeof SecretKey.prototype.openText).toBe("function");
  });

  it("exercises SecretKey, PublicKey and DataKey", () => {
    const sk = SecretKey.generate();
    const pk = sk.publicKey;
    expect(pk.id).toBe(sk.id);
    expect(SecretKey.fromBytes(sk.toBytes()).id).toBe(sk.id);
    expect(SecretKey.fromText(sk.toText()).id).toBe(sk.id);
    expect(PublicKey.fromBytes(pk.toBytes()).id).toBe(pk.id);
    expect(PublicKey.fromText(pk.toText()).id).toBe(pk.id);
    const sealed = pk.seal(new Uint8Array([1, 2, 3]), ["t", "c", 7], "ctx");
    expect(Buffer.isBuffer(sealed)).toBe(true);
    expect([...sk.open(sealed, ["t", "c", 7], "ctx")]).toEqual([1, 2, 3]);
    const dk = DataKey.generate();
    const wrapped = dk.wrap(pk);
    expect(DataKey.unwrap(wrapped, sk).id).toBe(dk.id);
    expect(DataKey.unwrap(dk.wrapText(pk), sk).id).toBe(dk.id);
    const ct = dk.encrypt("field", "aad", "ctx");
    expect(dk.decrypt(ct, "aad", "ctx").toString()).toBe("field");
  });

  it("sealText and openText round trip in pqe1m: armor", () => {
    const sk = SecretKey.generate();
    const text = sk.publicKey.sealText("hello", ["t", "c"], "ctx");
    expect(text).toMatch(/^pqe1m:/);
    expect(sk.openText(text, ["t", "c"], "ctx").toString()).toBe("hello");
    // the text form wraps the same M object as seal()
    expect(inspect(Buffer.from(text)).kind).toBe("M");
    expect(sk.open(sk.publicKey.seal("raw", "a", "c"), "a", "c").toString()).toBe("raw");
    expectCode(() => sk.openText(text, ["t", "other"], "ctx"), "decryption_failed");
    expectCode(() => sk.openText(text, ["t", "c"], "other"), "decryption_failed");
    // any other kind of object, or other armor, is invalid_format
    expectCode(() => sk.openText(sk.publicKey.toText()), "invalid_format");
    expectCode(() => sk.openText(new Keyring([sk, DataKey.generate()]).encryptText("f")), "invalid_format");
    expectCode(() => sk.openText("not armor"), "invalid_format");
    expectCode(() => SecretKey.generate().openText(text, ["t", "c"], "ctx"), "unknown_key");
    expect(() => sk.publicKey.sealText(5 as never)).toThrow(TypeError);
  });

  it("exercises Keyring", () => {
    const [a, b] = [SecretKey.generate(), SecretKey.generate()];
    const dk = DataKey.generate();
    const ring = new Keyring([a, b.publicKey, dk]);
    expect(ring.primaryPublicKey?.id).toBe(a.id);
    expect(ring.publicKeys.map((k) => k.id)).toEqual([a.id, b.id]);
    const f = ring.encrypt("x");
    expect(inspect(f).kind).toBe("F");
    expect(ring.decrypt(f).toString()).toBe("x");
    const m = ring.seal("y", "a", "c");
    expect(inspect(m).kind).toBe("M");
    expect(ring.open(m, "a", "c").toString()).toBe("y");
    expect(ring.decryptText(ring.encryptText("t", ["p", 1]), ["p", 1]).toString()).toBe("t");
    expect(ring.decryptText(Buffer.from(ring.encryptText("u"))).toString()).toBe("u");
    const json = { a: [1, { b: null }], s: "é" };
    expect(ring.decryptJson(ring.encryptJson(json))).toEqual(json);
    // decryptJson takes the armored text of encryptJson, not bytes
    expect(() => ring.decryptJson(ring.encrypt(JSON.stringify(json)) as never)).toThrow(TypeError);
    ring.addWrappedDataKey(DataKey.generate().wrap(a.publicKey));
    const extra = DataKey.generate();
    ring.addText(`${extra.wrapText(a.publicKey)}`);
    ring.addWrappedDataKey(DataKey.generate().wrapText(a.publicKey));
    ring.addSecretKey(SecretKey.generate()).addPublicKey(SecretKey.generate().publicKey).addDataKey(DataKey.generate());
  });

  // N2-7: the constructor is Keyring.fromText of the items' texts joined in argument order
  it("keeps argument order: the first secret or public key, object or text, is primary", () => {
    const [a, b] = [SecretKey.generate(), SecretKey.generate()];
    const primary = (items: (SecretKey | PublicKey | string)[]) => new Keyring(items).primaryPublicKey?.id;
    expect(primary([a.toText(), b])).toBe(a.id);
    expect(primary([b, a.toText()])).toBe(b.id);
    expect(primary([a.publicKey.toText(), b])).toBe(a.id);
    expect(primary([a, b.toText()])).toBe(a.id);
    expect(primary([b.publicKey, a.toText()])).toBe(b.id);
    expect(new Keyring([a.toText(), b]).publicKeys.map((k) => k.id)).toEqual([a.id, b.id]);
    // a rotation as people write it: the new key from the environment first, the old key object after
    const sealed = new Keyring([a.toText(), b]).seal("new", "aad", "ctx");
    expect(new Keyring([a]).open(sealed, "aad", "ctx").toString()).toBe("new");
    expectCode(() => new Keyring([b]).open(sealed, "aad", "ctx"), "unknown_key");
  });

  it("processes wrapped data keys last, wherever they stand, and adds DataKey objects after everything", () => {
    const a = SecretKey.generate();
    const dk = DataKey.generate();
    const wrapped = dk.wrapText(a.publicKey);
    const ring = new Keyring([wrapped, a]);
    expect(ring.primaryPublicKey?.id).toBe(a.id);
    expect(ring.decrypt(dk.encrypt("w", "a", "c"), "a", "c").toString()).toBe("w");
    // a data key encrypts when present, whatever its position
    const other = DataKey.generate();
    const ordered = new Keyring([other, a.toText()]);
    expect(inspect(ordered.encrypt("x")).kind).toBe("F");
    expect(ordered.decrypt(ordered.encrypt("x")).toString()).toBe("x");
    expect(new Keyring([other]).primaryPublicKey).toBeUndefined();
  });

  it("is atomic and strict: a bad item gives no keyring", () => {
    const a = SecretKey.generate();
    expectCode(() => new Keyring([a.toText(), "pqe1sk:not-a-key"]), "invalid_format");
    expectCode(() => new Keyring([a, a.toText()]), "invalid_argument");
    const dk = DataKey.generate();
    expectCode(() => new Keyring([a, dk, dk]), "invalid_argument");
    expect(() => new Keyring([a, 42 as never])).toThrow(TypeError);
    expect(() => new Keyring([{} as never])).toThrow("expected a key or key text");
  });

  // the joined text holds secret key text: it is built inside the native module (a Zeroizing
  // String there), never from SecretKey.toText() or a JavaScript string
  it("never turns a secret key object into text while building a keyring", () => {
    const a = SecretKey.generate();
    const spy = vi.spyOn(SecretKey.prototype, "toText");
    try {
      const ring = new Keyring([a, DataKey.generate()]);
      expect(ring.primaryPublicKey?.id).toBe(a.id);
      expect(spy).not.toHaveBeenCalled();
    } finally {
      spy.mockRestore();
    }
  });

  it("builds keyrings from text and the environment", () => {
    const sk = SecretKey.generate();
    const ring = new Keyring([sk.toText(), `${sk.publicKey.id}`.slice(0, 0)].slice(0, 1));
    expect(ring.primaryPublicKey?.id).toBe(sk.id);
    expect(Keyring.fromText(`${sk.toText()}, ${DataKey.generate().wrapText(sk.publicKey)}`).publicKeys).toHaveLength(1);
    // worker threads have a private copy of process.env, so the environment is set in a child process
    const script =
      "const n=require('./native.cjs');console.log(n.NativeKeyring.fromEnv(process.argv[1]).primaryPublicKey().id)";
    const env = { ...process.env, PQE_TEST_KEYS: sk.toText(), XWING_HPKE_KEYS: sk.toText() };
    const run = (name: string) =>
      execFileSync(process.execPath, ["-e", script, name], { cwd: root, env, encoding: "utf8" }).trim();
    expect(run("PQE_TEST_KEYS")).toBe(sk.id);
    expect(run("XWING_HPKE_KEYS")).toBe(sk.id);
    expectCode(() => Keyring.fromEnv("PQE_SURELY_UNSET"), "invalid_argument");
    expectCode(() => Keyring.fromEnv(), "invalid_argument");
  });

  it("empty keyring has no primary key", () => {
    const ring = new Keyring();
    expect(ring.primaryPublicKey).toBeUndefined();
    expectCode(() => ring.encrypt("x"), "invalid_argument");
  });

  it("encodeAad and inspect", () => {
    expect(encodeAad(["a", Buffer.from("b"), 42, 7n]).toString("hex")).toBe(
      "00000001" + "61" + "00000001" + "62" + "00000002" + "3432" + "00000001" + "37",
    );
    const sk = SecretKey.generate();
    expect(inspect(sk.publicKey.toText())).toMatchObject({ kind: "P", keyId: sk.id });
    expect(inspect(sk.toBytes())).toMatchObject({ kind: "S" });
    expect(inspect(sk.toBytes()).keyId).toBeUndefined();
  });

  it("MemoryReplayStore", () => {
    const store = new MemoryReplayStore(1);
    const id = Buffer.alloc(16, 1);
    expect(store.checkAndStore(id, 601, 100)).toBe(true);
    expect(store.checkAndStore(id, 601, 100)).toBe(false);
    expectCode(() => store.checkAndStore(Buffer.alloc(16, 2), 601, 100), "replay_store_full");
    expectCode(() => store.checkAndStore(Buffer.alloc(3), 601, 100), "invalid_argument");
    expect(() => store.checkAndStore(id, -1, 100)).toThrow(TypeError);
    expect(() => new MemoryReplayStore(-1)).toThrow(TypeError);
    expect(() => new MemoryReplayStore(2 ** 32)).toThrow(TypeError);
    expect(new MemoryReplayStore().checkAndStore(id, 1, 1)).toBe(true);
  });
});

describe("secret hygiene", () => {
  it("shows only the id", () => {
    const sk = SecretKey.generate();
    const dk = DataKey.generate();
    for (const key of [sk, sk.publicKey, dk]) {
      const shown = [utilInspect(key), String(key), JSON.stringify(key)].join(" ");
      expect(shown).toContain(key.id);
      expect(shown).not.toContain("pqe1");
    }
    expect(utilInspect(new Keyring([sk]))).toBe("Keyring { publicKeys: 1 }");
  });
});

describe("argument handling", () => {
  const ring = new Keyring([SecretKey.generate()]);
  it("rejects wrong types with TypeError", () => {
    expect(() => ring.encrypt(5 as never)).toThrow(TypeError);
    expect(() => ring.encrypt("x", 5 as never)).toThrow(TypeError);
    expect(() => ring.encrypt("x", [1.5])).toThrow(TypeError);
    expect(() => ring.encrypt("x", [{} as never])).toThrow(TypeError);
    expect(() => Keyring.prototype.addSecretKey.call(ring, {} as never)).toThrow(TypeError);
    expect(() => ring.addSecretKey(null as never)).toThrow(TypeError);
  });
  it("accepts Uint8Array views without copying wrongly", () => {
    const view = new Uint8Array(Buffer.from("xxhixx")).subarray(2, 4);
    expect(ring.decrypt(ring.encrypt(view)).toString()).toBe("hi");
  });
  it("JSON failures", () => {
    expectCode(() => ring.encryptJson(undefined), "invalid_argument");
    expectCode(() => ring.decryptJson(ring.encryptText("not json")), "invalid_format");
    expectCode(() => ring.decryptJson(ring.encryptText(Buffer.from([0xff, 0xfe]))), "invalid_format");
  });
});

describe("error mapping", () => {
  const sk = SecretKey.generate();
  const other = SecretKey.generate();
  it("has one class and eleven codes", () => {
    expect(ERROR_CODES).toHaveLength(11);
    for (const code of ERROR_CODES) {
      const err = translate({ code, message: "m" });
      expect(err).toBeInstanceOf(XWingHPKEError);
      expect(err.code).toBe(code);
      expect(err.name).toBe("XWingHPKEError");
    }
    expect(translate(new RangeError("x")).code).toBe("invalid_argument");
  });
  it("invalid_format", () => expectCode(() => PublicKey.fromText("pqe1m:AAAA"), "invalid_format"));
  it("a truncated key is invalid_format", () =>
    expectCode(() => SecretKey.fromBytes(Buffer.alloc(3)), "invalid_format"));
  it("unknown_key", () => {
    const sealed = sk.publicKey.seal("x");
    expectCode(() => other.open(sealed), "unknown_key");
    expectCode(() => new Keyring([other]).decrypt(sealed), "unknown_key");
  });
  it("decryption_failed", () => expectCode(() => sk.open(sk.publicKey.seal("x", "a"), "b"), "decryption_failed"));
  it("invalid_argument", () => expectCode(() => new Keyring([sk, sk.publicKey]), "invalid_argument"));
  it("unsupported_version, unsupported_suite and invalid_key come from the vectors", () => {
    const sealed = sk.publicKey.seal("x");
    const v2 = Buffer.from(sealed);
    v2[4] = 2;
    expectCode(() => sk.open(v2), "unsupported_version");
    const s9 = Buffer.from(sealed);
    s9[5] = 9;
    expectCode(() => sk.open(s9), "unsupported_suite");
    const pk = Buffer.from(sk.publicKey.toBytes());
    pk.fill(0xff, 6);
    expectCode(() => PublicKey.fromBytes(pk), "invalid_key");
  });
});
