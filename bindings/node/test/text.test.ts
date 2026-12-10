import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { columnCodec } from "../ts/src/db.js";
import { authenticateRequest } from "../ts/src/http.js";
import { DataKey, Keyring, PublicKey, SecretKey, sealRequest, XWingHPKEError } from "../ts/src/index.js";
import { expectCode } from "./helpers.js";

// N4-4 (Contract 02 A, "Text that is not valid UTF-8"): a string with a lone surrogate is refused with
// `invalid_argument` wherever text is required. It is never replaced by U+FFFD, and never echoed.

const sk = SecretKey.generate();
const pk = sk.publicKey;
const ring = new Keyring([sk]);
const dk = DataKey.generate();
const MARK = "SECRETMARK";
// every kind of lone surrogate: high alone, low alone, high before a non-surrogate, reversed pair
const BAD = [`${MARK}\ud800`, `${MARK}\udfff`, `a\ud800b${MARK}`, `${MARK}\udc00\ud800`];
const valid = ring.encryptText("x");
const validKey = sk.toText();

const entryPoints: [string, (bad: string) => unknown][] = [
  ["Keyring.encrypt plaintext", (b) => ring.encrypt(b)],
  ["Keyring.encryptText plaintext", (b) => ring.encryptText(b)],
  ["Keyring.seal plaintext", (b) => ring.seal(b)],
  ["Keyring.encryptJson plaintext string", (b) => ring.encryptJson(b)],
  ["Keyring.encryptJson nested value", (b) => ring.encryptJson({ list: [1, { deep: b }] })],
  ["Keyring.encryptJson key", (b) => ring.encryptJson({ [b]: 1 })],
  ["Keyring.encryptJson toJSON result", (b) => ring.encryptJson({ toJSON: () => b })],
  ["Keyring.encrypt aad string", (b) => ring.encrypt("x", b)],
  ["Keyring.encrypt aad part", (b) => ring.encrypt("x", ["table", b])],
  ["Keyring.encrypt context string", (b) => ring.encrypt("x", undefined, b)],
  ["Keyring.encrypt context part", (b) => ring.encrypt("x", undefined, ["c", b])],
  ["Keyring.decrypt message string", (b) => ring.decrypt(b)],
  ["Keyring.open message string", (b) => ring.open(b)],
  ["Keyring.decryptText text", (b) => ring.decryptText(b)],
  ["Keyring.decryptJson text", (b) => ring.decryptJson(b)],
  ["Keyring.decryptText aad", (b) => ring.decryptText(valid, b)],
  ["Keyring.fromText", (b) => Keyring.fromText(b)],
  ["Keyring.fromText valid key then bad", (b) => Keyring.fromText(`${validKey} ${b}`)],
  ["Keyring.fromEnv name", (b) => Keyring.fromEnv(b)],
  ["new Keyring text item", (b) => new Keyring([sk, b])],
  ["Keyring.addText", (b) => new Keyring().addText(b)],
  ["Keyring.addWrappedDataKey text", (b) => new Keyring([sk]).addWrappedDataKey(b)],
  ["PublicKey.fromText", (b) => PublicKey.fromText(b)],
  ["PublicKey.seal plaintext", (b) => pk.seal(b)],
  ["PublicKey.sealText plaintext", (b) => pk.sealText(b)],
  ["PublicKey.seal aad", (b) => pk.seal("x", b)],
  ["PublicKey.sealText context", (b) => pk.sealText("x", undefined, [b])],
  ["SecretKey.fromText", (b) => SecretKey.fromText(b)],
  ["SecretKey.open message string", (b) => sk.open(b)],
  ["SecretKey.openText text", (b) => sk.openText(b)],
  ["SecretKey.openText aad", (b) => sk.openText(pk.sealText("x"), b)],
  ["DataKey.unwrap text", (b) => DataKey.unwrap(b, sk)],
  ["DataKey.encrypt plaintext", (b) => dk.encrypt(b)],
  ["DataKey.encrypt aad", (b) => dk.encrypt("x", b)],
  ["DataKey.decrypt message string", (b) => dk.decrypt(b)],
  ["sealRequest body", (b) => sealRequest(pk, "POST", "/x", b)],
  ["sealRequest target", (b) => sealRequest(pk, "GET", b)],
  ["sealRequest method", (b) => sealRequest(pk, b, "/x")],
  ["sealRequest content type", (b) => sealRequest(pk, "POST", "/x", "", b)],
  ["authenticateRequest header text", (b) => authenticateRequest(ring, "GET", "/x", b, 0, 60)],
  ["authenticateRequest target", (b) => authenticateRequest(ring, "GET", b, "", 0, 60)],
  ["authenticateRequest method", (b) => authenticateRequest(ring, b, "/x", "", 0, 60)],
  ["text column plaintext", (b) => columnCodec("text", { keyring: ring, aad: ["t", "c"] }).encode(b)],
  ["text column ciphertext", (b) => columnCodec("text", { keyring: ring, aad: ["t", "c"] }).decode(b)],
  ["text column aad", (b) => columnCodec("text", { keyring: ring, aad: ["t", b] }).encode("x")],
  ["json column value", (b) => columnCodec("json", { keyring: ring, aad: ["t", "c"] }).encode({ a: [b] })],
  ["json column ciphertext", (b) => columnCodec("json", { keyring: ring, aad: ["t", "c"] }).decode(b)],
  ["binary column aad", (b) => columnCodec("binary", { keyring: ring, aad: ["t", b] }).encode(Buffer.from("x"))],
];

describe("lone surrogates are refused, never replaced and never echoed (N4-4)", () => {
  for (const [name, call] of entryPoints) {
    it(name, () => {
      for (const bad of BAD) {
        let caught: unknown;
        try {
          call(bad);
        } catch (err) {
          caught = err;
        }
        expect(caught, `${name}: ${JSON.stringify(bad)}`).toBeInstanceOf(XWingHPKEError);
        const err = caught as XWingHPKEError;
        expect(err.code).toBe("invalid_argument");
        const shown = [err.message, err.stack ?? "", inspect(err, { depth: 6 }), JSON.stringify(err), String(err)];
        for (const text of shown) {
          expect(text).not.toContain(MARK);
          expect(text).not.toContain("�");
          expect(text).not.toMatch(/[\ud800-\udfff]/);
        }
      }
    });
  }
});

describe("well-formed text still works", () => {
  it("accepts astral characters, and the U+FFFD character itself, unchanged", () => {
    for (const text of ["plain", "emoji \u{1F600} pair", "replacement � char", "\u{10FFFF}"]) {
      expect(ring.decryptText(ring.encryptText(text, [text], [text]), [text], [text]).toString("utf8")).toBe(text);
      expect(ring.decryptJson(ring.encryptJson({ [text]: [text] }, text), text)).toEqual({ [text]: [text] });
    }
  });

  it("keeps U+FFFD apart from a lone surrogate in AAD", () => {
    const sealed = ring.encryptText("x", ["�"]);
    expect(ring.decryptText(sealed, ["�"]).toString()).toBe("x");
    expect(() => ring.decryptText(sealed, ["\ud800"])).toThrow(XWingHPKEError);
  });

  it("leaves a value that is not a string to the caller's own type check", () => {
    expect(() => ring.encryptJson(undefined)).toThrow(XWingHPKEError);
    expectCode(() => Keyring.fromText(5 as never), "invalid_argument");
  });
});

// One JSON profile (Contract 02): depth 512, duplicate names last-wins, no echo
describe("JSON profile", () => {
  const nest = (depth: number, leaf: unknown = "SECRETMARK"): unknown => {
    let value: unknown = leaf;
    for (let i = 0; i < depth; i++) value = [value];
    return value;
  };
  const nestedObjects = (depth: number): string => `${'{"a":'.repeat(depth)}1${"}".repeat(depth)}`;

  it("round-trips depth 512, as arrays and as objects", () => {
    expect(ring.decryptJson(ring.encryptJson(nest(512)))).toEqual(nest(512));
    const text = ring.encryptText(nestedObjects(512));
    expect(JSON.stringify(ring.decryptJson(text))).toBe(nestedObjects(512));
  });

  it("refuses depth 513 on write with invalid_argument, without echoing the value", () => {
    for (const value of [nest(513), JSON.parse(nestedObjects(513)), nest(200_000)]) {
      let caught: unknown;
      try {
        ring.encryptJson(value);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(XWingHPKEError);
      expect((caught as XWingHPKEError).code).toBe("invalid_argument");
      expect(String((caught as Error).message) + inspect(caught)).not.toContain("SECRETMARK");
    }
  });

  it("names the depth only when the depth check caught it", () => {
    expect(() => ring.encryptJson(nest(513))).toThrow("nested too deeply");
    expect(() => ring.encryptJson(nest(200_000))).toThrow("cannot be serialised");
  });

  it("refuses depth 513 on read with invalid_format, even for a hostile document", () => {
    for (const doc of [`${"[".repeat(513)}"SECRETMARK"${"]".repeat(513)}`, nestedObjects(513), "[".repeat(5_000_000)]) {
      const text = ring.encryptText(doc);
      let caught: unknown;
      try {
        ring.decryptJson(text);
      } catch (err) {
        caught = err;
      }
      expect(caught).toBeInstanceOf(XWingHPKEError);
      expect((caught as XWingHPKEError).code).toBe("invalid_format");
      expect(String((caught as Error).message) + inspect(caught)).not.toContain("SECRETMARK");
    }
  });

  it("does not count brackets inside strings, and handles escapes", () => {
    const value = { s: `${"[".repeat(600)}\\"${"{".repeat(600)}`, list: ["]]]]", "}"] };
    expect(ring.decryptJson(ring.encryptJson(value))).toEqual(value);
  });

  it("accepts duplicate member names, the last one wins", () => {
    expect(ring.decryptJson(ring.encryptText('{"k":"first","k":"last"}'))).toEqual({ k: "last" });
  });

  it("applies to the database JSON column", () => {
    const codec = columnCodec("json", { keyring: ring, aad: ["t", "c"] });
    expectCode(() => codec.encode(nest(513)), "invalid_argument");
    expect(codec.decode(codec.encode(nest(512) as never))).toEqual(nest(512));
  });
});
