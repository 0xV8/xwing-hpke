import { describe, expect, it } from "vitest";
import { columnCodec } from "../ts/src/db.js";
import { DataKey, Keyring, SecretKey } from "../ts/src/index.js";
import { expectCode } from "./helpers.js";

describe("column codec", () => {
  const ring = new Keyring([SecretKey.generate()]);
  it("requires [table, column]", () => {
    for (const aad of [undefined, [], ["only"]]) {
      expectCode(() => columnCodec("text", { keyring: ring, aad: aad as never }), "invalid_argument");
    }
  });
  it("passes NULL through in every mode", () => {
    for (const mode of ["text", "binary", "json"] as const) {
      const c = columnCodec(mode, { keyring: ring, aad: ["t", "c"] });
      expect(c.encode(null)).toBeNull();
      expect(c.encode(undefined)).toBeUndefined();
      expect(c.decode(null)).toBeNull();
      expect(c.decode(undefined)).toBeUndefined();
    }
  });
  it("round trips text, binary and JSON", () => {
    const t = columnCodec("text", { keyring: ring, aad: ["t", "c"] });
    expect(t.decode(t.encode("héllo"))).toBe("héllo");
    const b = columnCodec("binary", { keyring: ring, aad: ["t", "c"] });
    expect(b.decode(new Uint8Array(b.encode(Buffer.from([1, 2, 3])) as Buffer))).toEqual(Buffer.from([1, 2, 3]));
    const j = columnCodec("json", { keyring: ring, aad: ["t", "c", "extra"] });
    expect(j.decode(j.encode({ a: [1] }))).toEqual({ a: [1] });
    expect(DataKey).toBeDefined();
  });
  // N18: values are never coerced
  it("rejects values of the wrong type instead of coercing them", () => {
    const t = columnCodec("text", { keyring: ring, aad: ["t", "c"] });
    for (const bad of [{ a: 1 }, Buffer.from("x"), 42, true]) {
      expectCode(() => t.encode(bad), "invalid_argument");
      expectCode(() => t.decode(bad), "invalid_argument");
    }
    const b = columnCodec("binary", { keyring: ring, aad: ["t", "c"] });
    for (const bad of ["text", { a: 1 }, 7]) {
      expectCode(() => b.encode(bad), "invalid_argument");
      expectCode(() => b.decode(bad), "invalid_argument");
    }
    const j = columnCodec("json", { keyring: ring, aad: ["t", "c"] });
    expectCode(() => j.decode({ a: 1 }), "invalid_argument");
    expectCode(() => j.decode(Buffer.from("pqe1m:x")), "invalid_argument");
  });
  it("errors never contain the value", () => {
    const t = columnCodec("text", { keyring: ring, aad: ["t", "c"] });
    expect(() => t.encode({ secret: "PLAINTEXT" })).toThrow(/expected a string/);
    try {
      t.encode({ secret: "PLAINTEXT" });
    } catch (err) {
      expect(String(err)).not.toContain("PLAINTEXT");
    }
  });
});
