import { describe, expect, it } from "vitest";
import native from "../native.cjs";
import { SecretKey } from "../ts/src/index.js";
import { expectNativeCode as expectCode } from "./helpers.js";

// The TypeScript layer validates arguments first; these tests drive the Rust glue directly so
// that its own argument checks and error paths are exercised and measured.
describe("native glue", () => {
  const sk = SecretKey.generate();
  const pk = native.NativePublicKey.fromText(sk.publicKey.toText());

  it("rejects negative times and bad ids", () => {
    const store = new native.NativeMemoryReplayStore(4);
    expectCode(() => store.checkAndStore(Buffer.alloc(16), -1, 0), "invalid_argument");
    expectCode(() => store.checkAndStore(Buffer.alloc(16), 1, -1), "invalid_argument");
    expectCode(() => store.checkAndStore(Buffer.alloc(15), 1, 1), "invalid_argument");
    expect(() => native.NativeClientRequest.seal(pk, "POST", "/", "", Buffer.alloc(0), -1)).toThrow();
  });

  it("rejects out-of-range statuses and double use", () => {
    const client = native.NativeClientRequest.seal(pk, "POST", "/", "text/plain", Buffer.from("x"), 1_700_000_000);
    expect(() => client.openResponse(70_000, Buffer.alloc(0))).toThrow();
    const ring = new native.NativeKeyring();
    ring.addSecretKey(native.NativeSecretKey.fromText(sk.toText()));
    expect(() => native.NativeOpenedRequest.open(ring, "POST", "/", client.request, -1, 300)).toThrow();
    expect(() => native.NativeOpenedRequest.open(ring, "POST", "/", client.request, 1_700_000_000, -1)).toThrow();
    const opened = native.NativeOpenedRequest.open(ring, "POST", "/", client.request, 1_700_000_000, 300);
    expect(opened.timestamp).toBe(1_700_000_000);
    expect(() => opened.sealResponse(70_000, "text/plain", Buffer.alloc(0))).toThrow();
  });

  it("keyring glue reports core errors and leaves the ring unchanged", () => {
    const ring = new native.NativeKeyring();
    expectCode(() => ring.addWrappedText("nope"), "invalid_format");
    expectCode(() => ring.addWrappedText(pk.toText()), "invalid_format");
    expectCode(() => ring.addWrappedText(native.NativeDataKey.generate().wrapText(pk)), "unknown_key");
    expectCode(() => ring.open(Buffer.from("garbage"), Buffer.alloc(0), Buffer.alloc(0)), "invalid_format");
    expectCode(() => native.NativeUtil.inspect(Buffer.from("garbage")), "invalid_format");
    expectCode(() => native.NativeSecretKey.fromText("pqe1sk:AAAA"), "invalid_format");
    expectCode(
      () => native.NativeDataKey.unwrapText("pqe1wk:AAAA", native.NativeSecretKey.generate()),
      "invalid_format",
    );
    expect(JSON.parse(ring.publicKeysDocument())).toEqual({ keys: [], primary: null });
  });

  it("addText reports missing secret keys for wrapped data keys", () => {
    const ring = new native.NativeKeyring();
    const wrapped = native.NativeDataKey.generate().wrapText(pk);
    expectCode(() => ring.addText(wrapped), "unknown_key");
    expectCode(() => ring.addText("pqe1wk:AAAA"), "invalid_format");
    expectCode(() => ring.addText("pqe1pk:AAAA"), "invalid_format");
    ring.addText(pk.toText());
    expectCode(() => ring.addText(pk.toText()), "invalid_argument");
    expectCode(() => ring.addText("pqe1sk:AAAA"), "invalid_format");
    expect(native.NativeUtil.decodeHeader(native.NativeUtil.encodeHeader(Buffer.from("abc")))).toEqual(
      Buffer.from("abc"),
    );
    expect(native.NativeUtil.isBodyless("OPTIONS")).toBe(true);
  });
});

describe("native glue argument validation", () => {
  // The TypeScript layer always passes correctly typed arguments, so these calls reach the
  // generated argument-conversion error paths directly.
  type Callable = (...args: unknown[]) => unknown;
  const sk = native.NativeSecretKey.generate();
  const pk = sk.publicKey();
  const ring = new native.NativeKeyring();
  const bad: [string, Callable][] = [
    ["isBodyless", () => native.NativeUtil.isBodyless(undefined as never)],
    ["isStrippedRequestHeader", () => native.NativeUtil.isStrippedRequestHeader(undefined as never)],
    ["PublicKey.sealText", () => pk.sealText(undefined as never, Buffer.alloc(0), Buffer.alloc(0))],
    ["SecretKey.openText", () => sk.openText(undefined as never, Buffer.alloc(0), Buffer.alloc(0))],
    ["Keyring.fromItems", () => native.NativeKeyring.fromItems(undefined as never)],
    ["isExemptPath", () => native.NativeUtil.isExemptPath(undefined as never, [])],
    ["isExemptPath list", () => native.NativeUtil.isExemptPath("/", undefined as never)],
    ["wrapsResponse", () => native.NativeUtil.wrapsResponse(undefined as never, 200)],
    ["wrapsResponse status", () => native.NativeUtil.wrapsResponse("GET", undefined as never)],
    ["isMediaType", () => native.NativeUtil.isMediaType(undefined as never)],
    ["isEncryptedRequest", () => native.NativeUtil.isEncryptedRequest(undefined as never, null, null)],
    ["isEncryptedRequest type", () => native.NativeUtil.isEncryptedRequest("GET", 5 as never, null)],
    ["isEncryptedRequest header", () => native.NativeUtil.isEncryptedRequest("GET", null, 5 as never)],
    ["replayTtlSecs", () => native.NativeUtil.replayTtlSecs(undefined as never)],
    ["httpStatus", () => native.NativeUtil.httpStatus(undefined as never)],
    ["Keyring.addText", () => ring.addText(undefined as never)],
    ["Keyring.addWrappedText", () => ring.addWrappedText(undefined as never)],
    ["Keyring.open", () => ring.open(undefined as never, Buffer.alloc(0), Buffer.alloc(0))],
    ["encodeHeader", () => native.NativeUtil.encodeHeader(undefined as never)],
    ["decodeHeader", () => native.NativeUtil.decodeHeader(undefined as never)],
    ["inspect", () => native.NativeUtil.inspect(undefined as never)],
    ["encodeAad", () => native.NativeUtil.encodeAad(undefined as never)],
    ["PublicKey.fromText", () => native.NativePublicKey.fromText(undefined as never)],
    ["PublicKey.fromBytes", () => native.NativePublicKey.fromBytes(undefined as never)],
    ["SecretKey.fromText", () => native.NativeSecretKey.fromText(undefined as never)],
    ["SecretKey.fromBytes", () => native.NativeSecretKey.fromBytes(undefined as never)],
    ["DataKey.unwrap", () => native.NativeDataKey.unwrap(undefined as never, sk)],
    ["DataKey.unwrapText", () => native.NativeDataKey.unwrapText(undefined as never, sk)],
    ["Keyring.fromText", () => native.NativeKeyring.fromText(undefined as never)],
    ["Keyring.fromEnv", () => native.NativeKeyring.fromEnv(undefined as never)],
    ["ClientRequest.seal", () => native.NativeClientRequest.seal(undefined as never, "", "", "", Buffer.alloc(0), 0)],
    ["OpenedRequest.open", () => native.NativeOpenedRequest.open(undefined as never, "", "", Buffer.alloc(0), 0, 0)],
    ["DataKey.unwrap key", () => native.NativeDataKey.unwrap(Buffer.alloc(0), undefined as never)],
    ["DataKey.unwrapText key", () => native.NativeDataKey.unwrapText("", undefined as never)],
    [
      "ClientRequest.seal later",
      () => native.NativeClientRequest.seal(pk, undefined as never, "", "", Buffer.alloc(0), 0),
    ],
    [
      "OpenedRequest.open later",
      () => native.NativeOpenedRequest.open(ring, undefined as never, "", Buffer.alloc(0), 0, 0),
    ],
    ["ClientRequest.seal body", () => native.NativeClientRequest.seal(pk, "", "", "", undefined as never, 0)],
    [
      "ClientRequest.seal now",
      () => native.NativeClientRequest.seal(pk, "", "", "", Buffer.alloc(0), undefined as never),
    ],
    ["OpenedRequest.open request", () => native.NativeOpenedRequest.open(ring, "", "", undefined as never, 0, 0)],
    [
      "OpenedRequest.open now",
      () => native.NativeOpenedRequest.open(ring, "", "", Buffer.alloc(0), undefined as never, 0),
    ],
    [
      "OpenedRequest.open window",
      () => native.NativeOpenedRequest.open(ring, "", "", Buffer.alloc(0), 0, undefined as never),
    ],
    ["MemoryReplayStore", () => new native.NativeMemoryReplayStore(undefined as never)],
  ];
  for (const [name, call] of bad) {
    it(`${name} rejects bad arguments`, () => {
      expect(call).toThrow();
    });
  }
});
