import net from "node:net";
import { describe, expect, it } from "vitest";
import native from "../native.cjs";
import * as drizzleAdapter from "../ts/src/drizzle.js";
import * as expressAdapter from "../ts/src/express.js";
import * as fastifyAdapter from "../ts/src/fastify.js";
import * as fetchAdapter from "../ts/src/fetch.js";
import { Guard } from "../ts/src/guard.js";
import { sealRequest } from "../ts/src/http.js";
import { DataKey, ERROR_CODES, inspect, Keyring, PublicKey, SecretKey } from "../ts/src/index.js";
import { constants } from "../ts/src/internal.js";
import { CLOSE_AFTER_REFUSAL_MS, guardResponse, guardSocket } from "../ts/src/raw.js";
import * as typeormAdapter from "../ts/src/typeorm.js";
import { expectCode, expectNativeCode } from "./helpers.js";

describe("core constants are read from the core, not copied (N21j)", () => {
  it("matches Contract 01 A7, A10 and the defaults", () => {
    expect(constants.mediaType).toBe("application/vnd.xwing-hpke");
    expect(constants.requestHeader).toBe("PQE-Request");
    expect(constants.rejectionBody).toBe("invalid encrypted request");
    expect(constants.wellKnownPath).toBe("/.well-known/xwing-hpke-keys");
    expect(constants.defaultWindowSecs).toBe(300);
    expect(constants.defaultMaxBodyBytes).toBe(16 * 1024 * 1024);
    expect(constants.strippedResponseHeaders).toContain("transfer-encoding");
    expect(constants.strippedRequestHeaders).toContain("x-http-method-override");
    expect(constants.sendfileHeaders).toContain("x-accel-redirect");
    expect(ERROR_CODES).toHaveLength(11);
    expect(ERROR_CODES).toEqual(constants.errorCodes);
  });
});

describe("core helpers through the glue (A4, A5, A9, A11, A12)", () => {
  const util = native.NativeUtil;
  it("wraps_response", () => {
    expect(util.wrapsResponse("GET", 200)).toBe(true);
    expect(util.wrapsResponse("POST", 500)).toBe(true);
    for (const status of [100, 101, 199, 204, 205, 304])
      expect(util.wrapsResponse("GET", status), String(status)).toBe(false);
    expect(util.wrapsResponse("HEAD", 200)).toBe(false);
    expectNativeCode(() => util.wrapsResponse("GET", 70_000), "invalid_argument");
  });
  it("is_media_type and is_encrypted_request", () => {
    expect(util.isMediaType("Application/VND.XWING-HPKE ; charset=x")).toBe(true);
    expect(util.isMediaType("application/vnd.xwing-hpke2")).toBe(false);
    expect(util.isMediaType("")).toBe(false);
    // A13: the core decides which request headers are stripped: case-insensitive, `_` equals `-`
    for (const name of ["If-None-Match", "if_modified_since", "X_HTTP_METHOD_OVERRIDE", "Range", "ACCEPT-ENCODING"]) {
      expect(util.isStrippedRequestHeader(name), name).toBe(true);
    }
    for (const name of ["content-type", "x-http-method-overrid", "x-http-method-override2", "etag", ""]) {
      expect(util.isStrippedRequestHeader(name), name).toBe(false);
    }
    expect(util.isEncryptedRequest("POST", "application/vnd.xwing-hpke", null)).toBe(true);
    expect(util.isEncryptedRequest("POST", "application/json", "x")).toBe(false);
    expect(util.isEncryptedRequest("GET", null, "x")).toBe(true);
    expect(util.isEncryptedRequest("GET", null, "")).toBe(false);
    expect(util.isEncryptedRequest("GET", "application/vnd.xwing-hpke", undefined)).toBe(false);
  });
  it("is_exempt_path", () => {
    expect(util.isExemptPath("/health", ["/health"])).toBe(true);
    expect(util.isExemptPath("/health/x", ["/health/"])).toBe(true);
    expect(util.isExemptPath("/healthcare", ["/health"])).toBe(false);
    expect(util.isExemptPath("/public/..", ["/public"])).toBe(false);
    expect(util.isExemptPath("/public/..#", ["/public"])).toBe(false);
    expect(util.isExemptPath("/public", [])).toBe(false);
  });
  it("replay_ttl_secs and http_status", () => {
    expect(util.replayTtlSecs(300)).toBe(601);
    expect(util.replayTtlSecs(0)).toBe(1);
    expectNativeCode(() => util.replayTtlSecs(-1), "invalid_argument");
    expect(util.httpStatus("replay_store_full")).toBe(503);
    expect(util.httpStatus("rng_failure")).toBe(500);
    for (const code of ERROR_CODES.filter((c) => c !== "replay_store_full" && c !== "rng_failure")) {
      expect(util.httpStatus(code), code).toBe(400);
    }
    expectNativeCode(() => util.httpStatus("store_error"), "invalid_argument");
  });
});

describe("keyring construction and open (N6, N20a)", () => {
  const [a, b] = [SecretKey.generate(), SecretKey.generate()];

  // N6: the order of text items must not matter, wrapped keys are processed last
  it("accepts a wrapped data key before its secret key in the constructor", () => {
    const dk = DataKey.generate();
    const ring = new Keyring([dk.wrapText(a.publicKey), a.toText()]);
    expect(ring.publicKeys.map((k) => k.id)).toEqual([a.id]);
    expect(Keyring.fromText(`${dk.wrapText(a.publicKey)} ${a.toText()}`).publicKeys).toHaveLength(1);
    const withKeys = new Keyring([b.publicKey, dk.wrapText(a.publicKey), a.toText()]);
    expect(withKeys.primaryPublicKey?.id).toBe(b.id);
    expect(inspect(withKeys.encrypt("x")).kind).toBe("F");
  });

  it("rejects items that are neither keys nor text", () => {
    expect(() => new Keyring([{} as never])).toThrow(/expected a key or key text/);
    expect(() => new Keyring([null as never])).toThrow(TypeError);
  });

  // N6: a public key must never become the encryption key through addWrappedDataKey
  it("addWrappedDataKey accepts only a wrapped data key and leaves the ring unchanged otherwise", () => {
    const ring = new Keyring();
    expectCode(() => ring.addWrappedDataKey(a.publicKey.toText()), "invalid_format");
    expectCode(() => ring.addWrappedDataKey(a.toText()), "invalid_format");
    expectCode(() => ring.addWrappedDataKey(`${a.publicKey.toText()} ${a.publicKey.toText()}`), "invalid_format");
    expectCode(() => ring.addWrappedDataKey(a.publicKey.toBytes()), "invalid_format");
    expect(ring.publicKeys).toHaveLength(0);
    expect(ring.primaryPublicKey).toBeUndefined();
    const dk = DataKey.generate();
    expectCode(() => ring.addWrappedDataKey(dk.wrapText(a.publicKey)), "unknown_key");
    ring.addSecretKey(a);
    ring.addWrappedDataKey(dk.wrapText(a.publicKey));
    ring.addWrappedDataKey(DataKey.generate().wrap(a.publicKey));
    expect(inspect(ring.encrypt("x")).kind).toBe("F");
  });

  // N6: addText is atomic
  it("addText is atomic", () => {
    const ring = new Keyring();
    expectCode(() => ring.addText(`${a.toText()} ${a.toText()}`), "invalid_argument");
    expect(ring.publicKeys).toHaveLength(0);
    expectCode(() => ring.addText(`${b.toText()} pqe1sk:AAAA`), "invalid_format");
    expect(ring.publicKeys).toHaveLength(0);
    ring.addText(a.toText());
    expectCode(
      () => ring.addText(`${b.toText()} ${DataKey.generate().wrapText(b.publicKey)} ${a.toText()}`),
      "invalid_argument",
    );
    expect(ring.publicKeys.map((k) => k.id)).toEqual([a.id]);
    ring.addText(b.toText());
    expect(ring.publicKeys).toHaveLength(2);
  });

  // N20a: Keyring.open is the counterpart of seal: kind M only
  it("open accepts kind M only", () => {
    const ring = new Keyring([a]);
    const dk = DataKey.generate();
    expectCode(() => new Keyring([a, dk]).open(new Keyring([a, dk]).encrypt("x")), "invalid_format");
    expect(ring.open(ring.seal("m", "a", "c"), "a", "c").toString()).toBe("m");
    expectCode(() => new Keyring([b]).open(ring.seal("m")), "unknown_key");
  });

  it("a text armor of the right prefix but wrong kind is invalid_format", () => {
    expectCode(() => PublicKey.fromText(a.toText()), "invalid_format");
    expectCode(() => SecretKey.fromText("pqe1sk:AAAA"), "invalid_format");
    expectCode(() => DataKey.unwrap("pqe1wk:AAAA", a), "invalid_format");
  });
});

// Contract 05: the API-surface test enumerates every exported name of every subpath
describe("subpath exports", () => {
  it("exports exactly the documented names", () => {
    expect(Object.keys(expressAdapter).sort()).toEqual(["xwingHPKE"]);
    expect(Object.keys(fastifyAdapter).sort()).toEqual(["default", "xwingHPKEPlugin"]);
    expect(Object.keys(fetchAdapter).sort()).toEqual(["createFetch", "withXWingHPKE"]);
    expect(Object.keys(typeormAdapter).sort()).toEqual(["encryptedTransformer"]);
    expect(Object.keys(drizzleAdapter).sort()).toEqual(["encryptedBytes", "encryptedJson", "encryptedText"]);
  });
  it("Keyring, keys and stores expose exactly the documented methods", () => {
    const methods = (proto: object): string[] =>
      Object.getOwnPropertyNames(proto)
        .filter((n) => n !== "constructor")
        .sort();
    expect(methods(Keyring.prototype)).toEqual(
      [
        "addDataKey",
        "addPublicKey",
        "addSecretKey",
        "addText",
        "addWrappedDataKey",
        "decrypt",
        "decryptJson",
        "decryptText",
        "encrypt",
        "encryptJson",
        "encryptText",
        "open",
        "primaryPublicKey",
        "publicKeys",
        "seal",
      ].sort(),
    );
    expect(Object.getOwnPropertyNames(Keyring).sort()).toEqual(["fromEnv", "fromText", "length", "name", "prototype"]);
    expect(methods(PublicKey.prototype)).toEqual(["id", "seal", "sealText", "toBytes", "toText"]);
    expect(methods(SecretKey.prototype)).toEqual(["id", "open", "openText", "publicKey", "toBytes", "toText"]);
    expect(methods(DataKey.prototype)).toEqual(["decrypt", "encrypt", "id", "wrap", "wrapText"]);
  });
});

// N2-8: the adapters stop buffering at the limit; the guard is the one place that decides
describe("response size limit in the guard", () => {
  it("refuses a body over maxResponseBytes, exactly at limit + 1, and defaults to 16 MiB", async () => {
    const sk = SecretKey.generate();
    const warnings: string[] = [];
    const guard = new Guard({
      keyring: new Keyring([sk]),
      maxResponseBytes: 10,
      logger: { warn: (m) => warnings.push(m) },
    });
    const open = async () => {
      const sealed = sealRequest(sk.publicKey, "GET", "/x");
      const outcome = await guard.handle(
        { method: "GET", target: "/x", header: (n) => sealed.headers[n] ?? sealed.headers[n.toUpperCase()] },
        async () => Buffer.alloc(0),
      );
      if (outcome.kind !== "opened") throw new Error(`unexpected ${outcome.kind}`);
      return outcome.opened;
    };
    const respond = (body: Buffer) => ({
      status: 200,
      contentType: "text/plain",
      header: () => undefined,
      body,
    });
    const opened = await open();
    expect(opened.maxResponseBytes).toBe(10);
    expect(opened.finish(respond(Buffer.alloc(10))).status).toBe(200);
    const refused = opened.finish(respond(Buffer.alloc(11)));
    expect(refused).toMatchObject({ status: 500, reset: true });
    expect(refused.body?.toString()).toBe(constants.rejectionBody);
    expect(warnings.join()).toContain("response not sent: response_too_large");
    const dflt = new Guard({ keyring: new Keyring([sk]) });
    const sealed = sealRequest(sk.publicKey, "GET", "/x");
    const outcome = await dflt.handle({ method: "GET", target: "/x", header: (n) => sealed.headers[n] }, async () =>
      Buffer.alloc(0),
    );
    expect(outcome.kind === "opened" && outcome.opened.maxResponseBytes).toBe(16 * 1024 * 1024);
  });
});

describe("upgrade refusal in the guard", () => {
  it("refuses on the framework's upgrade flag alone, and on the Upgrade header alone", async () => {
    const sk = SecretKey.generate();
    const warnings: string[] = [];
    const guard = new Guard({ keyring: new Keyring([sk]), logger: { warn: (m) => warnings.push(m) } });
    const outcomeFor = async (upgrade: boolean | undefined, header?: string) => {
      const sealed = sealRequest(sk.publicKey, "GET", "/x");
      return guard.handle(
        {
          method: "GET",
          target: "/x",
          upgrade,
          header: (n) => (n === "upgrade" ? header : (sealed.headers[n] ?? sealed.headers[n.toUpperCase()])),
        },
        async () => Buffer.alloc(0),
      );
    };
    for (const [flag, header] of [
      [true, undefined],
      [false, "websocket"],
      [undefined, "h2c"],
    ] as const) {
      const outcome = await outcomeFor(flag, header);
      expect(outcome.kind, `${flag} ${header}`).toBe("reply");
      expect(outcome.kind === "reply" && outcome.reply.status).toBe(500);
    }
    expect((await outcomeFor(false)).kind).toBe("opened");
    expect((await outcomeFor(undefined)).kind).toBe("opened");
    expect(warnings.filter((w) => w.includes("upgrade_refused"))).toHaveLength(3);
  });
});

// N3-1, N4-1: the guards sit on the real objects for the whole exchange
describe("guards on real objects", () => {
  it("guardSocket refuses data writes for every exchange, lets data-less end() through and opens inside allow()", () => {
    const calls: string[] = [];
    const own = function (this: unknown, ...a: unknown[]) {
      calls.push(`own.write:${String(a[0])}`);
      return true;
    };
    class Base {
      end(...a: unknown[]) {
        calls.push(`proto.end:${a.length}`);
      }
    }
    const socket = Object.assign(new Base(), { write: own });
    const refused: string[] = [];
    const allow = guardSocket(socket, () => refused.push("one"));
    const second = guardSocket(socket, () => refused.push("two"));
    expect(socket.write("secret")).toBe(false);
    expect(refused).toEqual(["one", "two"]);
    refused.length = 0;
    socket.end("secret");
    socket.end(undefined);
    socket.end(null);
    socket.end(() => undefined);
    socket.end();
    expect(refused).toHaveLength(2);
    expect(calls).toEqual(["proto.end:1", "proto.end:1", "proto.end:1", "proto.end:0"]);
    expect(allow(() => socket.write("sealed"))).toBe(true);
    expect(second(() => second(() => socket.write("nested")))).toBe(true);
    expect(calls.slice(-2)).toEqual(["own.write:sealed", "own.write:nested"]);
    expect(() =>
      allow(() => {
        throw new Error("boom");
      }),
    ).toThrow("boom");
    // the guard is never given back: a late write is still refused
    expect(socket.write("late")).toBe(false);
    expect(Object.hasOwn(socket, "end")).toBe(true);
  });

  it("guardSocket closes a refused socket that has no writableLength once the timer fires, and tolerates one with no destroy", async () => {
    const destroyed: string[] = [];
    const closable = { write: () => true, destroy: () => destroyed.push("destroy") };
    const bare = { write: () => true };
    guardSocket(closable, () => undefined);
    guardSocket(bare, () => undefined);
    expect(closable.write()).toBe(false);
    expect(bare.write()).toBe(false);
    expect(destroyed).toEqual([]);
    await new Promise((resolve) => setTimeout(resolve, CLOSE_AFTER_REFUSAL_MS * 2 + 100));
    expect(destroyed.length).toBeGreaterThanOrEqual(1);
    expect(bare.write()).toBe(false);
  });

  it("guardSocket waits for already allowed buffered data to drain before it closes a refused socket", async () => {
    const accepted: net.Socket[] = [];
    const server = net.createServer((peer) => {
      peer.pause();
      accepted.push(peer);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address() as net.AddressInfo;
    const client = net.connect(port, "127.0.0.1");
    try {
      await new Promise<void>((resolve) => client.once("connect", resolve));
      const closed = new Promise<void>((resolve) => client.once("close", () => resolve()));
      const allow = guardSocket(client, () => undefined);
      allow(() => client.write(Buffer.alloc(64 * 1024 * 1024)));
      expect(client.writableLength).toBeGreaterThan(0);
      expect(client.write("refused")).toBe(false);
      await new Promise((resolve) => setTimeout(resolve, CLOSE_AFTER_REFUSAL_MS * 3 + 100));
      expect(client.destroyed).toBe(false);
      expect(client.writableLength).toBeGreaterThan(0);
      for (const peer of accepted) peer.resume();
      await closed;
      expect(client.destroyed).toBe(true);
    } finally {
      client.destroy();
      for (const peer of accepted) peer.destroy();
      await new Promise((resolve) => server.close(resolve));
    }
  }, 30_000);

  it("guardSocket on no socket does nothing", () => {
    for (const none of [null, undefined, 5]) expect(guardSocket(none, () => undefined)(() => 7)).toBe(7);
  });

  it("guardResponse refuses everything but the armed sealed response", () => {
    const calls: string[] = [];
    const res = {
      end: (...a: unknown[]) => calls.push(`end:${a.map(String)}`),
      write: (c: unknown) => calls.push(`write:${String(c)}`),
      writeHead: (s: unknown, h?: unknown) => calls.push(`writeHead:${s}:${JSON.stringify(h)}`),
      flushHeaders: () => calls.push("flush"),
      writeEarlyHints: () => calls.push("hints"),
    };
    const refused: string[] = [];
    let open = 0;
    const allow: <T>(fn: () => T) => T = (fn) => {
      open++;
      try {
        return fn();
      } finally {
        open--;
      }
    };
    const guard = guardResponse(res, (reason) => refused.push(reason), allow);
    res.end();
    res.write("x");
    res.writeHead(200, {});
    res.flushHeaders();
    res.writeEarlyHints();
    expect(refused).toHaveLength(4);
    expect(calls).toEqual([]);
    guard.arm("nonce", Buffer.from("sealed"));
    // before the marked writeHead nothing passes, and a wrong or missing nonce does not open it
    res.write(Buffer.from("sealed"));
    res.writeHead(200, { "x-pqe-send": "other" });
    res.writeHead(200);
    res.writeHead(200, ["x-pqe-send", "nonce"] as never);
    res.flushHeaders();
    res.end();
    expect(refused).toHaveLength(10);
    res.writeHead(200, { "x-pqe-send": "nonce", a: "b" });
    expect(calls.at(-1)).toBe('writeHead:200:{"a":"b"}');
    // a second marked writeHead does not pass; a chunk that is not the next armed bytes does not pass
    res.writeHead(200, { "x-pqe-send": "nonce" });
    res.write("sealed");
    res.write(Buffer.from("other"));
    res.end("other");
    res.end(Buffer.from("zzzz"));
    expect(refused).toHaveLength(15);
    res.flushHeaders();
    res.write(Buffer.from("sea"));
    res.write(new Uint8Array(Buffer.from("l")));
    res.end(Buffer.from("ed"));
    expect(calls.slice(-4)).toEqual(["flush", "write:sea", "write:108", "end:ed"]);
    expect(open).toBe(0);
    res.end();
    res.end(() => undefined);
    expect(calls.at(-1)).toMatch(/^end:/);
    expect(refused).toHaveLength(15);
  });
});
