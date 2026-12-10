import { describe, expect, it } from "vitest";
import {
  isBodyless,
  Keyring,
  MemoryReplayStore,
  nowUnix,
  openRequest,
  SecretKey,
  sealRequest,
  XWingHPKEError,
} from "../ts/src/index.js";
import { expectCode, expectCodeAsync } from "./helpers.js";

const sk = SecretKey.generate();
const ring = new Keyring([sk]);

describe("client and server primitives", () => {
  it("round trips POST with response", async () => {
    const sealed = sealRequest(sk.publicKey, "post", "/a?b=1", '{"x":1}', "application/json");
    expect(sealed.headers).toEqual({ "Content-Type": "application/vnd.xwing-hpke" });
    const opened = await openRequest(ring, "POST", "/a?b=1", sealed.body, { replayStore: new MemoryReplayStore() });
    expect(opened.contentType).toBe("application/json");
    expect(opened.body.toString()).toBe('{"x":1}');
    expect(opened.requestId).toHaveLength(16);
    expect(Math.abs(opened.timestamp - nowUnix())).toBeLessThan(5);
    const response = opened.sealResponse(201, "text/plain", "ok");
    expect(sealed.openResponse(201, response)).toEqual({ contentType: "text/plain", body: Buffer.from("ok") });
    expectCode(() => opened.sealResponse(201, "text/plain", "again"), "invalid_argument");
    expectCode(() => sealed.openResponse(201, response), "invalid_argument");
  });

  it("uses the header form for bodyless methods and the default store", async () => {
    expect(isBodyless("get")).toBe(true);
    expect(isBodyless("POST")).toBe(false);
    const sealed = sealRequest(sk.publicKey, "GET", "/h");
    expect(sealed.body).toHaveLength(0);
    const header = sealed.headers["PQE-Request"] as string;
    const opened = await openRequest(ring, "GET", "/h", header);
    expect(opened.contentType).toBe("");
    await expectCodeAsync(() => openRequest(ring, "GET", "/h", header), "replay_detected");
    expect(() => sealRequest(sk.publicKey, "GET", "/h", "body")).toThrow(XWingHPKEError);
    await expectCodeAsync(() => openRequest(ring, "GET", "/h", "!!!"), "invalid_format");
  });

  it("enforces the window, target and method binding", async () => {
    const now = nowUnix();
    const sealed = sealRequest(sk.publicKey, "POST", "/t", "x", "text/plain", now - 1000);
    const store = new MemoryReplayStore();
    await expectCodeAsync(
      () => openRequest(ring, "POST", "/t", sealed.body, { replayStore: store }),
      "request_expired",
    );
    await expectCodeAsync(
      () =>
        openRequest(ring, "POST", "/t", sealed.body, { now: now - 1000, windowSeconds: 0, replayStore: store }).then(
          () => openRequest(ring, "POST", "/other", sealed.body, { now: now - 1000, replayStore: store }),
        ),
      "decryption_failed",
    );
  });

  it("supports asynchronous custom replay stores", async () => {
    const seen = new Set<string>();
    const store = {
      async checkAndStore(id: Buffer) {
        const k = id.toString("hex");
        const fresh = !seen.has(k);
        seen.add(k);
        return fresh;
      },
    };
    const sealed = sealRequest(sk.publicKey, "PUT", "/c", "x");
    await openRequest(ring, "PUT", "/c", sealed.body, { replayStore: store });
    await expectCodeAsync(() => openRequest(ring, "PUT", "/c", sealed.body, { replayStore: store }), "replay_detected");
  });

  it("validates arguments", async () => {
    expect(() => sealRequest({} as never, "GET", "/")).toThrow(TypeError);
    expect(() => sealRequest(sk.publicKey, "POST", "/", "x", "text/plain", -1)).toThrow(TypeError);
    expectCode(() => sealRequest(sk.publicKey, "POST", "/", "x", "bad\r\ntype"), "invalid_argument");
    await expect(openRequest({} as never, "GET", "/", "x")).rejects.toThrow(TypeError);
  });
});
