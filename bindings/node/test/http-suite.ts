import { describe, expect, it } from "vitest";
import type { XWingHPKEOptions } from "../ts/src/guard.js";
import { Keyring, MemoryReplayStore, nowUnix, SecretKey, sealRequest, XWingHPKEError } from "../ts/src/index.js";

export interface Wire {
  method: string;
  target: string;
  headers: Record<string, string>;
  body?: Buffer | undefined;
}
export interface Answer {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}
/** Sends one wire request to an app mounted with the given options. */
export type Mount = (options: XWingHPKEOptions) => Promise<(wire: Wire) => Promise<Answer>>;

export class CapturingLogger {
  messages: string[] = [];
  warn(message: string): void {
    this.messages.push(message);
  }
}

/**
 * The common application every adapter test mounts:
 *  POST /echo        JSON in, JSON out with status 201 (reports what the app saw)
 *  GET  /hello       text
 *  GET  /public/ping exempt path
 *  GET  /nocontent   204
 */
export function httpSuite(name: string, mount: Mount): void {
  describe(`${name}: HTTP contract`, () => {
    const sk = SecretKey.generate();
    const ring = new Keyring([sk]);
    const base = (extra: Partial<XWingHPKEOptions> = {}): XWingHPKEOptions => ({
      keyring: ring,
      logger: new CapturingLogger(),
      ...extra,
    });

    async function call(
      send: (w: Wire) => Promise<Answer>,
      method: string,
      target: string,
      body?: string,
      contentType?: string,
      now?: number,
    ) {
      const sealed = sealRequest(sk.publicKey, method, target, body ?? "", contentType, now);
      const answer = await send({
        method,
        target,
        headers: sealed.headers,
        body: sealed.body.length ? sealed.body : undefined,
      });
      return { sealed, answer };
    }

    it("POST JSON succeeds and the response is encrypted", async () => {
      const send = await mount(base());
      const { sealed, answer } = await call(send, "POST", "/echo?a=1", '{"n":1}', "application/json");
      expect(answer.status).toBe(201);
      expect(answer.headers["content-type"]).toBe("application/vnd.xwing-hpke");
      expect(answer.body.toString()).not.toContain("echo");
      const plain = sealed.openResponse(answer.status, answer.body);
      expect(plain.contentType).toMatch(/^application\/json/);
      expect(JSON.parse(plain.body.toString())).toEqual({ body: { n: 1 }, contentType: "application/json" });
    });

    it("GET uses the header form", async () => {
      const send = await mount(base());
      const { sealed, answer } = await call(send, "GET", "/hello?x=2");
      expect(answer.status).toBe(200);
      expect(sealed.openResponse(answer.status, answer.body).body.toString()).toBe("hello 2");
    });

    it("tampered body is a plain 400 that never says why", async () => {
      const logger = new CapturingLogger();
      const send = await mount(base({ logger }));
      const sealed = sealRequest(sk.publicKey, "POST", "/echo", "{}", "application/json");
      const bad = Buffer.from(sealed.body);
      bad[bad.length - 1] = (bad[bad.length - 1] ?? 0) ^ 1;
      const answer = await send({ method: "POST", target: "/echo", headers: sealed.headers, body: bad });
      expect(answer.status).toBe(400);
      expect(answer.body.toString()).toBe("invalid encrypted request");
      expect(logger.messages.join()).toContain("decryption_failed");
    });

    it("garbled header is 400", async () => {
      const send = await mount(base());
      const answer = await send({ method: "GET", target: "/hello", headers: { "PQE-Request": "!!!" } });
      expect(answer.status).toBe(400);
    });

    it("replay is 400", async () => {
      const send = await mount(base());
      const sealed = sealRequest(sk.publicKey, "POST", "/echo", "{}", "application/json");
      const wire = { method: "POST", target: "/echo", headers: sealed.headers, body: sealed.body };
      expect((await send(wire)).status).toBe(201);
      const again = await send(wire);
      expect(again.status).toBe(400);
      expect(again.body.toString()).toBe("invalid encrypted request");
    });

    it("expired is 400", async () => {
      const send = await mount(base());
      const { answer } = await call(send, "GET", "/hello", undefined, undefined, nowUnix() - 1000);
      expect(answer.status).toBe(400);
    });

    it("plaintext is 400 when encryption is required, passes when it is not", async () => {
      const logger = new CapturingLogger();
      const strict = await mount(base({ logger }));
      const plain: Wire[] = [
        { method: "GET", target: "/hello", headers: {} },
        { method: "POST", target: "/echo", headers: {} },
        { method: "POST", target: "/echo", headers: { "content-type": "application/json" }, body: Buffer.from("{}") },
      ];
      for (const w of plain) {
        const answer = await strict(w);
        expect(answer.status).toBe(400);
        expect(answer.body.toString()).toBe("invalid encrypted request");
      }
      const lax = await mount(base({ requireEncryption: false }));
      expect((await lax({ method: "GET", target: "/hello?x=3", headers: {} })).body.toString()).toBe("hello 3");
      const post = await lax({
        method: "POST",
        target: "/echo",
        headers: { "content-type": "application/json" },
        body: Buffer.from('{"p":1}'),
      });
      expect(post.status).toBe(201);
      expect(JSON.parse(post.body.toString()).body).toEqual({ p: 1 });
    });

    it("exempt paths pass in plaintext", async () => {
      const send = await mount(base({ exemptPaths: ["/public"] }));
      const answer = await send({ method: "GET", target: "/public/ping", headers: {} });
      expect(answer).toMatchObject({ status: 200 });
      expect(answer.body.toString()).toBe("pong");
    });

    it("maxBodyBytes gives 413", async () => {
      const send = await mount(base({ maxBodyBytes: 3000 }));
      const { answer } = await call(
        send,
        "POST",
        "/echo",
        JSON.stringify({ big: "x".repeat(4000) }),
        "application/json",
      );
      expect(answer.status).toBe(413);
      const header = await send({ method: "GET", target: "/hello", headers: { "PQE-Request": "A".repeat(3001) } });
      expect(header.status).toBe(413);
    });

    it("serves public keys when asked, and treats the path as ordinary otherwise", async () => {
      const on = await mount(base({ servePublicKeys: true }));
      const answer = await on({ method: "GET", target: "/.well-known/xwing-hpke-keys", headers: {} });
      expect(answer.status).toBe(200);
      expect(answer.headers["content-type"]).toMatch(/^application\/json/);
      expect(JSON.parse(answer.body.toString())).toEqual({
        primary: sk.id,
        keys: [{ id: sk.id, public_key: sk.publicKey.toText() }],
      });
      const off = await mount(base());
      const plain = await off({ method: "GET", target: "/.well-known/xwing-hpke-keys", headers: {} });
      expect(plain.status).toBe(400);
    });

    it("bindTarget rejects a request replayed against another target", async () => {
      const send = await mount(base());
      const sealed = sealRequest(sk.publicKey, "POST", "/echo", "{}", "application/json");
      const wrong = await send({ method: "POST", target: "/echo?x=1", headers: sealed.headers, body: sealed.body });
      expect(wrong.status).toBe(400);
      const loose = await mount(base({ bindTarget: false }));
      const free = sealRequest(sk.publicKey, "POST", "", "{}", "application/json");
      const ok = await loose({ method: "POST", target: "/echo?x=1", headers: free.headers, body: free.body });
      expect(ok.status).toBe(201);
    });

    it("204 responses are not wrapped", async () => {
      const send = await mount(base());
      const { answer } = await call(send, "GET", "/nocontent");
      expect(answer.status).toBe(204);
      expect(answer.headers["content-type"]).not.toBe("application/vnd.xwing-hpke");
      expect(answer.body).toHaveLength(0);
    });

    it("a full replay store is 503 and a broken one fails closed", async () => {
      const full = await mount(base({ replayStore: new MemoryReplayStore(0) }));
      expect((await call(full, "GET", "/hello")).answer.status).toBe(503);
      const broken = await mount(
        base({
          replayStore: {
            checkAndStore() {
              throw new Error("redis down");
            },
          },
        }),
      );
      expect((await call(broken, "GET", "/hello")).answer.status).toBe(503);
      const noRandom = await mount(
        base({
          replayStore: {
            checkAndStore() {
              throw new XWingHPKEError("rng_failure");
            },
          },
        }),
      );
      expect((await call(noRandom, "GET", "/hello")).answer.status).toBe(500);
    });

    // Contract 02: middleware-generated replies are plaintext with no-store; 503 says
    // "service unavailable", every other status carries REJECTION_BODY
    it("generated replies carry the contract's bodies and no-store", async () => {
      const send = await mount(base({ servePublicKeys: true, maxBodyBytes: 3000 }));
      const sealed = sealRequest(
        sk.publicKey,
        "POST",
        "/echo",
        JSON.stringify({ big: "x".repeat(4000) }),
        "application/json",
      );
      const replies: [string, Answer, number][] = [
        ["plaintext", await send({ method: "GET", target: "/hello", headers: {} }), 400],
        ["too large", await send({ method: "POST", target: "/echo", headers: sealed.headers, body: sealed.body }), 413],
        [
          "keys 405",
          await send({ method: "POST", target: "/.well-known/xwing-hpke-keys", headers: {}, body: Buffer.from("x") }),
          405,
        ],
        ["garbled", await send({ method: "GET", target: "/hello", headers: { "PQE-Request": "!!!" } }), 400],
      ];
      for (const [label, answer, status] of replies) {
        expect(answer.status, label).toBe(status);
        expect(answer.body.toString(), label).toBe("invalid encrypted request");
        expect(answer.headers["cache-control"], label).toBe("no-store");
        expect(answer.headers["content-type"], label).toMatch(/^text\/plain/);
      }
      const full = await mount(base({ replayStore: new MemoryReplayStore(0) }));
      const busy = await call(full, "GET", "/hello");
      expect(busy.answer.status).toBe(503);
      expect(busy.answer.body.toString()).toBe("service unavailable");
      expect(busy.answer.headers["cache-control"]).toBe("no-store");
    });

    it("rejects bad options", async () => {
      await expect(mount({} as never)).rejects.toThrow(TypeError);
      await expect(mount(undefined as never)).rejects.toThrow(TypeError);
      await expect(mount(base({ windowSeconds: -1 }))).rejects.toThrow(TypeError);
    });
  });
}
