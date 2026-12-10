import { describe, expect, it, vi } from "vitest";
import type { XWingHPKEOptions } from "../ts/src/guard.js";
import { Keyring, nowUnix, SecretKey, sealRequest, XWingHPKEError } from "../ts/src/index.js";
import { constants } from "../ts/src/internal.js";
import { CapturingLogger, type Mount, type Wire } from "./http-suite.js";
import { abortMidBody, chunkedHttp, rawHttp } from "./raw.js";

export type Send = (w: Wire) => Promise<{ status: number; headers: Record<string, string>; body: Buffer }>;
export type DefaultLogged = (keyring: Keyring) => Promise<{ send: Send; messages(): string[]; done(): void }>;

/** The default logger of the Express and fetch adapters is `console`. */
export function consoleLogged(mount: Mount): DefaultLogged {
  return async (keyring) => {
    const spy = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    return {
      send: await mount({ keyring }),
      messages: () => spy.mock.calls.map((c) => String(c[0])),
      done: () => spy.mockRestore(),
    };
  };
}

export type Live = (options: XWingHPKEOptions) => Promise<{ port: number; close(): Promise<void> }>;

/**
 * Rules from "Rules from the Stage 2 reviews" (Contract 02), run against every adapter. The
 * application behind `mount` and `live` provides these routes:
 *   GET /health, /healthcare, /hello?x=, /public/ping, /validators, /status?code=, /sendfile?h=,
 *   /badtype, /encoded, /seen; POST /public/echo, /item.
 */
export function httpRules(
  name: string,
  mount: Mount,
  live: Live,
  /** Mounts the adapter with no logger option and reports what it logged (Fastify: `app.log`; others: `console`). */
  defaultLogged: DefaultLogged = consoleLogged(mount),
): void {
  describe(`${name}: security rules`, () => {
    const sk = SecretKey.generate();
    const ring = new Keyring([sk]);
    const opts = (extra: Partial<XWingHPKEOptions> = {}): XWingHPKEOptions => ({
      keyring: ring,
      logger: new CapturingLogger(),
      ...extra,
    });

    async function call(
      send: (w: Wire) => Promise<{ status: number; headers: Record<string, string>; body: Buffer }>,
      method: string,
      target: string,
      extra: { body?: string; contentType?: string; headers?: Record<string, string> } = {},
    ) {
      const sealed = sealRequest(sk.publicKey, method, target, extra.body ?? "", extra.contentType);
      const answer = await send({
        method,
        target,
        headers: { ...sealed.headers, ...extra.headers },
        body: sealed.body.length ? sealed.body : undefined,
      });
      return { sealed, answer, plain: () => sealed.openResponse(answer.status, answer.body) };
    }

    // every header the core says to strip (A10); the apps set all of them on these routes
    const STRIPPED = constants.strippedResponseHeaders;
    // the request headers an attacker adds; PQE-Request itself is the envelope and is sent for real
    const OVERRIDES = constants.strippedRequestHeaders.filter((h) => h !== "pqe-request");
    // the server itself sets these two on a sealed body
    const SET_BY_SERVER = new Set(["content-length", "transfer-encoding"]);

    // kills: TTL 2*window+1 changed, `now` not the server time
    it("passes the core's TTL (2*window+1) and the server time to the replay store", async () => {
      for (const [window, ttl] of [
        [7, 15],
        [0, 1],
      ] as const) {
        const calls: { id: Buffer; ttl: number; now: number }[] = [];
        const send = await mount(
          opts({
            windowSeconds: window,
            replayStore: {
              checkAndStore(id, t, now) {
                calls.push({ id, ttl: t, now });
                return true;
              },
            },
          }),
        );
        expect((await call(send, "GET", "/hello?x=1")).answer.status).toBe(200);
        expect(calls).toHaveLength(1);
        expect(calls[0]?.ttl).toBe(ttl);
        expect(Math.abs((calls[0]?.now ?? 0) - nowUnix())).toBeLessThanOrEqual(2);
        expect(calls[0]?.id).toHaveLength(16);
      }
    });

    // kills: stripping lists emptied or incomplete, no-store missing, content-length not the ciphertext's
    it("strips validators from a wrapped response and sets no-store", async () => {
      const send = await mount(opts());
      const { answer, plain } = await call(send, "GET", "/validators");
      expect(answer.status).toBe(200);
      expect(answer.headers["content-type"]).toBe("application/vnd.xwing-hpke");
      for (const h of STRIPPED) if (!SET_BY_SERVER.has(h)) expect(answer.headers[h], h).toBeUndefined();
      expect(answer.headers["cache-control"]).toBe("no-store");
      expect(Number(answer.headers["content-length"])).toBe(answer.body.length);
      expect(answer.headers["x-keep"]).toBe("1");
      expect(plain().body.toString()).toBe("validated");
    });

    // kills: validators kept on HEAD/204/205/304, no-store missing there, 205 wrapped
    it("strips validators from unwrapped responses (HEAD, 204, 205, 304) and sets no-store", async () => {
      const send = await mount(opts());
      const cases: [string, string, number][] = [
        ["HEAD", "/validators", 200],
        ["GET", "/status?code=204", 204],
        ["GET", "/status?code=205", 205],
        ["GET", "/status?code=304", 304],
      ];
      for (const [method, target, status] of cases) {
        const { answer } = await call(send, method, target);
        expect(answer.status, target).toBe(status);
        expect(answer.headers["content-type"] ?? "").not.toBe("application/vnd.xwing-hpke");
        expect(answer.body).toHaveLength(0);
        for (const h of STRIPPED) expect(answer.headers[h], `${method} ${target} ${h}`).toBeUndefined();
        expect(answer.headers["cache-control"], target).toBe("no-store");
      }
    });

    // kills: request header list incomplete (method override, accept-encoding, range, rewrite)
    it("removes override, content-negotiation, range and rewrite headers from encrypted requests", async () => {
      const send = await mount(opts());
      const attacker = Object.fromEntries(OVERRIDES.map((h) => [h, "bytes=0-1"]));
      const { plain } = await call(send, "GET", "/seen", { headers: attacker });
      const seen = JSON.parse(plain().body.toString()) as Record<string, string | null>;
      for (const h of constants.strippedRequestHeaders) expect(seen[h], h).toBeNull();
      expect(seen["pqe-request"]).toBeNull();
    });

    // kills: exempt check before classification
    it("decrypts an encrypted request to an exempt path and encrypts the response", async () => {
      const send = await mount(opts({ exemptPaths: ["/public"] }));
      const { answer, plain } = await call(send, "POST", "/public/echo", { body: "hello", contentType: "text/plain" });
      expect(answer.headers["content-type"]).toBe("application/vnd.xwing-hpke");
      expect(plain().body.toString()).toBe("got:hello");
    });

    // kills: startsWith / includes matching of exempt paths
    it("exempts only on segment boundaries", async () => {
      const send = await mount(opts({ exemptPaths: ["/health", "/public/"] }));
      for (const target of ["/health", "/health/x", "/public", "/public/ping"]) {
        expect((await send({ method: "GET", target, headers: {} })).status, target).not.toBe(400);
      }
      for (const target of ["/healthcare", "/x/health", "/publicity/admin"]) {
        const answer = await send({ method: "GET", target, headers: {} });
        expect(answer.status, target).toBe(400);
        expect(answer.body.toString()).toBe("invalid encrypted request");
      }
    });

    // kills: raw prefix matching, dot-segments, encoded slashes, '#' (Contract 01 A9)
    it("never exempts dot-segments, encoded separators or fragments (raw targets)", async () => {
      const server = await live(opts({ exemptPaths: ["/health", "/public"] }));
      try {
        const never = [
          "/healthcare",
          "/healthz-evil",
          "/publicity/admin",
          "/public/../secret.json",
          "/public/%2e%2e/secret.json",
          "/public/%2E%2E/secret.json",
          "/public%2f..%2fsecret.json",
          "/public%5c..%5csecret.json",
          "/public\\..\\secret.json",
          "/public/./..",
          "/public/..#",
          "/public/../#x",
          "/public/ping#x",
          "/public#x",
        ];
        for (const target of never) {
          const answer = await rawHttp(server.port, "GET", target);
          expect(answer.status, target).toBe(400);
          // a server that cannot even parse the target (a backslash under node-server) answers 400 itself
          if (answer.body.length > 0 || !target.includes("\\")) {
            expect(answer.body.toString(), target).toBe("invalid encrypted request");
          }
        }
        const ok = await rawHttp(server.port, "GET", "/public/ping");
        expect(ok.status).toBe(200);
        expect(ok.body.toString()).toBe("pong");
      } finally {
        await server.close();
      }
    });

    // kills: target bound as normalised/rewritten URL (Express originalUrl, Fastify originalUrl, Hono raw URL)
    it("binds the raw request target the client sent", async () => {
      const server = await live(opts());
      try {
        for (const target of ["/a/./b?q=1", "/a/../b", "/a?", '/a?q="x"']) {
          const sealed = sealRequest(sk.publicKey, "GET", target);
          const answer = await rawHttp(server.port, "GET", target, sealed.headers);
          expect(answer.headers["content-type"], target).toBe("application/vnd.xwing-hpke");
          expect(answer.status).toBe(404);
          expect(sealed.openResponse(answer.status, answer.body).body.length).toBeGreaterThan(0);
        }
      } finally {
        await server.close();
      }
    });

    // kills: replay store errors treated as "not a replay" or as 400
    it("fails closed when the replay store breaks", async () => {
      const cases: [string, () => unknown, number][] = [
        ["Error", () => Promise.reject(new Error("redis down")), 503],
        ["XWingHPKEError", () => Promise.reject(new XWingHPKEError("invalid_format")), 503],
        ["non-error", () => Promise.reject("boom"), 503],
        // strict results: only a real boolean is an answer
        ["undefined", () => undefined, 503],
        ["zero", () => 0, 503],
        ["null", () => null, 503],
        ["string", () => "true", 503],
        ["promise of 1", () => Promise.resolve(1), 503],
        ["rng_failure", () => Promise.reject(new XWingHPKEError("rng_failure")), 500],
        [
          "sync throw",
          () => {
            throw new TypeError("bad");
          },
          503,
        ],
      ];
      for (const [label, behave, status] of cases) {
        const logger = new CapturingLogger();
        const send = await mount(opts({ logger, replayStore: { checkAndStore: behave as never } }));
        const { answer } = await call(send, "GET", "/hello?x=1");
        expect(answer.status, label).toBe(status);
        expect(answer.body.toString(), label).toBe(
          status === 503 ? "service unavailable" : "invalid encrypted request",
        );
        expect(answer.headers["cache-control"], label).toBe("no-store");
        expect(logger.messages.join(), label).toContain("replay store failed");
      }
      // a real `false` is a replay: 400
      const logger = new CapturingLogger();
      const send = await mount(opts({ logger, replayStore: { checkAndStore: () => false } }));
      expect((await call(send, "GET", "/hello?x=1")).answer.status).toBe(400);
      expect(logger.messages.join()).toContain("replay_detected");
    });

    // kills: sendfile headers passed through
    it("answers 500 when the application sets a sendfile header", async () => {
      for (const header of constants.sendfileHeaders) {
        const logger = new CapturingLogger();
        const send = await mount(opts({ logger }));
        const { answer } = await call(send, "GET", `/sendfile?h=${header}`);
        expect(answer.status, header).toBe(500);
        expect(answer.body.toString()).toBe("invalid encrypted request");
        expect(answer.headers[header], header).toBeUndefined();
        expect(answer.headers["content-type"]).not.toBe("application/vnd.xwing-hpke");
        expect(answer.headers["cache-control"], header).toBe("no-store");
        expect(logger.messages.join()).toContain("sendfile_header");
      }
    });

    // kills: a sealing failure that crashes, leaks plaintext or leaves the framework patched
    it("answers a plaintext 500 when the response cannot be sealed, and keeps serving", async () => {
      const logger = new CapturingLogger();
      const send = await mount(opts({ logger }));
      const first = await call(send, "GET", "/badtype");
      expect(first.answer.status).toBe(500);
      expect(first.answer.body.toString()).toBe("invalid encrypted request");
      expect(first.answer.headers["content-type"]).not.toBe("application/vnd.xwing-hpke");
      expect(first.answer.headers["cache-control"]).toBe("no-store");
      expect(logger.messages.join()).toContain("response not sent: invalid_argument");
      const second = await call(send, "GET", "/hello?x=2");
      expect(second.plain().body.toString()).toBe("hello 2");
    });

    it("refuses to seal a response that is still compressed", async () => {
      const logger = new CapturingLogger();
      const send = await mount(opts({ logger }));
      const { answer } = await call(send, "GET", "/encoded");
      expect(answer.status).toBe(500);
      expect(answer.body.toString()).toBe("invalid encrypted request");
      expect(answer.headers["content-encoding"]).toBeUndefined();
      expect(answer.headers["cache-control"]).toBe("no-store");
      expect(logger.messages.join()).toContain("content_encoding");
    });

    // kills: empty PQE-Request treated as encrypted
    it("treats an empty PQE-Request header as plaintext", async () => {
      const lax = await mount(opts({ requireEncryption: false }));
      const ok = await lax({ method: "GET", target: "/hello?x=9", headers: { "PQE-Request": "" } });
      expect(ok.body.toString()).toBe("hello 9");
      const strict = await mount(opts());
      const bad = await strict({ method: "GET", target: "/hello?x=9", headers: { "PQE-Request": "" } });
      expect(bad.status).toBe(400);
      expect(bad.body.toString()).toBe("invalid encrypted request");
    });

    // kills: well-known path special outside servePublicKeys; wrong bytes; wrong 405/HEAD handling
    it("treats the well-known path as ordinary unless serving keys, and serves the exact document", async () => {
      const off = await mount(opts());
      const post = await off({ method: "POST", target: constants.wellKnownPath, headers: {}, body: Buffer.from("x") });
      expect(post.status).toBe(400);
      const on = await mount(opts({ servePublicKeys: true }));
      const get = await on({ method: "GET", target: constants.wellKnownPath, headers: {} });
      expect(get.body.toString()).toBe(
        `{"keys":[{"id":"${sk.id}","public_key":"${sk.publicKey.toText()}"}],"primary":"${sk.id}"}`,
      );
      const head = await on({ method: "HEAD", target: constants.wellKnownPath, headers: {} });
      expect(head.status).toBe(200);
      expect(head.body).toHaveLength(0);
      const other = await on({ method: "POST", target: constants.wellKnownPath, headers: {}, body: Buffer.from("x") });
      expect(other.status).toBe(405);
      expect(other.headers.allow).toBe("GET, HEAD");
    });

    // kills: options checked per request instead of at construction
    it("validates every option at construction", async () => {
      const bad: Record<string, unknown> = {
        keyring: "pqe1sk:x",
        exemptPaths: "/public",
        replayStore: {},
        logger: {},
        maxBodyBytes: 0,
        maxResponseBytes: 0,
        windowSeconds: 1.5,
        requireEncryption: "no",
        servePublicKeys: "yes",
        bindTarget: 1,
      };
      for (const [key, value] of Object.entries(bad)) {
        await expect(mount(opts({ [key]: value }) as never), key).rejects.toThrow(TypeError);
      }
      await expect(mount(opts({ exemptPaths: ["public"] })), "relative exempt entry").rejects.toThrow(TypeError);
      // entries the core's matcher can never match are a misconfiguration (N2-11)
      for (const entry of ["/a//b", "/a/../b", "/x?y", "/p%2fq", "/x#y", "/a/./b", "/a\\b"]) {
        await expect(mount(opts({ exemptPaths: [entry] })), entry).rejects.toThrow(TypeError);
      }
      for (const entry of ["/", "/public/", "/a/b", "/a-b_c.d"]) {
        await expect(mount(opts({ exemptPaths: [entry] })), entry).resolves.toBeTypeOf("function");
      }
      await expect(mount(null as never)).rejects.toThrow(TypeError);
    });

    it("logs to the host's logger when none is given", async () => {
      const { send, messages, done } = await defaultLogged(ring);
      try {
        expect((await send({ method: "GET", target: "/hello", headers: {} })).status).toBe(400);
        expect(messages().join()).toContain("rejected plaintext request");
      } finally {
        done();
      }
    });

    it("survives a logger that throws", async () => {
      const send = await mount(
        opts({
          logger: {
            warn() {
              throw new Error("log sink down");
            },
          },
        }),
      );
      expect((await send({ method: "GET", target: "/hello", headers: {} })).status).toBe(400);
    });

    it("logs a client that aborts mid-body as a body read error and keeps serving", async () => {
      const logger = new CapturingLogger();
      const server = await live(opts({ logger }));
      try {
        const sealed = sealRequest(sk.publicKey, "POST", "/item", "{}", "application/json");
        await abortMidBody(server.port, "/item", sealed.headers);
        for (let i = 0; i < 40 && !logger.messages.join().includes("body_read_error"); i++) {
          await new Promise((r) => setTimeout(r, 50));
        }
        expect(logger.messages.join()).toContain("rejected encrypted request: body_read_error");
        expect(logger.messages.join()).not.toContain("store_error");
        const again = sealRequest(sk.publicKey, "GET", "/hello?x=5");
        const ok = await rawHttp(server.port, "GET", "/hello?x=5", again.headers);
        expect(again.openResponse(ok.status, ok.body).body.toString()).toBe("hello 5");
      } finally {
        await server.close();
      }
    });

    // N2-1: an upgrade would hand the connection to code that writes plaintext to the socket
    it("refuses an encrypted request that asks for an upgrade, before the app runs", async () => {
      const logger = new CapturingLogger();
      const send = await mount(opts({ logger }));
      const upgrades: Record<string, string>[] = [
        { Upgrade: "websocket", Connection: "Upgrade", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==" },
        { upgrade: "h2c" },
      ];
      for (const headers of upgrades) {
        const { answer } = await call(send, "GET", "/hello?x=up", { headers });
        expect(answer.status).toBe(500);
        expect(answer.body.toString()).toBe("invalid encrypted request");
        expect(answer.headers["content-type"]).not.toBe("application/vnd.xwing-hpke");
        expect(answer.headers["cache-control"]).toBe("no-store");
      }
      expect(logger.messages.join()).toContain("upgrade_refused");
      // an upgrade header on a plaintext request is not ours to refuse (and counts as plaintext: 400)
      const plain = await send({ method: "GET", target: "/hello?x=up", headers: { Upgrade: "websocket" } });
      expect(plain.status).toBe(400);
      expect(plain.body.toString()).toBe("invalid encrypted request");
    });

    // N2-8: bounded response buffering
    it("answers a plaintext 500 when the response is larger than maxResponseBytes", async () => {
      const logger = new CapturingLogger();
      const send = await mount(opts({ logger, maxResponseBytes: 1000 }));
      const ok = await call(send, "GET", "/big?n=1000");
      expect(ok.answer.status).toBe(200);
      expect(ok.plain().body).toHaveLength(1000);
      expect(logger.messages.join()).not.toContain("response_too_large");
      const big = await call(send, "GET", "/big?n=1001");
      expect(big.answer.status).toBe(500);
      expect(big.answer.body.toString()).toBe("invalid encrypted request");
      expect(big.answer.headers["content-type"]).not.toBe("application/vnd.xwing-hpke");
      expect(big.answer.headers["cache-control"]).toBe("no-store");
      expect(logger.messages.filter((m) => m.includes("response_too_large"))).toHaveLength(1);
      // many small chunks: refused as soon as the limit is crossed, and the server keeps serving
      const chunked = await call(send, "GET", "/big-chunks");
      expect(chunked.answer.status).toBe(500);
      expect(logger.messages.filter((m) => m.includes("response_too_large"))).toHaveLength(2);
      expect((await call(send, "GET", "/hello?x=after")).plain().body.toString()).toBe("hello after");
    });

    it("has a 16 MiB default for maxResponseBytes", async () => {
      const send = await mount(opts());
      const { answer, plain } = await call(send, "GET", "/big?n=2000000");
      expect(answer.status).toBe(200);
      expect(plain().body).toHaveLength(2_000_000);
    });

    // N2-5: a chunked upload has no Content-Length; the views must not show Transfer-Encoding either
    it("cleans Transfer-Encoding from rawHeaders of a chunked encrypted upload", async () => {
      const server = await live(opts());
      try {
        const sealed = sealRequest(sk.publicKey, "POST", "/raw-headers", '{"c":1}', "application/json");
        const answer = await chunkedHttp(server.port, "POST", "/raw-headers", sealed.headers, sealed.body);
        expect(answer.status).toBe(200);
        const seen = JSON.parse(sealed.openResponse(answer.status, answer.body).body.toString()) as {
          raw: string[];
          distinct: Record<string, string[]>;
        };
        const names = seen.raw.filter((_, i) => i % 2 === 0).map((n) => n.toLowerCase());
        expect(names).not.toContain("transfer-encoding");
        expect(Object.keys(seen.distinct)).not.toContain("transfer-encoding");
        expect(seen.distinct["content-length"]).toEqual([String(Buffer.byteLength('{"c":1}'))]);
      } finally {
        await server.close();
      }
    });

    // N2-5: every view of the request headers shows the decrypted request
    it("cleans rawHeaders and headersDistinct as well as headers", async () => {
      const server = await live(opts());
      try {
        const attacker = {
          ...Object.fromEntries(OVERRIDES.map((h) => [h, "bytes=0-1"])),
          // A13: conditional headers, and `_` spellings that a CGI-style server conflates with `-`
          "If-None-Match": '"abc"',
          "If-Modified-Since": "Wed, 21 Oct 2015 07:28:00 GMT",
          x_http_method_override: "DELETE",
          X_Original_Url: "/admin",
          "X-HTTP-Method_Override": "PUT",
        };
        for (const [method, body] of [
          ["GET", ""],
          ["POST", '{"inner":true}'],
        ] as const) {
          const sealed = sealRequest(sk.publicKey, method, "/raw-headers", body, "application/json");
          const answer = await rawHttp(
            server.port,
            method,
            "/raw-headers",
            { ...sealed.headers, ...attacker },
            sealed.body,
          );
          expect(answer.status, method).toBe(200);
          const seen = JSON.parse(sealed.openResponse(answer.status, answer.body).body.toString()) as {
            raw: string[];
            distinct: Record<string, string[]>;
            headers: Record<string, string>;
          };
          const dash = (n: string) => n.toLowerCase().replaceAll("_", "-");
          const names = seen.raw.filter((_, i) => i % 2 === 0).map(dash);
          const hidden = [...constants.strippedRequestHeaders, "pqe-request", "transfer-encoding"];
          for (const h of hidden) {
            expect(names, `${method} rawHeaders ${h}`).not.toContain(h);
            expect(Object.keys(seen.distinct).map(dash), `${method} headersDistinct ${h}`).not.toContain(h);
            expect(Object.keys(seen.headers).map(dash), `${method} headers ${h}`).not.toContain(h);
          }
          expect(names).toContain("host");
          // the inner Content-Type and Content-Length stand in for the envelope's
          const at = (name: string) => seen.raw[names.indexOf(name) * 2 + 1];
          expect(names.filter((n) => n === "content-length")).toHaveLength(1);
          expect(at("content-length")).toBe(String(Buffer.byteLength(body)));
          expect(seen.distinct["content-length"]).toEqual([String(Buffer.byteLength(body))]);
          if (method === "POST") expect(at("content-type")).toBe("application/json");
          expect(names.filter((n) => n === "content-type")).toHaveLength(method === "POST" ? 1 : 0);
          expect(names).toContain("host");
        }
      } finally {
        await server.close();
      }
    });
  });
}
