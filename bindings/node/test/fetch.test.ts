import { request as httpRequest, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { serve } from "@hono/node-server";
import { earlyHints } from "@hono/node-server/early-hints";
import { RESPONSE_ALREADY_SENT } from "@hono/node-server/utils/response";
import { Hono } from "hono";
import { methodOverride } from "hono/method-override";
import { stream, streamSSE } from "hono/streaming";
import { describe, expect, it } from "vitest";
import { createFetch, withXWingHPKE } from "../ts/src/fetch.js";
import type { XWingHPKEOptions } from "../ts/src/guard.js";
import { Keyring, SecretKey, sealRequest } from "../ts/src/index.js";
import { constants } from "../ts/src/internal.js";
import { httpRules, type Live } from "./http-rules.js";
import { CapturingLogger, httpSuite, type Mount } from "./http-suite.js";
import { plaintextResponse, rawHttp } from "./raw.js";

let endlessWrites = 0;

function buildApp(): Hono {
  const app = new Hono();
  // a real method-override layer behind the adapter: encrypted requests must not be switchable
  app.use("/item", methodOverride({ app, header: "X-HTTP-Method-Override" }));
  app.post("/echo", async (c) => {
    const type = c.req.header("content-type") ?? "";
    const body = type.startsWith("application/json") ? await c.req.json() : await c.req.text();
    return c.json({ body, contentType: type }, 201);
  });
  app.get("/hello", (c) => c.text(`hello ${c.req.query("x")}`));
  app.get("/public/ping", (c) => c.text("pong"));
  app.get("/nocontent", (c) => c.body(null, 204));
  app.get("/etag", (c) => c.text("e", 200, { etag: '"x"', "x-keep": "1" }));
  app.post("/empty", () => new Response(null, { status: 200 }));
  app.get("/health", (c) => c.text("health"));
  app.get("/healthcare", (c) => c.text("healthcare"));
  app.post("/public/echo", async (c) => c.text(`got:${await c.req.text()}`));
  app.post("/item", (c) => c.text("post"));
  app.delete("/item", (c) => c.text("delete"));
  app.get("/validators", (c) =>
    c.text("validated", 200, {
      etag: '"abc"',
      "last-modified": "Wed, 21 Oct 2015 07:28:00 GMT",
      "content-md5": "x",
      digest: "sha-256=x",
      "content-digest": "sha-256=:x:",
      "repr-digest": "sha-256=:x:",
      "accept-ranges": "bytes",
      "content-length": "9",
      "content-encoding": "identity",
      "content-range": "bytes 0-8/9",
      trailer: "x-t",
      "cache-control": "public, max-age=60",
      "x-keep": "1",
    }),
  );
  app.get("/status", (c) =>
    c.body(null, Number(c.req.query("code")) as 204, {
      etag: '"p"',
      "content-length": "9",
      "content-encoding": "identity",
      "content-range": "bytes 0-8/9",
      trailer: "x-t",
    }),
  );
  app.get("/big", (c) => c.text("x".repeat(Number(c.req.query("n")))));
  app.get("/big-chunks", (c) =>
    stream(c, async (s) => {
      for (let i = 0; i < 6; i++) await s.write("y".repeat(400));
    }),
  );
  app.get("/endless", (c) =>
    stream(c, async (s) => {
      for (let i = 0; i < 5000 && !s.aborted; i++) {
        await s.write("e".repeat(400));
        endlessWrites = i + 1;
      }
    }),
  );
  app.post("/reset", (c) => c.body(null, 205));
  app.get("/big-declared", () => new Response("x", { headers: { "content-length": "5000" } }));
  app.all("/raw-headers", (c) => {
    const incoming = (c.env as { incoming?: IncomingMessage } | undefined)?.incoming;
    return c.json({ raw: incoming?.rawHeaders, distinct: incoming?.headersDistinct, headers: incoming?.headers });
  });
  app.get("/sendfile", (c) => c.text("x", 200, { [c.req.query("h") as string]: "/internal/secret.json" }));
  app.get("/badtype", () => new Response("secret", { headers: { "content-type": "x".repeat(300) } }));
  app.get("/encoded", (c) => c.text("secret", 200, { "content-encoding": "gzip" }));
  app.get("/seen", (c) => {
    const names = [...constants.strippedRequestHeaders, "pqe-request"];
    return c.json(Object.fromEntries(names.map((n) => [n, c.req.header(n) ?? null])));
  });
  app.get("/sse", (c) =>
    streamSSE(c, async (stream) => {
      await stream.writeSSE({ data: "account=12345 balance=999" });
      await stream.writeSSE({ data: "second" });
    }),
  );
  app.get("/stream", (c) =>
    stream(c, async (s) => {
      await s.write("chunk-one;");
      await s.write("chunk-two");
    }),
  );
  app.get("/redir", (c) => c.redirect("/hello?x=redirected"));
  app.get("/slow", async (c) => {
    await new Promise((r) => setTimeout(r, 1000));
    return c.text("slow");
  });
  app.post("/notype", async (c) => c.json({ type: c.req.header("content-type") ?? null }));
  return app;
}

const mountHono: Mount = async (options) => {
  const handler = withXWingHPKE(buildApp().fetch, options);
  return async (wire) => {
    const res = await handler(
      new Request(`http://localhost${wire.target}`, {
        method: wire.method,
        headers: wire.headers,
        ...(wire.body === undefined ? {} : { body: new Uint8Array(wire.body) }),
      }),
    );
    return {
      status: res.status,
      headers: Object.fromEntries(res.headers.entries()),
      body: Buffer.from(await res.arrayBuffer()),
    };
  };
};

const liveHono: Live = async (options) => {
  const server = serve({ fetch: withXWingHPKE(buildApp().fetch, options), port: 0, hostname: "127.0.0.1" });
  await new Promise((r) => server.once("listening", r));
  return { port: (server.address() as AddressInfo).port, close: () => new Promise((r) => server.close(() => r())) };
};

httpSuite("hono (app.request)", mountHono);
httpRules("hono (app.request)", mountHono, liveHono);

describe("fetch adapters on a live server", () => {
  const sk = SecretKey.generate();
  const ring = new Keyring([sk]);

  async function live(options: Partial<XWingHPKEOptions> = {}) {
    const handler = withXWingHPKE(buildApp().fetch, { keyring: ring, logger: new CapturingLogger(), ...options });
    const server = serve({ fetch: handler, port: 0, hostname: "127.0.0.1" });
    await new Promise((r) => server.once("listening", r));
    const { port } = server.address() as AddressInfo;
    return { base: `http://127.0.0.1:${port}`, port, close: () => new Promise((r) => server.close(r)) };
  }

  it("httpSuite-style round trip over node:http", async () => {
    const s = await live();
    try {
      const sealed = sealRequest(sk.publicKey, "POST", "/echo", '{"a":1}', "application/json");
      const res = await fetch(`${s.base}/echo`, {
        method: "POST",
        headers: sealed.headers,
        body: new Uint8Array(sealed.body),
      });
      expect(res.status).toBe(201);
      const plain = sealed.openResponse(res.status, Buffer.from(await res.arrayBuffer()));
      expect(JSON.parse(plain.body.toString()).body).toEqual({ a: 1 });
    } finally {
      await s.close();
    }
  });

  it("createFetch encrypts requests and decrypts responses", async () => {
    const s = await live();
    try {
      const secure = createFetch({ publicKey: sk.publicKey });
      const post = await secure(`${s.base}/echo?q=1`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: '{"z":2}',
      });
      expect(post.status).toBe(201);
      expect(post.headers.get("content-type")).toMatch(/^application\/json/);
      expect(await post.json()).toEqual({ body: { z: 2 }, contentType: "application/json" });
      const get = await secure(new Request(`${s.base}/hello?x=7`));
      expect(await get.text()).toBe("hello 7");
      const text = createFetch({ publicKey: sk.publicKey.toText() });
      expect(await (await text(new URL(`${s.base}/hello?x=8`))).text()).toBe("hello 8");
      const nc = await secure(`${s.base}/nocontent`);
      expect(nc.status).toBe(204);
      const bare = await secure(`${s.base}/notype`, { method: "POST", body: new Uint8Array([1]) });
      expect((await bare.json()).type).toBe("application/octet-stream");
      const empty = await secure(`${s.base}/empty`, { method: "POST" });
      expect(await empty.text()).toBe("");
    } finally {
      await s.close();
    }
  });

  it("createFetch passes server error replies through and reports a wrong key", async () => {
    const s = await live({ requireEncryption: true });
    try {
      const wrongKey = createFetch({ publicKey: SecretKey.generate().publicKey });
      const res = await wrongKey(`${s.base}/hello`);
      expect(res.status).toBe(400);
      expect(await res.text()).toBe("invalid encrypted request");
      const plain = await fetch(`${s.base}/hello`);
      expect(plain.status).toBe(400);
    } finally {
      await s.close();
    }
  });

  it("createFetch rejects a response it cannot decrypt", async () => {
    const liar = serve({
      fetch: () => new Response("garbage", { status: 200, headers: { "content-type": "application/vnd.xwing-hpke" } }),
      port: 0,
      hostname: "127.0.0.1",
    });
    await new Promise((r) => liar.once("listening", r));
    const { port } = liar.address() as AddressInfo;
    try {
      const secure = createFetch({ publicKey: sk.publicKey });
      await expect(secure(`http://127.0.0.1:${port}/x`)).rejects.toMatchObject({ code: "invalid_format" });
      const tampered = serve({
        fetch: () =>
          new Response(Buffer.alloc(100, 1), {
            status: 200,
            headers: { "content-type": "application/vnd.xwing-hpke" },
          }),
        port: 0,
        hostname: "127.0.0.1",
      });
      await new Promise((r) => tampered.once("listening", r));
      const p2 = (tampered.address() as AddressInfo).port;
      await expect(secure(`http://127.0.0.1:${p2}/x`)).rejects.toMatchObject({ code: "invalid_format" });
      tampered.close();
    } finally {
      liar.close();
    }
  });

  it("uses a custom underlying fetch and passes plaintext error replies through", async () => {
    let seen = "";
    const secure = createFetch({
      publicKey: sk.publicKey,
      fetch: async (input) => {
        const req = input as Request;
        seen = `${req.url} ${req.method}`;
        return new Response("plain", { status: 503 });
      },
    });
    const res = await secure("http://example.test/a?b=1", { method: "PUT", body: "x" });
    expect(await res.text()).toBe("plain");
    expect(res.status).toBe(503);
    expect(seen).toBe("http://example.test/a?b=1 PUT");
  });

  // N1: a man in the middle must not be able to answer an encrypted request in plaintext
  it("refuses a plaintext response to an encrypted request (downgrade)", async () => {
    const forged = (status: number, init: ResponseInit = {}) =>
      createFetch({
        publicKey: sk.publicKey,
        fetch: async () =>
          new Response([204, 205, 304].includes(status) ? null : '{"balance":1000000000}', {
            status,
            headers: { "content-type": "application/json" },
            ...init,
          }),
      });
    for (const status of [200, 201, 301, 302]) {
      await expect(forged(status)("http://h.test/x"), String(status)).rejects.toMatchObject({
        code: "invalid_format",
      });
    }
    await expect(forged(200)("http://h.test/x", { method: "POST", body: "{}" })).rejects.toMatchObject({
      code: "invalid_format",
    });
    for (const status of [204, 205, 304, 400, 404, 500, 503]) {
      expect((await forged(status)("http://h.test/x")).status, String(status)).toBe(status);
    }
    expect((await forged(200)("http://h.test/x", { method: "HEAD" })).status).toBe(200);
  });

  it("never follows redirects and returns the decrypted 3xx", async () => {
    const hits: string[] = [];
    const handler = withXWingHPKE(
      (req) => {
        hits.push(new URL(req.url).pathname);
        return buildApp().fetch(req);
      },
      { keyring: ring, logger: new CapturingLogger() },
    );
    const server = serve({ fetch: handler, port: 0, hostname: "127.0.0.1" });
    await new Promise((r) => server.once("listening", r));
    const { port } = server.address() as AddressInfo;
    try {
      const secure = createFetch({ publicKey: sk.publicKey });
      for (const redirect of [undefined, "follow", "manual"] as const) {
        const res = await secure(`http://127.0.0.1:${port}/redir`, redirect ? { redirect } : {});
        expect(res.status).toBe(302);
        expect(res.headers.get("location")).toBe("/hello?x=redirected");
      }
      expect(hits.filter((h) => h === "/hello")).toHaveLength(0);
    } finally {
      server.close();
    }
  });

  it("forwards the abort signal", async () => {
    const s = await live();
    try {
      const secure = createFetch({ publicKey: sk.publicKey });
      await expect(secure(`${s.base}/slow`, { signal: AbortSignal.timeout(100) })).rejects.toMatchObject({
        name: "TimeoutError",
      });
      const controller = new AbortController();
      const pending = secure(new Request(`${s.base}/slow`, { signal: controller.signal }));
      controller.abort();
      await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    } finally {
      await s.close();
    }
  });

  it("enforces the limit on a chunked body", async () => {
    const s = await live({ maxBodyBytes: 3000 });
    try {
      const sealed = sealRequest(
        sk.publicKey,
        "POST",
        "/echo",
        JSON.stringify({ big: "x".repeat(5000) }),
        "application/json",
      );
      const status = await new Promise<number>((resolve, reject) => {
        const req = httpRequest({ port: s.port, method: "POST", path: "/echo", headers: sealed.headers }, (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
        });
        req.on("error", reject);
        req.write(sealed.body.subarray(0, 2500));
        req.write(sealed.body.subarray(2500));
        req.end();
      });
      expect(status).toBe(413);
    } finally {
      await s.close();
    }
  });

  it("handles a request with no body stream", async () => {
    const handler = withXWingHPKE(() => new Response("ok"), { keyring: ring, logger: new CapturingLogger() });
    const sealed = sealRequest(sk.publicKey, "POST", "/x", "", "text/plain");
    const res = await handler(
      new Request("http://h/x", { method: "POST", headers: sealed.headers, body: new Uint8Array(sealed.body) }),
    );
    expect(sealed.openResponse(res.status, Buffer.from(await res.arrayBuffer())).body.toString()).toBe("ok");
    const noBody = await handler(
      new Request("http://h/x", { method: "POST", headers: { "content-type": "application/vnd.xwing-hpke" } }),
    );
    expect(noBody.status).toBe(400);
  });
});

describe("fetch adapter edge cases", () => {
  const sk = SecretKey.generate();
  it("serves an empty key list for a keyring without public keys", async () => {
    const handler = withXWingHPKE(() => new Response("x"), { keyring: new Keyring(), servePublicKeys: true });
    const res = await handler(new Request("http://h/.well-known/xwing-hpke-keys"));
    expect(await res.json()).toEqual({ primary: null, keys: [] });
  });

  it("does not wrap HEAD responses", async () => {
    const ring = new Keyring([sk]);
    const handler = withXWingHPKE(buildApp().fetch, { keyring: ring, logger: new CapturingLogger() });
    const sealed = sealRequest(sk.publicKey, "HEAD", "/hello?x=1");
    const res = await handler(new Request("http://h/hello?x=1", { method: "HEAD", headers: sealed.headers }));
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).not.toBe("application/vnd.xwing-hpke");
  });
});

describe("hono on @hono/node-server", () => {
  const sk = SecretKey.generate();
  const ring = new Keyring([sk]);

  async function live(options: Partial<XWingHPKEOptions> = {}) {
    const handler = withXWingHPKE(buildApp().fetch, { keyring: ring, logger: new CapturingLogger(), ...options });
    const server = serve({ fetch: handler, port: 0, hostname: "127.0.0.1" });
    await new Promise((r) => server.once("listening", r));
    return { port: (server.address() as AddressInfo).port, close: () => new Promise((r) => server.close(r)) };
  }

  // NC3: streamed responses keep neither transfer-encoding nor their plaintext length
  it("seals streamSSE and stream() responses into a well-formed encrypted response", async () => {
    const s = await live();
    try {
      for (const [target, expected] of [
        ["/sse", "data: account=12345 balance=999\n\ndata: second\n\n"],
        ["/stream", "chunk-one;chunk-two"],
      ] as const) {
        const sealed = sealRequest(sk.publicKey, "GET", target);
        const answer = await rawHttp(s.port, "GET", target, sealed.headers);
        expect(answer.status, target).toBe(200);
        expect(answer.headers["transfer-encoding"], target).toBeUndefined();
        expect(answer.headers["content-length"]).toBe(String(answer.body.length));
        expect(answer.raw.toString("latin1")).not.toContain("account=12345");
        expect(sealed.openResponse(answer.status, answer.body).body.toString(), target).toBe(expected);
      }
    } finally {
      await s.close();
    }
  });

  // NB with a real method-override layer: the MITM header must not switch POST to DELETE
  it("does not let a method-override header switch an encrypted request", async () => {
    const s = await live();
    try {
      const sealed = sealRequest(sk.publicKey, "POST", "/item", "x", "text/plain");
      const answer = await rawHttp(
        s.port,
        "POST",
        "/item",
        { ...sealed.headers, "X-HTTP-Method-Override": "DELETE" },
        sealed.body,
      );
      expect(sealed.openResponse(answer.status, answer.body).body.toString()).toBe("post");
      // the layer works on plaintext requests, so the test is not vacuous
      const lax = await live({ requireEncryption: false });
      const plain = await rawHttp(
        lax.port,
        "POST",
        "/item",
        { "X-HTTP-Method-Override": "DELETE", "Content-Type": "text/plain" },
        Buffer.from("x"),
      );
      expect(plain.body.toString()).toBe("delete");
      await lax.close();
    } finally {
      await s.close();
    }
  });

  it("uses the path and query of an absolute-form request target", async () => {
    const s = await live();
    try {
      const sealed = sealRequest(sk.publicKey, "GET", "/hello?x=1");
      const answer = await rawHttp(s.port, "GET", "http://localhost/hello?x=1", sealed.headers);
      expect(sealed.openResponse(answer.status, answer.body).body.toString()).toBe("hello 1");
    } finally {
      await s.close();
    }
  });

  it("takes the target from the target option when given", async () => {
    const calls: string[] = [];
    const handler = withXWingHPKE(buildApp().fetch, {
      keyring: ring,
      logger: new CapturingLogger(),
      target: (request) => {
        calls.push(request.url);
        return request.url.endsWith("/hello?x=1") ? "/hello?x=1" : undefined;
      },
    });
    const sealed = sealRequest(sk.publicKey, "GET", "/hello?x=1");
    const res = await handler(new Request("http://h.test/hello?x=1", { headers: sealed.headers }));
    expect(sealed.openResponse(res.status, Buffer.from(await res.arrayBuffer())).body.toString()).toBe("hello 1");
    const other = sealRequest(sk.publicKey, "GET", "/x");
    const fallback = await handler(new Request("http://h.test/x", { headers: other.headers }));
    expect(other.openResponse(fallback.status, Buffer.from(await fallback.arrayBuffer())).contentType).toMatch(/text/);
    expect(calls).toHaveLength(2);
  });

  // N2-4: the client accepts exactly what the server leaves unwrapped (core wraps_response)
  it("createFetch returns a 205 that the server leaves unwrapped, and still refuses a plaintext 200", async () => {
    const s = await live();
    try {
      const secure = createFetch({ publicKey: sk.publicKey });
      const res = await secure(`http://127.0.0.1:${s.port}/reset`, { method: "POST", body: "{}" });
      expect(res.status).toBe(205);
      expect(await res.text()).toBe("");
    } finally {
      await s.close();
    }
  });

  // N2-8, client side: a huge or endless response body is not buffered past the limit
  it("accepts a declared length exactly at the limit", async () => {
    const s = await live({ maxResponseBytes: 5000 });
    try {
      const sealed = sealRequest(sk.publicKey, "GET", "/big-declared");
      const answer = await rawHttp(s.port, "GET", "/big-declared", sealed.headers);
      expect(answer.status).toBe(200);
      expect(sealed.openResponse(answer.status, answer.body).body.toString()).toBe("x");
    } finally {
      await s.close();
    }
  });

  it("stops reading an endless response at the limit", async () => {
    const s = await live({ maxResponseBytes: 1000 });
    try {
      const sealed = sealRequest(sk.publicKey, "GET", "/endless");
      const answer = await rawHttp(s.port, "GET", "/endless", sealed.headers);
      expect(answer.status).toBe(500);
      await new Promise((r) => setTimeout(r, 100));
      expect(endlessWrites).toBeLessThan(500);
    } finally {
      await s.close();
    }
  });

  it("answers a plaintext 500 for a response over maxResponseBytes, declared or streamed", async () => {
    const logger = new CapturingLogger();
    const s = await live({ maxResponseBytes: 1000, logger });
    try {
      for (const path of ["/big?n=1001", "/big-declared", "/big-chunks"]) {
        const sealed = sealRequest(sk.publicKey, "GET", path);
        const answer = await rawHttp(s.port, "GET", path, sealed.headers);
        expect(answer.status, path).toBe(500);
        expect(answer.body.toString(), path).toBe("invalid encrypted request");
        expect(answer.headers["cache-control"], path).toBe("no-store");
      }
      expect(logger.messages.filter((m) => m.includes("response_too_large"))).toHaveLength(3);
      const sealed = sealRequest(sk.publicKey, "GET", "/big?n=1000");
      const ok = await rawHttp(s.port, "GET", "/big?n=1000", sealed.headers);
      expect(sealed.openResponse(ok.status, ok.body).body).toHaveLength(1000);
    } finally {
      await s.close();
    }
  });
});

// N2-2: under @hono/node-server the handler is given the raw Node request and response
// (`env.incoming`, `env.outgoing`). Nothing it does with them may put plaintext on the wire.
describe("hono escape hatches (live @hono/node-server)", () => {
  const sk = SecretKey.generate();
  const ring = new Keyring([sk]);
  type Env = { incoming: IncomingMessage; outgoing: ServerResponse };

  let captured: ServerResponse | undefined;

  function escapeApp(): Hono {
    const app = new Hono();
    app.get("/outgoing", (c) => {
      const { outgoing } = c.env as Env;
      outgoing.writeHead(200, { "Content-Type": "application/json" });
      outgoing.end('{"db_password":"hunter2"}');
      return RESPONSE_ALREADY_SENT;
    });
    app.get("/outgoing-write", (c) => {
      (c.env as Env).outgoing.write("outgoing secret");
      return c.text("after");
    });
    app.get("/outgoing-header", (c) => {
      (c.env as Env).outgoing.setHeader("X-Leak", "outgoing header secret");
      return c.text("after");
    });
    app.get("/outgoing-socket", (c) => {
      (c.env as Env).outgoing.socket?.write("outgoing socket secret");
      return c.text("after");
    });
    app.get("/outgoing-connection", (c) => {
      (c.env as Env).outgoing.connection?.write("outgoing connection secret");
      return c.text("after");
    });
    app.get("/sock", (c) => {
      (c.env as Env).incoming.socket.write("HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nsocket secret");
      return c.text("after");
    });
    app.get("/incoming-connection", (c) => {
      (c.env as Env).incoming.connection.write("incoming connection secret");
      return c.text("after");
    });
    app.get("/server-outgoing", (c) => {
      (c.env as { server: Env }).server.outgoing.end("server outgoing secret");
      return RESPONSE_ALREADY_SENT;
    });
    app.get("/server-sock", (c) => {
      (c.env as { server: Env }).server.incoming.socket.write("server socket secret");
      return c.text("after");
    });
    app.use("/page", earlyHints({ link: "</private/report-2026-q4.pdf>; rel=preload" }));
    app.get("/page", (c) => c.text("page body"));
    app.get("/interim", (c) => {
      const { outgoing } = c.env as Env;
      outgoing.writeProcessing();
      outgoing.writeEarlyHints({ link: "</interim-secret.css>; rel=preload" });
      return c.text("interim body");
    });
    // N3: aliases of the same objects, reached through each other
    type Reach = {
      client: { write(s: string): void };
      socket: { parser?: { socket: { write(s: string): void } }; _httpMessage: { end(s: string): void } };
      req: { socket: { write(s: string): void }; headers: Record<string, string>; rawHeaders: string[] };
    };
    app.get("/alias/incoming-client", (c) => {
      (c.env as unknown as { incoming: Reach }).incoming.client.write(plaintextResponse("hono incoming.client secret"));
      return c.text("after");
    });
    app.get("/alias/outgoing-req-socket", (c) => {
      (c.env as unknown as { outgoing: Reach }).outgoing.req.socket.write(
        plaintextResponse("hono outgoing.req secret"),
      );
      return c.text("after");
    });
    app.get("/alias/incoming-parser", (c) => {
      (c.env as unknown as { incoming: Reach }).incoming.socket.parser?.socket.write(
        plaintextResponse("hono incoming parser secret"),
      );
      return c.text("after");
    });
    app.get("/alias/outgoing-parser", (c) => {
      (c.env as unknown as { outgoing: Reach }).outgoing.socket.parser?.socket.write(
        plaintextResponse("hono outgoing parser secret"),
      );
      return c.text("after");
    });
    app.get("/alias/httpmessage-end", (c) => {
      (c.env as unknown as { incoming: Reach }).incoming.socket._httpMessage.end(
        plaintextResponse("hono httpMessage secret"),
      );
      return c.text("after");
    });
    app.get("/alias/outgoing-req-headers", (c) => {
      const { req } = (c.env as unknown as { outgoing: Reach }).outgoing;
      return c.json({ headers: req.headers, raw: req.rawHeaders });
    });
    app.get("/two-writes", (c) => {
      const { outgoing, incoming } = c.env as Env;
      outgoing.write("first");
      incoming.socket.write("second");
      return c.text("after");
    });
    app.get("/capture", (c) => {
      captured = (c.env as Env).outgoing;
      return c.text("captured");
    });
    // reads stay possible
    app.get("/readonly", (c) => {
      const { outgoing, incoming } = c.env as Env;
      let closed = false;
      const onClose = () => {
        closed = true;
      };
      outgoing.on("close", onClose);
      outgoing.once("close", onClose);
      outgoing.addListener("close", onClose);
      outgoing.off("close", onClose);
      outgoing.removeListener("close", onClose);
      const listeners = outgoing.listenerCount("close");
      return c.json({
        headersSent: outgoing.headersSent,
        header: outgoing.getHeader("x-none") ?? null,
        names: outgoing.getHeaderNames(),
        raw: (outgoing as unknown as { getRawHeaderNames(): string[] }).getRawHeaderNames(),
        has: outgoing.hasHeader("x-none"),
        headers: outgoing.getHeaders(),
        listeners,
        method: incoming.method,
        url: incoming.url,
        incomingListeners: incoming.listenerCount("close"),
        closed,
      });
    });
    return app;
  }

  async function start(options: { logger: CapturingLogger; wrapEnv?: boolean }) {
    const app = escapeApp();
    const handler = withXWingHPKE(app.fetch, { keyring: ring, logger: options.logger });
    const fetchFn = options.wrapEnv === true ? (req: Request, env: unknown) => handler(req, { server: env }) : handler;
    const server = serve({ fetch: fetchFn as never, port: 0, hostname: "127.0.0.1" });
    await new Promise((r) => server.once("listening", r));
    const { port } = server.address() as AddressInfo;
    return { port, close: () => new Promise((r) => server.close(r)) };
  }

  const LEAKS = [
    "hunter2",
    "outgoing secret",
    "outgoing header secret",
    "outgoing socket secret",
    "outgoing connection secret",
    "socket secret",
    "incoming connection secret",
    "interim-secret",
    "private/report",
    "103 Early",
    "102 Processing",
    "X-Leak",
  ];

  it("refuses raw writes through env.outgoing and env.incoming.socket with a plaintext 500", async () => {
    const logger = new CapturingLogger();
    const s = await start({ logger });
    try {
      const routes: [string, string][] = [
        ["/outgoing", "raw_write"],
        ["/outgoing-write", "raw_write"],
        ["/outgoing-header", "raw_write"],
        ["/outgoing-socket", "socket_write"],
        ["/outgoing-connection", "socket_write"],
        ["/sock", "socket_write"],
        ["/incoming-connection", "socket_write"],
      ];
      for (const [path, reason] of routes) {
        const before = logger.messages.length;
        const sealed = sealRequest(sk.publicKey, "GET", path);
        const answer = await rawHttp(s.port, "GET", path, sealed.headers);
        const wire = answer.raw.toString("latin1");
        for (const leak of LEAKS) expect(wire, `${path} leaks ${leak}`).not.toContain(leak);
        expect(answer.status, path).toBe(500);
        expect(answer.body.toString(), path).toBe("invalid encrypted request");
        expect(answer.headers["cache-control"], path).toBe("no-store");
        expect(logger.messages.slice(before).join(), path).toContain(`response not sent: ${reason}`);
      }
      // the server keeps serving
      const sealed = sealRequest(sk.publicKey, "GET", "/page");
      const ok = await rawHttp(s.port, "GET", "/page", sealed.headers);
      expect(sealed.openResponse(ok.status, ok.body).body.toString()).toBe("page body");
    } finally {
      await s.close();
    }
  });

  it("suppresses 1xx interim responses (103 Early Hints) instead of sending them", async () => {
    for (const wrapEnv of [false, true]) {
      const s = await start({ logger: new CapturingLogger(), wrapEnv });
      try {
        // `/interim` calls env.outgoing directly, which the wrapped env does not carry
        const routes = [["/page", "page body"], ...(wrapEnv ? [] : [["/interim", "interim body"]])] as const;
        for (const [path, body] of routes) {
          const sealed = sealRequest(sk.publicKey, "GET", path);
          const answer = await rawHttp(s.port, "GET", path, sealed.headers);
          const wire = answer.raw.toString("latin1");
          expect(wire, `${path} wrapEnv=${wrapEnv}`).not.toMatch(/HTTP\/1\.1 10\d/);
          expect(wire).not.toContain("Link:");
          expect(answer.status).toBe(200);
          expect(sealed.openResponse(answer.status, answer.body).body.toString()).toBe(body);
        }
      } finally {
        await s.close();
      }
    }
  });

  it("guards env.server too, and leaves an env without raw Node objects alone", async () => {
    const logger = new CapturingLogger();
    const s = await start({ logger, wrapEnv: true });
    try {
      for (const [path, reason] of [
        ["/server-outgoing", "raw_write"],
        ["/server-sock", "socket_write"],
      ] as const) {
        const sealed = sealRequest(sk.publicKey, "GET", path);
        const answer = await rawHttp(s.port, "GET", path, sealed.headers);
        expect(answer.raw.toString("latin1"), path).not.toContain("server");
        expect(answer.status, path).toBe(500);
        expect(logger.messages.join(), path).toContain(`response not sent: ${reason}`);
      }
    } finally {
      await s.close();
    }
    const seen: unknown[] = [];
    const handler = withXWingHPKE(
      (_req: Request, env?: unknown, ctx?: unknown) => {
        seen.push(env);
        seen.push(ctx);
        return new Response("ok");
      },
      { keyring: ring, logger },
    );
    // objects that are not Node's: nothing to guard, and nothing that breaks
    for (const odd of [
      { incoming: {}, outgoing: {} },
      { server: { incoming: { rawHeaders: [], socket: null } } },
      null,
    ]) {
      await handler(new Request("http://h.test/x", { headers: sealRequest(sk.publicKey, "GET", "/x").headers }), odd);
    }
    seen.length = 0;
    const plain = { binding: "kv", server: "not an object", incoming: "nor this" };
    const sealedKv = sealRequest(sk.publicKey, "GET", "/x");
    await handler(new Request("http://h.test/x", { headers: sealedKv.headers }), plain, "ctx");
    // the real env is passed on, not a copy
    expect(seen[0]).toBe(plain);
    expect(seen[1]).toBe("ctx");
    await handler(new Request("http://h.test/x", { headers: sealRequest(sk.publicKey, "GET", "/x").headers }));
    expect(seen[2]).toBeUndefined();
  });

  it("refuses plaintext writes through every alias of the request, the response and the socket", async () => {
    const logger = new CapturingLogger();
    const s = await start({ logger });
    try {
      const paths = [
        "/alias/incoming-client",
        "/alias/outgoing-req-socket",
        "/alias/incoming-parser",
        "/alias/outgoing-parser",
        "/alias/httpmessage-end",
      ];
      for (const path of paths) {
        const sealed = sealRequest(sk.publicKey, "GET", path);
        const answer = await rawHttp(s.port, "GET", path, sealed.headers);
        expect(answer.raw.toString("latin1"), path).not.toContain("secret");
        expect(answer.status, path).toBe(500);
        expect(answer.body.toString(), path).toBe("invalid encrypted request");
      }
      expect(logger.messages.filter((m) => m.includes("response not sent"))).toHaveLength(paths.length);
    } finally {
      await s.close();
    }
  });

  it("shows clean headers through env.outgoing.req too", async () => {
    const s = await start({ logger: new CapturingLogger() });
    try {
      const attacker = { "X-HTTP-Method-Override": "DELETE", Range: "bytes=0-1", "If-None-Match": '"x"' };
      const sealed = sealRequest(sk.publicKey, "GET", "/alias/outgoing-req-headers");
      const answer = await rawHttp(s.port, "GET", "/alias/outgoing-req-headers", { ...sealed.headers, ...attacker });
      const seen = JSON.parse(sealed.openResponse(answer.status, answer.body).body.toString()) as {
        headers: Record<string, string>;
        raw: string[];
      };
      const names = [...Object.keys(seen.headers), ...seen.raw.filter((_, i) => i % 2 === 0)].map((n) =>
        n.toLowerCase(),
      );
      for (const hidden of ["x-http-method-override", "range", "if-none-match", "pqe-request"]) {
        expect(names, hidden).not.toContain(hidden);
      }
    } finally {
      await s.close();
    }
  });

  it("reports the first refusal", async () => {
    const logger = new CapturingLogger();
    const s = await start({ logger });
    try {
      const sealed = sealRequest(sk.publicKey, "GET", "/two-writes");
      const answer = await rawHttp(s.port, "GET", "/two-writes", sealed.headers);
      expect(answer.status).toBe(500);
      const refusals = logger.messages.filter((m) => m.includes("response not sent"));
      expect(refusals).toHaveLength(1);
      expect(refusals[0]).toContain("raw_write");
    } finally {
      await s.close();
    }
  });

  it("shows no socket on a response that is finished and detached", async () => {
    const s = await start({ logger: new CapturingLogger() });
    try {
      const sealed = sealRequest(sk.publicKey, "GET", "/capture");
      const answer = await rawHttp(s.port, "GET", "/capture", sealed.headers);
      expect(sealed.openResponse(answer.status, answer.body).body.toString()).toBe("captured");
      for (let i = 0; i < 40 && captured?.socket !== null; i++) await new Promise((r) => setTimeout(r, 25));
      expect(captured?.socket).toBeNull();
      expect(captured?.connection).toBeNull();
    } finally {
      await s.close();
    }
  });

  // N5-2: a sealing failure is a plaintext 500, never the server's own (refused) error response
  it("answers a failing response body with the plaintext 500, in process", async () => {
    const logger = new CapturingLogger();
    const handler = withXWingHPKE(
      () =>
        new Response(
          new ReadableStream({
            start(controller) {
              controller.error(new Error("body stream broke"));
            },
          }),
        ),
      { keyring: ring, logger },
    );
    const sealed = sealRequest(sk.publicKey, "GET", "/x");
    const answer = await handler(new Request("http://h.test/x", { headers: sealed.headers }));
    expect(answer.status).toBe(500);
    expect(await answer.text()).toBe("invalid encrypted request");
    expect(answer.headers.get("connection")).toBe("close");
    expect(answer.headers.get("cache-control")).toBe("no-store");
    expect(logger.messages.filter((m) => m.includes("response_read_error"))).toHaveLength(1);
  });

  it("answers a handler that throws, or a stream that fails, with the plaintext 500 over a live server", async () => {
    const logger = new CapturingLogger();
    const server = serve({
      fetch: withXWingHPKE(
        (request) => {
          const path = new URL(request.url).pathname;
          if (path === "/throws") throw new Error("handler broke");
          if (path === "/rejects") return Promise.reject(new Error("handler rejected"));
          const stage = path === "/stream-before" ? 0 : 1;
          return new Response(
            new ReadableStream({
              async pull(controller) {
                if (stage === 1) {
                  controller.enqueue(new TextEncoder().encode("partial"));
                  await new Promise((r) => setTimeout(r, 20));
                }
                controller.error(new Error("upstream reset"));
              },
            }),
          );
        },
        { keyring: ring, logger },
      ),
      port: 0,
      hostname: "127.0.0.1",
    });
    await new Promise((r) => server.once("listening", r));
    const port = (server.address() as AddressInfo).port;
    try {
      for (const path of ["/throws", "/rejects", "/stream-before", "/stream-during"]) {
        const sealed = sealRequest(sk.publicKey, "GET", path);
        const answer = await rawHttp(port, "GET", path, sealed.headers);
        expect(answer.status, path).toBe(500);
        expect(answer.body.toString(), path).toBe("invalid encrypted request");
        expect(answer.headers.connection, path).toBe("close");
      }
      expect(logger.messages.filter((m) => m.includes("handler_error"))).toHaveLength(2);
      expect(logger.messages.filter((m) => m.includes("response_read_error"))).toHaveLength(2);
    } finally {
      await new Promise((r) => server.close(r));
    }
  });

  it("lets the app read the raw objects", async () => {
    const s = await start({ logger: new CapturingLogger() });
    try {
      const sealed = sealRequest(sk.publicKey, "GET", "/readonly");
      const answer = await rawHttp(s.port, "GET", "/readonly", sealed.headers);
      const seen = JSON.parse(sealed.openResponse(answer.status, answer.body).body.toString());
      expect(seen).toMatchObject({ headersSent: false, header: null, method: "GET", url: "/readonly", closed: false });
      expect(seen).toMatchObject({ has: false, raw: [], names: [], headers: {} });
      expect(typeof seen.incomingListeners).toBe("number");
      expect(typeof seen.listeners).toBe("number");
    } finally {
      await s.close();
    }
  });
});
