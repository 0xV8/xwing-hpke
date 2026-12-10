import { request as httpRequest } from "node:http";
import type { AddressInfo, Socket } from "node:net";
import { Readable } from "node:stream";
import fastifyWebsocket from "@fastify/websocket";
import Fastify, { type FastifyInstance } from "fastify";
import { describe, expect, it } from "vitest";
import WebSocket from "ws";
import xwingHPKEPlugin, { xwingHPKEPlugin as named } from "../ts/src/fastify.js";
import type { XWingHPKEOptions } from "../ts/src/guard.js";
import { Keyring, SecretKey, sealRequest } from "../ts/src/index.js";
import { constants } from "../ts/src/internal.js";
import { httpRules, type Live } from "./http-rules.js";
import { CapturingLogger, httpSuite, type Mount } from "./http-suite.js";
import { plaintextResponse, rawHttp } from "./raw.js";

let endlessWrites = 0;

async function buildApp(options: XWingHPKEOptions): Promise<FastifyInstance> {
  const app = Fastify();
  await app.register(xwingHPKEPlugin, options);
  app.post("/echo", async (req, reply) =>
    reply.code(201).send({ body: req.body, contentType: req.headers["content-type"] }),
  );
  app.get("/hello", async (req, reply) =>
    reply.type("text/plain").send(`hello ${String((req.query as { x?: string }).x)}`),
  );
  app.get("/public/ping", async (_req, reply) => reply.type("text/plain").send("pong"));
  app.get("/nocontent", async (_req, reply) => reply.code(204).send());
  app.post("/stream", async (_req, reply) => reply.type("text/plain").send(Readable.from(["a", "b"])));
  app.post("/buffer", async (_req, reply) => reply.type("application/octet-stream").send(Buffer.from([1, 2, 3])));
  app.post("/empty", async (_req, reply) => reply.send());
  app.post("/text", async (req, reply) => reply.type("text/plain").send(`t:${String(req.body)}`));
  app.get("/etag", async (_req, reply) =>
    reply.header("etag", '"x"').header("x-keep", "1").type("text/plain").send("e"),
  );
  app.get("/health", async (_req, reply) => reply.type("text/plain").send("health"));
  app.get("/healthcare", async (_req, reply) => reply.type("text/plain").send("healthcare"));
  app.post("/public/echo", async (req, reply) => reply.type("text/plain").send(`got:${String(req.body)}`));
  app.post("/item", async (_req, reply) => reply.type("text/plain").send("post"));
  app.get("/validators", async (_req, reply) =>
    reply
      .headers({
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
      })
      .type("text/plain")
      .send("validated"),
  );
  app.get("/status", async (req, reply) =>
    reply
      .code(Number((req.query as { code: string }).code))
      .headers({
        etag: '"p"',
        "content-length": "9",
        "content-encoding": "identity",
        "content-range": "bytes 0-8/9",
        trailer: "x-t",
      })
      .send(),
  );
  app.get("/sendfile", async (req, reply) =>
    reply
      .header((req.query as { h: string }).h, "/internal/secret.json")
      .type("text/plain")
      .send("x"),
  );
  // Fastify itself refuses to send a 300-byte content type, so this one goes through the raw response
  app.get("/badtype", async (_req, reply) => {
    reply.raw.setHeader("content-type", "x".repeat(300));
    reply.hijack();
    reply.raw.end("secret");
  });
  app.get("/encoded", async (_req, reply) =>
    reply.header("content-encoding", "gzip").type("text/plain").send("secret"),
  );
  app.get("/big", async (req, reply) =>
    reply.type("text/plain").send("x".repeat(Number((req.query as { n: string }).n))),
  );
  app.get("/big-chunks", async (_req, reply) => {
    reply.raw.setHeader("content-type", "text/plain");
    for (let i = 0; i < 5; i++) reply.raw.write("y".repeat(400));
    reply.raw.end("z".repeat(400));
    return reply;
  });
  app.get("/alias/client", async (req, reply) => {
    (req.raw as unknown as { client: { write(s: string): void } }).client.write(
      plaintextResponse("fastify raw.client secret"),
    );
    return reply.send("after");
  });
  app.get("/alias/parser", async (req, reply) => {
    (req.raw.socket as unknown as { parser?: { socket: { write(s: string): void } } }).parser?.socket.write(
      plaintextResponse("fastify parser secret"),
    );
    return reply.send("after");
  });
  app.get("/endless", async (_req, reply) => {
    reply.raw.setHeader("content-type", "text/plain");
    let writes = 0;
    while (writes < 10_000 && !reply.raw.writableEnded) {
      reply.raw.write("e".repeat(400));
      writes += 1;
    }
    endlessWrites = writes;
    reply.raw.end();
    return reply;
  });
  app.all("/raw-headers", async (req) => ({
    raw: req.raw.rawHeaders,
    distinct: req.raw.headersDistinct,
    headers: req.raw.headers,
  }));
  app.get("/seen", async (req, reply) => {
    const names = [...constants.strippedRequestHeaders, "pqe-request"];
    return reply.send(Object.fromEntries(names.map((n) => [n, (req.headers[n] as string | undefined) ?? null])));
  });
  // writes that bypass reply.send
  app.get("/raw-sse", async (_req, reply) => {
    reply.raw.writeHead(200, { "content-type": "text/event-stream" });
    reply.raw.flushHeaders();
    reply.raw.write("data: account=12345 balance=999\n\n");
    reply.raw.end();
    return reply;
  });
  app.get("/hijack", async (_req, reply) => {
    reply.hijack();
    reply.raw.end("hijacked secret");
  });
  app.get("/socket", async (_req, reply) => {
    reply.hijack();
    reply.raw.socket?.end("HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nsocket secret");
  });
  app.get("/early", async (_req, reply) => {
    reply.raw.writeEarlyHints({ link: "</secret.css>; rel=preload" });
    reply.raw.writeProcessing();
    return reply.type("text/plain").send("early");
  });
  return app;
}

const mountFastify: Mount = async (options) => {
  const app = await buildApp(options);
  return async (wire) => {
    const res = await app.inject({
      method: wire.method as "GET" | "POST",
      url: wire.target,
      headers: wire.headers,
      ...(wire.body === undefined ? {} : { payload: wire.body }),
    });
    return { status: res.statusCode, headers: res.headers as Record<string, string>, body: res.rawPayload };
  };
};

const liveFastify: Live = async (options) => {
  const app = await buildApp(options);
  await app.listen({ port: 0, host: "127.0.0.1" });
  return { port: (app.server.address() as AddressInfo).port, close: () => app.close() };
};

httpSuite("fastify", mountFastify);
httpRules("fastify", mountFastify, liveFastify, async (keyring) => {
  // the default logger of the plugin is the Fastify instance's own `app.log`
  const lines: string[] = [];
  const log = {
    level: "warn",
    warn: (m: unknown) => void lines.push(String(m)),
    info: () => undefined,
    error: () => undefined,
    fatal: () => undefined,
    debug: () => undefined,
    trace: () => undefined,
    silent: () => undefined,
    child: () => log,
  };
  const app = Fastify({ loggerInstance: log as never });
  await app.register(xwingHPKEPlugin, { keyring });
  app.get("/hello", async () => "hello");
  return {
    send: async (wire) => {
      const res = await app.inject({ method: wire.method as "GET", url: wire.target, headers: wire.headers });
      return { status: res.statusCode, headers: res.headers as Record<string, string>, body: res.rawPayload };
    },
    messages: () => lines,
    done: () => undefined,
  };
});

describe("fastify adapter specifics", () => {
  const sk = SecretKey.generate();
  const ring = new Keyring([sk]);

  async function call(
    app: FastifyInstance,
    method: "POST" | "GET" | "HEAD",
    target: string,
    body = "",
    contentType = "text/plain",
  ) {
    const sealed = sealRequest(sk.publicKey, method, target, body, contentType);
    const res = await app.inject({
      method,
      url: target,
      headers: sealed.headers,
      ...(sealed.body.length ? { payload: sealed.body } : {}),
    });
    return { res, plain: () => sealed.openResponse(res.statusCode, res.rawPayload) };
  }

  it("exports the plugin by name and by default", () => {
    expect(named).toBe(xwingHPKEPlugin);
  });

  it("parses with Fastify's own parsers and buffers streams", async () => {
    const app = await buildApp({ keyring: ring, logger: new CapturingLogger() });
    expect((await call(app, "POST", "/text", "hi")).plain().body.toString()).toBe("t:hi");
    expect((await call(app, "POST", "/echo", '{"a":1}', "application/json")).plain().body.toString()).toContain(
      '"a":1',
    );
    expect((await call(app, "POST", "/stream")).plain().body.toString()).toBe("ab");
    expect([...(await call(app, "POST", "/buffer")).plain().body]).toEqual([1, 2, 3]);
    const empty = await call(app, "POST", "/empty");
    expect(empty.plain().body).toHaveLength(0);
    const etag = await call(app, "GET", "/etag");
    expect(etag.res.headers.etag).toBeUndefined();
    expect(etag.res.headers["x-keep"]).toBe("1");
    expect((await call(app, "POST", "/text", "", "")).plain().body.toString()).toBe("t:undefined");
  });

  it("does not wrap HEAD", async () => {
    const app = await buildApp({ keyring: ring, logger: new CapturingLogger() });
    const head = await call(app, "HEAD", "/hello");
    expect(head.res.statusCode).toBe(200);
    expect(head.res.headers["content-type"]).not.toBe("application/vnd.xwing-hpke");
  });

  it("enforces the limit on a chunked body", async () => {
    const app = await buildApp({ keyring: ring, maxBodyBytes: 3000, logger: new CapturingLogger() });
    await app.listen({ port: 0, host: "127.0.0.1" });
    try {
      const { port } = app.server.address() as AddressInfo;
      const sealed = sealRequest(
        sk.publicKey,
        "POST",
        "/echo",
        JSON.stringify({ big: "x".repeat(5000) }),
        "application/json",
      );
      const status = await new Promise<number>((resolve, reject) => {
        const req = httpRequest({ port, method: "POST", path: "/echo", headers: sealed.headers }, (res) => {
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
      await app.close();
    }
  });
});

describe("fastify: raw writes and rewritten URLs", () => {
  const sk = SecretKey.generate();
  const ring = new Keyring([sk]);

  // N2: reply.raw and reply.hijack() skip onSend; nothing may reach the wire in plaintext
  it("never sends plaintext when the app writes to reply.raw, hijacks, or writes to the socket", async () => {
    const logger = new CapturingLogger();
    const app = await buildApp({ keyring: ring, logger });
    await app.listen({ port: 0, host: "127.0.0.1" });
    try {
      const { port } = app.server.address() as AddressInfo;
      const sse = sealRequest(sk.publicKey, "GET", "/raw-sse");
      const a = await rawHttp(port, "GET", "/raw-sse", sse.headers);
      expect(a.raw.toString("latin1")).not.toContain("account=12345");
      expect(a.headers["content-type"]).toBe("application/vnd.xwing-hpke");
      expect(sse.openResponse(a.status, a.body).body.toString()).toBe("data: account=12345 balance=999\n\n");
      const hj = sealRequest(sk.publicKey, "GET", "/hijack");
      const b = await rawHttp(port, "GET", "/hijack", hj.headers);
      expect(b.raw.toString("latin1")).not.toContain("hijacked secret");
      expect(hj.openResponse(b.status, b.body).body.toString()).toBe("hijacked secret");
      const sock = sealRequest(sk.publicKey, "GET", "/socket");
      const c = await rawHttp(port, "GET", "/socket", sock.headers);
      expect(c.raw.toString("latin1")).not.toContain("socket secret");
      expect(c.status).toBe(500);
      const early = sealRequest(sk.publicKey, "GET", "/early");
      const d = await rawHttp(port, "GET", "/early", early.headers);
      expect(d.raw.toString("latin1")).not.toContain("secret.css");
      expect(early.openResponse(d.status, d.body).body.toString()).toBe("early");
      expect(logger.messages.join()).toContain("socket_write");
    } finally {
      await app.close();
    }
  });

  // N12: with rewriteUrl the client's target must still be the one that is bound
  it("binds the original URL, not the rewritten one", async () => {
    const app = Fastify({ rewriteUrl: (req) => (req.url ?? "").replace("/v1/", "/internal/") });
    await app.register(xwingHPKEPlugin, { keyring: ring, logger: new CapturingLogger() });
    app.get("/internal/x", async (req) => `url:${req.url}`);
    const sealed = sealRequest(sk.publicKey, "GET", "/v1/x?q=1");
    const res = await app.inject({ method: "GET", url: "/v1/x?q=1", headers: sealed.headers });
    expect(sealed.openResponse(res.statusCode, res.rawPayload).body.toString()).toBe("url:/internal/x?q=1");
    await app.close();
  });

  it("fails to register with a bad option", async () => {
    await expect(Fastify().register(xwingHPKEPlugin, { keyring: "x" as never })).rejects.toThrow(TypeError);
  });
});

// N2-1: @fastify/websocket routes the upgrade request through Fastify's hooks and then writes
// the 101 and every frame straight to the socket it captured. An encrypted request must never
// get that far.
describe("fastify with @fastify/websocket (live)", () => {
  const sk = SecretKey.generate();
  const ring = new Keyring([sk]);

  async function start(options: Partial<XWingHPKEOptions>) {
    const app = Fastify();
    await app.register(xwingHPKEPlugin, { keyring: ring, logger: new CapturingLogger(), ...options });
    await app.register(fastifyWebsocket);
    app.register(async (f) => {
      f.get("/live", { websocket: true }, (socket) => {
        socket.send("account=12345 balance=999 (plaintext frame)");
      });
    });
    app.get("/hello", async (_req, reply) => reply.type("text/plain").send("hello"));
    // the plugin leaves an upgraded socket unread after a plain HTTP answer, so it never sees the
    // client leave and `close()` would wait for it: the test closes those sockets itself
    const sockets = new Set<Socket>();
    app.server.on("connection", (socket: Socket) => sockets.add(socket));
    await app.listen({ port: 0, host: "127.0.0.1" });
    return {
      app,
      port: (app.server.address() as AddressInfo).port,
      close: async () => {
        for (const socket of sockets) socket.destroy();
        await app.close();
      },
    };
  }

  const tryWebSocket = (port: number, headers: Record<string, string>) =>
    new Promise<string>((resolve) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/live`, { headers });
      ws.on("message", (m) => {
        ws.close();
        resolve(`frame:${String(m)}`);
      });
      ws.on("unexpected-response", (_request, res) => {
        res.socket.destroy();
        resolve(`http:${res.statusCode}`);
      });
      ws.on("error", (e) => resolve(`error:${e.message}`));
    });

  it("refuses to upgrade an encrypted request and sends no frame", async () => {
    const logger = new CapturingLogger();
    const { close, port } = await start({ logger });
    try {
      expect(await tryWebSocket(port, {})).toBe("http:400");
      const sealed = sealRequest(sk.publicKey, "GET", "/live");
      expect(await tryWebSocket(port, sealed.headers)).toBe("http:500");
      expect(logger.messages.join()).toContain("upgrade_refused");
      expect(logger.messages.join()).not.toContain("plaintext frame");
      // ordinary encrypted requests still work next to the websocket plugin
      const again = sealRequest(sk.publicKey, "GET", "/hello");
      const answer = await rawHttp(port, "GET", "/hello", again.headers);
      expect(again.openResponse(answer.status, answer.body).body.toString()).toBe("hello");
    } finally {
      await close();
    }
  });

  it("still serves a plaintext websocket on an exempt path", async () => {
    const { close, port } = await start({ exemptPaths: ["/live"] });
    try {
      expect(await tryWebSocket(port, {})).toBe("frame:account=12345 balance=999 (plaintext frame)");
    } finally {
      await close();
    }
  });
});

describe("fastify over HTTP/2", () => {
  // `reply.raw.stream` would be a raw channel next to the sealing layer: HTTP/1.1 only
  it("is refused at registration", async () => {
    const app = Fastify({ http2: true });
    await expect(
      app.register(xwingHPKEPlugin, { keyring: new Keyring([SecretKey.generate()]) }).ready(),
    ).rejects.toThrow(/HTTP\/1\.1 only/);
    await app.close();
  });
});

// N2-8: a response that never ends is not buffered without bound
describe("fastify: response buffering stops at the limit", () => {
  it("answers 500 after maxResponseBytes and stops accepting writes", async () => {
    const sk = SecretKey.generate();
    const app = await buildApp({ keyring: new Keyring([sk]), maxResponseBytes: 1000, logger: new CapturingLogger() });
    await app.listen({ port: 0, host: "127.0.0.1" });
    try {
      const sealed = sealRequest(sk.publicKey, "GET", "/endless");
      const answer = await rawHttp((app.server.address() as AddressInfo).port, "GET", "/endless", sealed.headers);
      expect(answer.status).toBe(500);
      expect(answer.body.toString()).toBe("invalid encrypted request");
      expect(endlessWrites).toBeLessThan(10);
    } finally {
      await app.close();
    }
  });
});

// N3-1, N3-2: the real socket is guarded, so no alias of it can put plaintext on the wire
describe("fastify: socket aliases", () => {
  it("refuses plaintext writes through raw.client and the parser", async () => {
    const sk = SecretKey.generate();
    const logger = new CapturingLogger();
    const app = await buildApp({ keyring: new Keyring([sk]), logger });
    await app.listen({ port: 0, host: "127.0.0.1" });
    const port = (app.server.address() as AddressInfo).port;
    try {
      for (const path of ["/alias/client", "/alias/parser"]) {
        const sealed = sealRequest(sk.publicKey, "GET", path);
        const answer = await rawHttp(port, "GET", path, sealed.headers);
        expect(answer.raw.toString("latin1"), path).not.toContain("secret");
        expect(answer.status, path).toBe(500);
        expect(answer.body.toString(), path).toBe("invalid encrypted request");
      }
      expect(logger.messages.filter((m) => m.includes("socket_write"))).toHaveLength(2);
    } finally {
      await app.close();
    }
  });
});
