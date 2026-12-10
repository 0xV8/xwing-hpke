import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import express from "express";
import supertest from "supertest";
import { describe, expect, it } from "vitest";
import { xwingHPKE } from "../ts/src/express.js";
import type { XWingHPKEOptions } from "../ts/src/guard.js";
import { Keyring, SecretKey, sealRequest } from "../ts/src/index.js";
import { constants } from "../ts/src/internal.js";
import { httpRules, type Live } from "./http-rules.js";
import { CapturingLogger, httpSuite, type Mount } from "./http-suite.js";
import { plaintextResponse, rawHttp } from "./raw.js";

function buildApp(options: XWingHPKEOptions): express.Express {
  const app = express();
  app.use(xwingHPKE(options));
  app.use(express.json());
  app.use(express.text());
  app.post("/echo", (req, res) => {
    res.status(201).json({ body: req.body, contentType: req.headers["content-type"] });
  });
  app.get("/hello", (req, res) => {
    res.type("text").send(`hello ${String(req.query.x)}`);
  });
  app.get("/public/ping", (_req, res) => {
    res.type("text").send("pong");
  });
  app.get("/nocontent", (_req, res) => {
    res.status(204).end();
  });
  app.post("/text", (req, res) => {
    res.type("text").send(`t:${typeof req.body}:${String(req.body)}`);
  });
  app.post("/bin", (req, res) => {
    res.type("text").send(`b:${Buffer.isBuffer(req.body)}:${req.body.length}`);
  });
  app.post("/chunks", (_req, res) => {
    res.write("a");
    res.write(Buffer.from("b"), () => undefined);
    res.write("c", "utf8");
    res.end("d");
  });
  app.post("/endcb", (_req, res) => {
    res.type("text");
    res.end(() => undefined);
  });
  app.post("/writehead", (_req, res) => {
    res.writeHead(202, { "X-Custom": "1" });
    res.end("wh");
  });
  app.post("/writehead-msg", (_req, res) => {
    res.writeHead(203, "Msg");
    res.end();
  });
  app.head("/hello", (_req, res) => {
    res.type("text").send("ignored");
  });
  app.get("/not-modified", (_req, res) => {
    res.status(304).end();
  });
  app.get("/health", (_req, res) => {
    res.type("text").send("health");
  });
  app.get("/healthcare", (_req, res) => {
    res.type("text").send("healthcare");
  });
  app.post("/public/echo", (req, res) => {
    res.type("text").send(`got:${String(req.body)}`);
  });
  app.post("/item", (_req, res) => {
    res.type("text").send("post");
  });
  app.get("/validators", (_req, res) => {
    res
      .set({
        ETag: '"abc"',
        "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT",
        "Content-MD5": "x",
        Digest: "sha-256=x",
        "Content-Digest": "sha-256=:x:",
        "Repr-Digest": "sha-256=:x:",
        "Accept-Ranges": "bytes",
        "Content-Length": "9",
        "Content-Encoding": "identity",
        "Content-Range": "bytes 0-8/9",
        Trailer: "x-t",
        "Cache-Control": "public, max-age=60",
        "X-Keep": "1",
      })
      .type("text")
      .send("validated");
  });
  app.get("/status", (req, res) => {
    res
      .status(Number(req.query.code))
      .set({ ETag: '"p"', "Content-Length": "9", "Content-Encoding": "identity", "Content-Range": "bytes 0-8/9" })
      .set("Trailer", "x-t")
      .end();
  });
  app.get("/sendfile", (req, res) => {
    res.set(String(req.query.h), "/internal/secret.json").type("text").send("x");
  });
  app.get("/badtype", (_req, res) => {
    res.setHeader("Content-Type", "x".repeat(300));
    res.end("secret");
  });
  app.get("/encoded", (_req, res) => {
    res.set("Content-Encoding", "gzip").type("text").send("secret");
  });
  app.get("/big", (req, res) => {
    res.type("text").send("x".repeat(Number(req.query.n)));
  });
  app.get("/big-chunks", (_req, res) => {
    res.type("text");
    for (let i = 0; i < 5; i++) res.write("y".repeat(400));
    res.end("z".repeat(400));
  });
  // N3: every alias of the one socket (Node's own, and through the parser and the response)
  type Aliased = { socket: { parser?: { socket: { write(s: string): void } } } };
  app.get("/alias/client", (req, res) => {
    (req as unknown as { client: { write(s: string): void } }).client.write(
      plaintextResponse("express req.client secret"),
    );
    res.end("after");
  });
  app.get("/alias/parser", (req, res) => {
    (req as unknown as Aliased).socket.parser?.socket.write(plaintextResponse("express parser secret"));
    res.end("after");
  });
  app.get("/alias/httpmessage", (req, res) => {
    (req.socket as unknown as { _httpMessage: { socket: { write(s: string): void } } })._httpMessage.socket.write(
      plaintextResponse("express httpMessage secret"),
    );
    res.end("after");
  });
  app.get("/endless", (_req, res) => {
    res.type("text");
    for (let i = 0; i < 10_000 && !res.writableEnded; i++) {
      res.write("e".repeat(400));
      app.locals.endlessWrites = i + 1;
    }
    res.end();
  });
  app.all("/raw-headers", (req, res) => {
    res.json({ raw: req.rawHeaders, distinct: req.headersDistinct, headers: req.headers });
  });
  app.get("/seen", (req, res) => {
    const names = [...constants.strippedRequestHeaders, "pqe-request"];
    res.json(Object.fromEntries(names.map((n) => [n, req.get(n) ?? null])));
  });
  // writes that bypass res.send
  app.get("/socket", (res_req, res) => {
    void res_req;
    res.socket?.end("HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nsocket secret");
  });
  app.get("/connection", (_req, res) => {
    res.connection?.end("HTTP/1.1 200 OK\r\nContent-Length: 17\r\n\r\nconnection secret");
  });
  app.get("/reqsocket", (req, res) => {
    req.socket.write("HTTP/1.1 200 OK\r\nContent-Length: 13\r\n\r\nreqsock secret");
    res.end("after");
  });
  app.get("/latewrite", (_req, res) => {
    res.type("text").end("fine");
    res.socket?.write("late secret");
  });
  app.get("/afterrefusal", (_req, res) => {
    res.socket?.write("refused secret");
    res.writeHead(200, { "X-Late": "1" });
    res.write("late chunk");
    res.end("late end");
  });
  app.get("/uint8", (_req, res) => {
    res.type("text");
    res.write(new Uint8Array([104, 105]));
    res.end(" there", "utf8");
  });
  app.get("/streamed", (_req, res) => {
    res.flushHeaders();
    res.writeEarlyHints({ link: "</secret.css>; rel=preload" });
    res.writeProcessing();
    res.write("streamed secret", () => undefined);
    res.end();
  });
  app.get("/upgrade", (_req, res) => {
    res.writeHead(101, { Upgrade: "websocket", Connection: "Upgrade" });
    res.end();
  });
  app.get("/arrayheaders", (_req, res) => {
    res.writeHead(200, ["Content-Type", "text/plain", "X-A", "1"]);
    res.end("array");
  });
  app.get("/rawstream", async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    res.type("text").send(`raw:${Buffer.concat(chunks).length}`);
  });
  app.get("/endcb-get", (_req, res) => {
    res.type("text").end("x", () => {
      res.app.locals.endcb = true;
    });
  });
  app.get("/cookie", (_req, res) => {
    res.cookie("sid", "1").type("text").send("c");
  });
  return app;
}

const liveExpress: Live = async (options) => {
  const server = buildApp(options).listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  return {
    port: (server.address() as AddressInfo).port,
    close: () => new Promise((r) => server.close(() => r())),
  };
};

const mountExpress: Mount = async (options) => {
  const app = buildApp(options);
  return async (wire) => {
    const req = supertest(app)[wire.method.toLowerCase() as "get" | "post"](wire.target);
    for (const [k, v] of Object.entries(wire.headers)) req.set(k, v);
    // superagent JSON-serialises Buffers, so plaintext JSON goes as a string
    if (wire.body !== undefined)
      req.send(wire.headers["content-type"] === "application/json" ? wire.body.toString() : wire.body);
    const res = await req.buffer(true).parse((r, cb) => {
      const chunks: Buffer[] = [];
      r.on("data", (c: Buffer) => chunks.push(c));
      r.on("end", () => cb(null, Buffer.concat(chunks)));
    });
    return {
      status: res.status,
      headers: res.headers as Record<string, string>,
      body: res.body instanceof Buffer ? res.body : Buffer.alloc(0),
    };
  };
};

httpSuite("express", mountExpress);
httpRules("express", mountExpress, liveExpress);

describe("express adapter specifics", () => {
  const sk = SecretKey.generate();
  const ring = new Keyring([sk]);
  const app = buildApp({ keyring: ring, logger: new CapturingLogger() });

  async function post(target: string, body: string, contentType: string, method: "post" | "get" | "head" = "post") {
    const sealed = sealRequest(sk.publicKey, method, target, method === "post" ? body : "", contentType);
    const req = supertest(app)[method](target);
    for (const [k, v] of Object.entries(sealed.headers)) req.set(k, v);
    if (sealed.body.length) req.send(sealed.body);
    const res = await req.buffer(true).parse((r, cb) => {
      const chunks: Buffer[] = [];
      r.on("data", (c: Buffer) => chunks.push(c));
      r.on("end", () => cb(null, Buffer.concat(chunks)));
    });
    return { res, sealed, plain: () => sealed.openResponse(res.status, res.body as Buffer) };
  }

  it("sets req.body from the inner content type", async () => {
    expect((await post("/text", "hi", "text/plain")).plain().body.toString()).toBe("t:string:hi");
    expect((await post("/bin", "\u0001\u0002", "application/octet-stream")).plain().body.toString()).toBe("b:true:2");
    expect((await post("/echo", "", "application/json")).plain().body.toString()).toContain('"body":{}');
    expect((await post("/echo", '{"a":', "application/json")).res.status).toBe(400);
    expect((await post("/echo", '{"a":1}', "application/vnd.api+json")).res.status).toBe(201);
  });

  it("buffers streamed and writeHead responses", async () => {
    expect((await post("/chunks", "", "text/plain")).plain().body.toString()).toBe("abcd");
    expect((await post("/endcb", "", "text/plain")).plain().body.toString()).toBe("");
    const wh = await post("/writehead", "", "text/plain");
    expect(wh.res.status).toBe(202);
    expect(wh.res.headers["x-custom"]).toBe("1");
    expect(wh.plain().body.toString()).toBe("wh");
    expect((await post("/writehead-msg", "", "text/plain")).res.status).toBe(203);
  });

  it("does not wrap HEAD or 304, and keeps Set-Cookie", async () => {
    const head = await post("/hello", "", "", "head");
    expect(head.res.status).toBe(200);
    expect(head.res.headers["content-type"]).not.toBe("application/vnd.xwing-hpke");
    const nm = await post("/not-modified", "", "", "get");
    expect(nm.res.status).toBe(304);
    const cookie = await post("/cookie", "", "", "get");
    expect(String(cookie.res.headers["set-cookie"])).toContain("sid=1");
    expect(cookie.plain().body.toString()).toBe("c");
  });

  it("enforces the limit on a chunked body with no content-length", async () => {
    const limited = buildApp({ keyring: ring, maxBodyBytes: 3000, logger: new CapturingLogger() });
    const server = limited.listen(0);
    try {
      const { port } = server.address() as AddressInfo;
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
      server.close();
    }
  });

  it("copes with a client that aborts mid-body", async () => {
    const server = app.listen(0);
    try {
      const { port } = server.address() as AddressInfo;
      const sealed = sealRequest(sk.publicKey, "POST", "/echo", "{}", "application/json");
      await new Promise<void>((resolve) => {
        const req = httpRequest({
          port,
          method: "POST",
          path: "/echo",
          headers: { ...sealed.headers, "content-length": String(sealed.body.length) },
        });
        req.on("error", () => resolve());
        req.write(sealed.body.subarray(0, 100));
        setTimeout(() => req.destroy(), 50);
      });
    } finally {
      server.close();
    }
  });
});

describe("express: raw writes, mounting and streams", () => {
  const sk = SecretKey.generate();
  const ring = new Keyring([sk]);

  async function withServer<T>(
    options: Partial<XWingHPKEOptions>,
    run: (port: number, logger: CapturingLogger, app: express.Express) => Promise<T>,
  ): Promise<T> {
    const logger = new CapturingLogger();
    const app = buildApp({ keyring: ring, logger, ...options });
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    try {
      return await run((server.address() as AddressInfo).port, logger, app);
    } finally {
      await new Promise((r) => server.close(r));
    }
  }

  // N15: bypass through res.socket / res.connection / req.socket; late writes after the response
  it("never puts plaintext on the wire when the app writes to the socket", async () => {
    await withServer({}, async (port, logger) => {
      for (const [target, secret] of [
        ["/socket", "socket secret"],
        ["/connection", "connection secret"],
        ["/reqsocket", "reqsock secret"],
      ] as const) {
        const sealed = sealRequest(sk.publicKey, "GET", target);
        const answer = await rawHttp(port, "GET", target, sealed.headers);
        expect(answer.raw.toString("latin1"), target).not.toContain(secret);
        expect(answer.status, target).toBe(500);
        expect(answer.body.toString(), target).toBe("invalid encrypted request");
      }
      expect(logger.messages.join()).toContain("socket_write");
      const late = sealRequest(sk.publicKey, "GET", "/latewrite");
      const answer = await rawHttp(port, "GET", "/latewrite", late.headers);
      expect(answer.raw.toString("latin1")).not.toContain("late");
      expect(late.openResponse(answer.status, answer.body).body.toString()).toBe("fine");
    });
  });

  it("ignores everything the app writes after a refusal, and accepts byte arrays", async () => {
    await withServer({}, async (port) => {
      const sealed = sealRequest(sk.publicKey, "GET", "/afterrefusal");
      const answer = await rawHttp(port, "GET", "/afterrefusal", sealed.headers);
      expect(answer.status).toBe(500);
      expect(answer.raw.toString("latin1")).not.toContain("late");
      expect(answer.headers["x-late"]).toBeUndefined();
      const bytes = sealRequest(sk.publicKey, "GET", "/uint8");
      const ok = await rawHttp(port, "GET", "/uint8", bytes.headers);
      expect(bytes.openResponse(ok.status, ok.body).body.toString()).toBe("hi there");
    });
  });

  it("buffers flushed headers, interim responses and chunks, and refuses a 101", async () => {
    await withServer({}, async (port, logger) => {
      const streamed = sealRequest(sk.publicKey, "GET", "/streamed");
      const answer = await rawHttp(port, "GET", "/streamed", streamed.headers);
      expect(answer.raw.toString("latin1")).not.toContain("secret");
      expect(answer.raw.toString("latin1")).not.toContain("103");
      expect(streamed.openResponse(answer.status, answer.body).body.toString()).toBe("streamed secret");
      const up = sealRequest(sk.publicKey, "GET", "/upgrade");
      const refused = await rawHttp(port, "GET", "/upgrade", up.headers);
      expect(refused.status).toBe(500);
      expect(refused.headers.upgrade).toBeUndefined();
      expect(logger.messages.join()).toContain("upgrade_refused");
      const arr = sealRequest(sk.publicKey, "GET", "/arrayheaders");
      const ah = await rawHttp(port, "GET", "/arrayheaders", arr.headers);
      expect(ah.headers["x-a"]).toBe("1");
      expect(arr.openResponse(ah.status, ah.body).body.toString()).toBe("array");
    });
  });

  // kills: target bound as req.url (differs under a mount point)
  it("binds originalUrl when the middleware sits inside a mounted router", async () => {
    const router = express.Router();
    router.use(xwingHPKE({ keyring: ring, logger: new CapturingLogger() }));
    router.get("/x", (req, res) => {
      res.type("text").send(`url:${req.url}`);
    });
    const app = express();
    app.use("/api", router);
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    try {
      const { port } = server.address() as AddressInfo;
      const sealed = sealRequest(sk.publicKey, "GET", "/api/x?q=1");
      const answer = await rawHttp(port, "GET", "/api/x?q=1", sealed.headers);
      expect(sealed.openResponse(answer.status, answer.body).body.toString()).toBe("url:/x?q=1");
    } finally {
      server.close();
    }
  });

  // NA1: the real static-file bypass
  it("does not let express.static serve a file through an exempt dot-segment path", async () => {
    const dir = mkdtempSync(join(tmpdir(), "pqe-static-"));
    mkdirSync(join(dir, "public"));
    writeFileSync(join(dir, "secret.json"), '{"db_password":"hunter2"}');
    writeFileSync(join(dir, "public", "a.txt"), "open");
    const app = express();
    app.use(xwingHPKE({ keyring: ring, exemptPaths: ["/public"], logger: new CapturingLogger() }));
    app.use(express.static(dir));
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    try {
      const { port } = server.address() as AddressInfo;
      for (const target of ["/secret.json", "/public/../secret.json", "/public/%2e%2e/secret.json"]) {
        const answer = await rawHttp(port, "GET", target);
        expect(answer.status, target).toBe(400);
        expect(answer.raw.toString()).not.toContain("hunter2");
      }
      expect((await rawHttp(port, "GET", "/public/a.txt")).body.toString()).toBe("open");
    } finally {
      server.close();
      rmSync(dir, { recursive: true });
    }
  });

  // N14: unauthenticated bytes next to a header-form request never reach the app
  it("discards a raw body that accompanies a header-form request", async () => {
    await withServer({}, async (port) => {
      const sealed = sealRequest(sk.publicKey, "GET", "/rawstream");
      const answer = await rawHttp(port, "GET", "/rawstream", sealed.headers, Buffer.from("attacker bytes"));
      expect(sealed.openResponse(answer.status, answer.body).body.toString()).toBe("raw:0");
    });
  });

  it("discards a raw body that arrives after the middleware ran", async () => {
    await withServer({}, async (port) => {
      const sealed = sealRequest(sk.publicKey, "GET", "/rawstream");
      const answer = await new Promise<string>((resolve, reject) => {
        const socket = connect({ port, host: "127.0.0.1" });
        let data = "";
        socket.on("data", (c) => {
          data += c.toString("latin1");
        });
        socket.on("close", () => resolve(data));
        socket.on("error", reject);
        socket.write(
          `GET /rawstream HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 6\r\nPQE-Request: ${sealed.headers["PQE-Request"]}\r\n\r\nabc`,
        );
        setTimeout(() => socket.write("def"), 150);
      });
      const body = Buffer.from(answer.slice(answer.indexOf("\r\n\r\n") + 4), "latin1");
      expect(sealed.openResponse(200, body).body.toString()).toBe("raw:0");
    });
  });

  it("calls res.end callbacks on wrapped and unwrapped responses", async () => {
    await withServer({}, async (port, _logger, app) => {
      const get = sealRequest(sk.publicKey, "GET", "/endcb-get");
      await rawHttp(port, "GET", "/endcb-get", get.headers);
      expect(app.locals.endcb).toBe(true);
      app.locals.endcb = false;
      const head = sealRequest(sk.publicKey, "HEAD", "/endcb-get");
      await rawHttp(port, "HEAD", "/endcb-get", head.headers);
      expect(app.locals.endcb).toBe(true);
    });
  });

  it("logs an authenticated request whose inner JSON is invalid", async () => {
    const logger = new CapturingLogger();
    const app = buildApp({ keyring: ring, logger });
    const sealed = sealRequest(sk.publicKey, "POST", "/echo", '{"a":', "application/json");
    const res = await supertest(app).post("/echo").set(sealed.headers).send(sealed.body);
    expect(res.status).toBe(400);
    expect(logger.messages.join()).toContain("rejected encrypted request: invalid_format");
  });
});

// N2-8: a response that never ends is not buffered without bound
describe("express: response buffering stops at the limit", () => {
  it("answers 500 after maxResponseBytes and stops accepting writes", async () => {
    const sk = SecretKey.generate();
    const app = buildApp({ keyring: new Keyring([sk]), maxResponseBytes: 1000, logger: new CapturingLogger() });
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    try {
      const sealed = sealRequest(sk.publicKey, "GET", "/endless");
      const answer = await rawHttp((server.address() as AddressInfo).port, "GET", "/endless", sealed.headers);
      expect(answer.status).toBe(500);
      expect(answer.body.toString()).toBe("invalid encrypted request");
      // 3 writes cross the limit; the loop ends as soon as the response is finished
      expect(app.locals.endlessWrites).toBeLessThan(10);
    } finally {
      await new Promise((r) => server.close(r));
    }
  });
});

// N3-1, N3-2: the real socket is guarded, so no alias of it can put plaintext on the wire
describe("express: socket aliases", () => {
  it("refuses plaintext writes through req.client, the parser and _httpMessage", async () => {
    const sk = SecretKey.generate();
    const logger = new CapturingLogger();
    const app = buildApp({ keyring: new Keyring([sk]), logger });
    const server = app.listen(0, "127.0.0.1");
    await new Promise((r) => server.once("listening", r));
    const port = (server.address() as AddressInfo).port;
    try {
      for (const path of ["/alias/client", "/alias/parser", "/alias/httpmessage"]) {
        const sealed = sealRequest(sk.publicKey, "GET", path);
        const answer = await rawHttp(port, "GET", path, sealed.headers);
        expect(answer.raw.toString("latin1"), path).not.toContain("secret");
        expect(answer.status, path).toBe(500);
        expect(answer.body.toString(), path).toBe("invalid encrypted request");
      }
      expect(logger.messages.filter((m) => m.includes("socket_write"))).toHaveLength(3);
      // the next exchange, on a fresh connection, still works after the refusals
      const sealed = sealRequest(sk.publicKey, "GET", "/hello?x=ok");
      const ok = await rawHttp(port, "GET", "/hello?x=ok", sealed.headers);
      expect(sealed.openResponse(ok.status, ok.body).body.toString()).toBe("hello ok");
    } finally {
      await new Promise((r) => server.close(r));
    }
  });
});
