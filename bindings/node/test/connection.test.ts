import { type AddressInfo, connect } from "node:net";
import { serve } from "@hono/node-server";
import express from "express";
import Fastify from "fastify";
import { Hono } from "hono";
import { stream } from "hono/streaming";
import { describe, expect, it } from "vitest";
import { xwingHPKE } from "../ts/src/express.js";
import { xwingHPKEPlugin } from "../ts/src/fastify.js";
import { withXWingHPKE } from "../ts/src/fetch.js";
import { Keyring, SecretKey, sealRequest } from "../ts/src/index.js";
import { CapturingLogger } from "./http-suite.js";
import { closeWatch, keepAliveWire, rawGet, statusesOf } from "./raw.js";

// N4-1, N4-2, N4-3: an encrypted exchange owns its connection. The response closes it, the socket
// stays guarded until it is destroyed, and nothing the application does later can reach the wire.

const sk = SecretKey.generate();
const ring = new Keyring([sk]);
const sealed = (path: string): string => rawGet(path, sealRequest(sk.publicKey, "GET", path).headers);
const plain = (path: string): string => rawGet(path);
const secrets = (wire: string): string[] => [...wire.matchAll(/SECRET-[a-z0-9-]+/g)].map((m) => m[0]);

interface Target {
  port: number;
  logger: CapturingLogger;
  close(): Promise<void>;
}

async function expressApp(): Promise<Target> {
  const logger = new CapturingLogger();
  const app = express();
  app.use(xwingHPKE({ keyring: ring, exemptPaths: ["/public"], logger }));
  app.get("/late", (req, res) => {
    res.send("ok");
    setTimeout(() => req.socket.write("SECRET-late"), 50);
  });
  app.get("/beat", (req) => {
    let n = 0;
    const timer = setInterval(() => {
      req.socket.write(`SECRET-beat-${n++}`);
      if (n > 3) clearInterval(timer);
    }, 20);
  });
  app.get("/refused", (req, res) => {
    req.socket.write("SECRET-first");
    setTimeout(() => {
      res.set("X-Late", "1");
      res.json({ late: "SECRET-json" });
      res.append("X-Late", "2");
      res.appendHeader("X-Late", "3");
      res.setHeaders(new Headers({ "X-Late": "4" }));
      res.removeHeader("X-Late");
      res.writeHead(200).end("SECRET-chain");
      res.write("SECRET-write");
      res.end("SECRET-end");
    }, 30);
  });
  app.get("/slow", (_req, res) => {
    setTimeout(() => res.send("slow"), 120);
  });
  app.get("/fast", (_req, res) => res.send("fast"));
  app.get("/fast-writes", (req, res) => {
    req.socket.write("SECRET-pipelined");
    res.send("never");
  });
  app.get("/public/ping", (_req, res) => res.send("pong"));
  app.get("/nocontent", (_req, res) => res.status(204).end());
  app.get("/big", (req, res) => {
    res.type("application/octet-stream").send(Buffer.alloc(8 * 1024 * 1024, 7));
    setTimeout(() => req.socket.write("stray"), 100);
  });
  app.get("/public/slow", (_req, res) => {
    setTimeout(() => res.send("slow plain"), 100);
  });
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  return {
    port: (server.address() as AddressInfo).port,
    logger,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

async function fastifyApp(): Promise<Target> {
  const logger = new CapturingLogger();
  const app = Fastify();
  await app.register(xwingHPKEPlugin, { keyring: ring, exemptPaths: ["/public"], logger });
  app.get("/late", (request, reply) => {
    reply.send("ok");
    setTimeout(() => request.raw.socket.write("SECRET-late"), 50);
  });
  app.get("/beat", (request) => {
    let n = 0;
    const timer = setInterval(() => {
      request.raw.socket.write(`SECRET-beat-${n++}`);
      if (n > 3) clearInterval(timer);
    }, 20);
    return new Promise(() => undefined);
  });
  app.get("/refused", (request, reply) => {
    request.raw.socket.write("SECRET-first");
    setTimeout(() => {
      reply.header("X-Late", "1");
      reply.raw.setHeader("X-Late", "2");
      reply.raw.writeHead(200).end("SECRET-chain");
      reply.raw.write("SECRET-write");
      reply.raw.end("SECRET-end");
    }, 30);
    return new Promise(() => undefined);
  });
  app.get("/slow", async () => {
    await new Promise((r) => setTimeout(r, 120));
    return "slow";
  });
  app.get("/fast-writes", (request, reply) => {
    request.raw.socket.write("SECRET-pipelined");
    reply.send("never");
  });
  app.get("/public/ping", async () => "pong");
  app.get("/nocontent", async (_request, reply) => reply.code(204).send());
  app.get("/public/slow", async () => {
    await new Promise((r) => setTimeout(r, 100));
    return "slow plain";
  });
  await app.listen({ port: 0, host: "127.0.0.1" });
  return { port: (app.server.address() as AddressInfo).port, logger, close: () => app.close() };
}

async function honoApp(): Promise<Target> {
  const logger = new CapturingLogger();
  const app = new Hono();
  app.get("/late", (c) => {
    setTimeout(
      () => (c.env as { incoming: { socket: { write(s: string): void } } }).incoming.socket.write("SECRET-late"),
      50,
    );
    return c.text("ok");
  });
  app.get("/late-out", (c) => {
    setTimeout(() => (c.env as { outgoing: { end(s: string): void } }).outgoing.end("SECRET-late-out"), 0);
    return c.text("ok");
  });
  app.get("/stream-socket", (c) =>
    stream(c, async (s) => {
      await s.sleep(10);
      (c.env as { outgoing: { socket: { write(s: string): void } } }).outgoing.socket.write("SECRET-stream-socket");
      await s.write("streamed");
    }),
  );
  app.get("/stream-out", (c) =>
    stream(c, async (s) => {
      await s.sleep(10);
      (c.env as { outgoing: { write(s: string): void } }).outgoing.write("SECRET-stream-out");
      await s.write("streamed");
    }),
  );
  app.get("/slow", async (c) => {
    await new Promise((r) => setTimeout(r, 120));
    return c.text("slow");
  });
  app.get("/fast", (c) => c.text("fast"));
  app.get("/fast-writes", (c) => {
    (c.env as { incoming: { socket: { write(s: string): void } } }).incoming.socket.write("SECRET-pipelined");
    return c.text("never");
  });
  app.get("/public/ping", (c) => c.text("pong"));
  app.get("/nocontent", (c) => c.body(null, 204));
  app.get("/public/slow", async (c) => {
    await new Promise((r) => setTimeout(r, 100));
    return c.text("slow plain");
  });
  let streamRead = false;
  app.get("/refuse-stream", (c) => {
    (c.env as { incoming: { socket: { write(s: string): void } } }).incoming.socket.write("SECRET-refuse");
    // highWaterMark 0: `pull` runs only when somebody reads the body
    return new Response(
      new ReadableStream(
        {
          pull(controller) {
            streamRead = true;
            controller.close();
          },
        },
        { highWaterMark: 0 },
      ),
    );
  });
  app.get("/public/was-stream-read", (c) => c.text(String(streamRead)));
  const server = serve({
    fetch: withXWingHPKE(app.fetch, { keyring: ring, exemptPaths: ["/public"], logger }),
    port: 0,
    hostname: "127.0.0.1",
  });
  await new Promise((r) => server.once("listening", r));
  return {
    port: (server.address() as AddressInfo).port,
    logger,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

const apps: [string, () => Promise<Target>][] = [
  ["express", expressApp],
  ["fastify", fastifyApp],
  ["hono", honoApp],
];

async function withApp<T>(make: () => Promise<Target>, body: (t: Target) => Promise<T>): Promise<T> {
  const target = await make();
  try {
    return await body(target);
  } finally {
    await target.close();
  }
}

describe.each(apps)("%s: connection ownership", (name, make) => {
  it("closes the connection after an encrypted exchange and answers nothing else on it", async () => {
    await withApp(make, async ({ port }) => {
      const path = name === "hono" ? "/fast" : "/slow";
      const wire = await keepAliveWire(port, [sealed(path), 250, sealed(path)], 500);
      expect(statusesOf(wire)).toEqual(["200"]);
      expect(wire).toMatch(/connection: close/i);
    });
  });

  it("closes the connection after a response without a body too", async () => {
    await withApp(make, async ({ port }) => {
      const wire = await keepAliveWire(port, [sealed("/nocontent"), 150, sealed("/nocontent")], 400);
      expect(statusesOf(wire)).toEqual(["204"]);
      expect(wire).toMatch(/connection: close/i);
    });
  });

  it("keeps plaintext and exempt requests on keep-alive", async () => {
    await withApp(make, async ({ port }) => {
      const wire = await keepAliveWire(port, [plain("/public/ping"), 50, plain("/public/ping")], 300);
      expect(statusesOf(wire)).toEqual(["200", "200"]);
      expect(wire).not.toMatch(/connection: close/i);
    });
  });

  it("refuses a socket write 50 ms after the response (N4-1)", async () => {
    await withApp(make, async ({ port, logger }) => {
      const wire = await keepAliveWire(port, [sealed("/late")], 400);
      expect(secrets(wire)).toEqual([]);
      expect(statusesOf(wire)).toEqual(["200"]);
      // the response had been sent: the late write has nothing left to refuse
      expect(logger.messages.filter((m) => m.includes("response not sent"))).toEqual([]);
    });
  });

  it("refuses every beat of a heartbeat, not only the first (N4-1)", async () => {
    if (name === "hono") return;
    await withApp(make, async ({ port }) => {
      const wire = await keepAliveWire(port, [sealed("/beat")], 400);
      expect(secrets(wire)).toEqual([]);
      expect(statusesOf(wire)).toEqual(["500"]);
    });
  });

  it("does not let a pipelined second exchange write plaintext (N4-3)", async () => {
    await withApp(make, async ({ port }) => {
      const first = name === "hono" ? "/fast" : "/slow";
      // one TCP write holding two encrypted requests; the second writes to the socket
      const wire = await keepAliveWire(port, [sealed(first) + sealed("/fast-writes")], 500);
      // a refused write fails every exchange on the connection, which is then closed
      expect(secrets(wire)).toEqual([]);
      expect(statusesOf(wire)).toEqual(["500"]);
    });
  });

  // N5-1, N5-3 (R6): a plaintext request pipelined ahead of an encrypted one
  it.each(["/fast", "/fast-writes"])(
    "closes the connection, with no plaintext, when %s is pipelined behind a slow plaintext request",
    async (path) => {
      await withApp(make, async ({ port }) => {
        const { wire, closedByServer, elapsed } = await closeWatch(port, plain("/public/slow") + sealed(path), 4000);
        expect(secrets(wire)).toEqual([]);
        expect(closedByServer).toBe(true);
        expect(elapsed).toBeLessThan(3000);
      });
    },
  );

  it("answers a plaintext request on the same connection after a refusal, or closes it (C3)", async () => {
    if (name === "hono") return;
    await withApp(make, async ({ port }) => {
      const { wire, closedByServer } = await closeWatch(port, sealed("/fast-writes") + plain("/public/ping"), 2500);
      expect(secrets(wire)).toEqual([]);
      expect(wire).toMatch(/connection: close/i);
      expect(closedByServer).toBe(true);
    });
  });

  it("does not let a pipelined fast request overtake a slow one (N4-3)", async () => {
    if (name === "hono") return;
    await withApp(make, async ({ port }) => {
      const wire = await keepAliveWire(port, [sealed("/slow") + sealed("/fast-writes")], 500);
      expect(secrets(wire)).toEqual([]);
    });
  });
});

// N5-4: a stray write must not cut off a sealed body a slow client is still reading
describe("express: a stray socket write while a large sealed response drains", () => {
  it("delivers the whole 8 MiB body to a client that pauses for 1.5 s", async () => {
    await withApp(expressApp, async ({ port }) => {
      const request = sealRequest(sk.publicKey, "GET", "/big");
      const chunks: Buffer[] = [];
      const done = new Promise<void>((resolve) => {
        const socket = connect({ port, host: "127.0.0.1" });
        socket.on("error", () => undefined);
        socket.on("data", (d: Buffer) => chunks.push(d));
        socket.on("close", () => resolve());
        socket.on("connect", () => {
          socket.write(rawGet("/big", request.headers));
          socket.pause();
          setTimeout(() => socket.resume(), 1500);
        });
      });
      await done;
      const wire = Buffer.concat(chunks);
      const split = wire.indexOf("\r\n\r\n");
      const opened = request.openResponse(200, wire.subarray(split + 4));
      expect(opened.body.length).toBe(8 * 1024 * 1024);
      expect(opened.body.equals(Buffer.alloc(8 * 1024 * 1024, 7))).toBe(true);
    });
  }, 15000);
});

describe.each(apps.filter(([n]) => n !== "hono"))("%s: after a refusal (N4-2)", (_name, make) => {
  it("ignores every later call on the response, never throws, and keeps the process alive", async () => {
    await withApp(make, async ({ port, logger }) => {
      const wire = await keepAliveWire(port, [sealed("/refused")], 400);
      expect(secrets(wire)).toEqual([]);
      expect(statusesOf(wire)).toEqual(["500"]);
      expect(wire).toContain("invalid encrypted request");
      expect(wire).not.toContain("late");
      // the connection is already closed; the application's own late calls now run
      await new Promise((r) => setTimeout(r, 150));
      expect(logger.messages.filter((m) => m.includes("socket_write"))).toHaveLength(1);
      expect(logger.messages.filter((m) => m.includes("ignored call on the response"))).toHaveLength(1);
    });
  });
});

describe("hono: guards last through the body and the sealed send", () => {
  it("refuses a write from a timer right after the handler returned (N4-1)", async () => {
    await withApp(honoApp, async ({ port }) => {
      const wire = await keepAliveWire(port, [sealed("/late-out")], 300);
      expect(secrets(wire)).toEqual([]);
      expect(statusesOf(wire)).toEqual(["200"]);
    });
  });

  it("refuses socket and response writes made by a stream() callback (N4-1)", async () => {
    await withApp(honoApp, async ({ port, logger }) => {
      for (const path of ["/stream-socket", "/stream-out"]) {
        const wire = await keepAliveWire(port, [sealed(path)], 300);
        expect(secrets(wire), path).toEqual([]);
        expect(statusesOf(wire), path).toEqual(["500"]);
        expect(wire, path).not.toContain("streamed");
      }
      expect(logger.messages.filter((m) => m.includes("response not sent"))).toHaveLength(2);
    });
  });

  it("answers a pipelined fast request that follows a slow one on the same connection", async () => {
    await withApp(honoApp, async ({ port }) => {
      const wire = await keepAliveWire(port, [sealed("/slow") + sealed("/fast")], 500);
      expect(secrets(wire)).toEqual([]);
      expect(statusesOf(wire)).toEqual(["200"]);
    });
  });
});

describe("hono: guards on an env of its own", () => {
  const fakeSocket = () => {
    const writes: unknown[] = [];
    return { writes, write: (c: unknown) => writes.push(c), end: () => undefined };
  };

  it("guards the incoming socket even when it is not the outgoing one (N3-1)", async () => {
    const incoming = fakeSocket();
    const outgoing = fakeSocket();
    const env = {
      incoming: { headers: {}, rawHeaders: [], socket: incoming },
      outgoing: { socket: outgoing },
    };
    const logger = new CapturingLogger();
    const handler = withXWingHPKE(
      (_request, e: typeof env) => {
        e.incoming.socket.write("SECRET-incoming");
        return new Response("ok");
      },
      { keyring: ring, logger },
    );
    const sealedReq = sealRequest(sk.publicKey, "GET", "/x");
    const answer = await handler(new Request("http://t/x", { headers: sealedReq.headers }), env);
    expect(answer.status).toBe(500);
    expect(incoming.writes).toEqual([]);
    expect(logger.messages.join()).toContain("socket_write");
  });

  it("does not read the body of a response that was already refused", async () => {
    await withApp(honoApp, async ({ port }) => {
      const wire = await keepAliveWire(port, [sealed("/refuse-stream")], 300);
      expect(secrets(wire)).toEqual([]);
      expect(statusesOf(wire)).toEqual(["500"]);
      const after = await keepAliveWire(port, [plain("/public/was-stream-read")], 300);
      expect(after).toContain("false");
    });
  });
});
