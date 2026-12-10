import { request as httpRequest } from "node:http";
import { connect } from "node:net";

export interface RawAnswer {
  /** Every byte the server sent. */
  raw: Buffer;
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

function dechunk(data: Buffer): Buffer {
  const parts: Buffer[] = [];
  let at = 0;
  for (;;) {
    const eol = data.indexOf("\r\n", at);
    const size = Number.parseInt(data.subarray(at, eol).toString(), 16);
    if (size === 0) return Buffer.concat(parts);
    parts.push(data.subarray(eol + 2, eol + 2 + size));
    at = eol + 2 + size + 2;
  }
}

/** Sends one HTTP/1.1 request exactly as written (no URL normalisation) and returns the bytes received. */
export function rawHttp(
  port: number,
  method: string,
  target: string,
  headers: Record<string, string> = {},
  body: Buffer = Buffer.alloc(0),
): Promise<RawAnswer> {
  return new Promise((resolve, reject) => {
    const socket = connect({ port, host: "127.0.0.1" });
    const chunks: Buffer[] = [];
    let done = false;
    const finish = (): void => {
      if (done) return;
      done = true;
      const raw = Buffer.concat(chunks);
      const split = raw.indexOf("\r\n\r\n");
      const head = raw.subarray(0, split).toString("latin1").split("\r\n");
      const out: Record<string, string> = {};
      for (const line of head.slice(1)) {
        const colon = line.indexOf(":");
        out[line.slice(0, colon).toLowerCase()] = line.slice(colon + 1).trim();
      }
      let payload: Buffer = raw.subarray(split + 4);
      if (out["transfer-encoding"] === "chunked") payload = dechunk(payload);
      socket.destroy();
      resolve({ raw, status: Number(head[0]?.split(" ")[1]), headers: out, body: payload });
    };
    // a response is complete when its Content-Length arrived (a server may keep the connection open)
    const complete = (): boolean => {
      const raw = Buffer.concat(chunks);
      const split = raw.indexOf("\r\n\r\n");
      if (split < 0) return false;
      const match = /content-length:\s*(\d+)/i.exec(raw.subarray(0, split).toString("latin1"));
      const isHead = method === "HEAD";
      return match !== null && (isHead || raw.length - split - 4 >= Number(match[1]));
    };
    socket.on("data", (c: Buffer) => {
      chunks.push(c);
      if (complete()) finish();
    });
    socket.on("error", reject);
    socket.on("close", finish);
    const lines = [`${method} ${target} HTTP/1.1`, "Host: localhost", "Connection: close"];
    for (const [k, v] of Object.entries(headers)) lines.push(`${k}: ${v}`);
    if (body.length > 0) lines.push(`Content-Length: ${body.length}`);
    socket.write(Buffer.concat([Buffer.from(`${lines.join("\r\n")}\r\n\r\n`, "latin1"), body]));
  });
}

/** Sends a request body with `Transfer-Encoding: chunked` (no Content-Length), in two chunks. */
export function chunkedHttp(
  port: number,
  method: string,
  target: string,
  headers: Record<string, string>,
  body: Buffer,
): Promise<RawAnswer> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({
      port,
      host: "127.0.0.1",
      method,
      path: target,
      headers: { ...headers, "Transfer-Encoding": "chunked" },
    });
    req.on("response", (res) => {
      const parts: Buffer[] = [];
      res.on("data", (c: Buffer) => parts.push(c));
      res.on("end", () => {
        const out: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) out[k] = String(v);
        resolve({ raw: Buffer.concat(parts), status: res.statusCode ?? 0, headers: out, body: Buffer.concat(parts) });
      });
    });
    req.on("error", reject);
    const half = Math.floor(body.length / 2);
    req.write(body.subarray(0, half));
    req.end(body.subarray(half));
  });
}

/** Opens a request, writes part of the body and drops the connection. */
export function abortMidBody(port: number, target: string, headers: Record<string, string>): Promise<void> {
  return new Promise((resolve) => {
    const socket = connect({ port, host: "127.0.0.1" });
    socket.on("error", () => undefined);
    socket.on("close", () => resolve());
    const lines = [`POST ${target} HTTP/1.1`, "Host: localhost", "Content-Length: 5000"];
    for (const [k, v] of Object.entries(headers)) lines.push(`${k}: ${v}`);
    socket.write(`${lines.join("\r\n")}\r\n\r\npartial`);
    setTimeout(() => socket.destroy(), 50);
  });
}

/** A complete plaintext HTTP response, as an application would write it to a raw socket. */
export const plaintextResponse = (label: string): string =>
  `HTTP/1.1 200 OK\r\nContent-Length: ${label.length}\r\n\r\n${label}`;

/**
 * Sends raw bytes on one kept-alive connection (numbers are pauses in ms) and returns everything the
 * server sent within `ms`, as latin1 text: a client that reuses its connection, as browsers do.
 */
export function keepAliveWire(port: number, payloads: (string | number)[], ms = 400): Promise<string> {
  return new Promise((resolve) => {
    const socket = connect({ port, host: "127.0.0.1" });
    const got: Buffer[] = [];
    socket.on("data", (d: Buffer) => got.push(d));
    socket.on("error", () => undefined);
    socket.on("close", () => resolve(Buffer.concat(got).toString("latin1")));
    socket.on("connect", async () => {
      for (const p of payloads) {
        if (typeof p === "number") await new Promise((r) => setTimeout(r, p));
        else socket.write(p);
      }
      setTimeout(() => socket.destroy(), ms);
    });
  });
}

/** The status codes of the responses in a raw wire capture. */
export const statusesOf = (wire: string): string[] =>
  [...wire.matchAll(/HTTP\/1\.1 (\d{3})/g)].map((m) => m[1] as string);

/** A GET as raw HTTP/1.1 text (keep-alive), optionally with extra headers (an encrypted request's). */
export const rawGet = (path: string, headers: Record<string, string> = {}): string =>
  `GET ${path} HTTP/1.1\r\nHost: t\r\n${Object.entries(headers)
    .map(([k, v]) => `${k}: ${v}\r\n`)
    .join("")}\r\n`;

/**
 * Sends raw bytes on one connection and reports whether, and how soon, the server closed it
 * (within `boundMs`), with everything received.
 */
export function closeWatch(
  port: number,
  payload: string,
  boundMs: number,
): Promise<{ wire: string; closedByServer: boolean; elapsed: number }> {
  return new Promise((resolve) => {
    const socket = connect({ port, host: "127.0.0.1" });
    const got: Buffer[] = [];
    const start = Date.now();
    let closed = false;
    const done = (): void => {
      socket.destroy();
      resolve({ wire: Buffer.concat(got).toString("latin1"), closedByServer: closed, elapsed: Date.now() - start });
    };
    socket.on("data", (d: Buffer) => got.push(d));
    socket.on("error", () => undefined);
    socket.on("close", () => {
      closed = true;
      done();
    });
    socket.on("connect", () => socket.write(payload));
    setTimeout(done, boundMs);
  });
}
