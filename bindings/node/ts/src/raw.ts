import type { IncomingMessage, ServerResponse } from "node:http";
import type { Socket } from "node:net";
import { type Finished, isDroppedRequestHeader, type OpenedForApp } from "./guard.js";

type Callback = () => void;

const isFunction = (value: unknown): value is Callback => typeof value === "function";

function toBuffer(chunk: unknown, encoding: unknown): Buffer {
  if (Buffer.isBuffer(chunk)) return chunk;
  if (chunk instanceof Uint8Array) return Buffer.from(chunk);
  return Buffer.from(String(chunk), typeof encoding === "string" ? (encoding as BufferEncoding) : "utf8");
}

function headerValue(res: ServerResponse, name: string): string | undefined {
  const value = res.getHeader(name);
  return value === undefined ? undefined : String(value);
}

type Refuse = (reason: string) => void;
type AnyFn = (...args: unknown[]) => unknown;

/** Replaces methods of a real object by `replacements`. Only methods the object really has are replaced. */
function patchInstance(target: object, replacements: Record<string, AnyFn>): void {
  for (const [name, replacement] of Object.entries(replacements)) {
    if (typeof (target as Record<string, unknown>)[name] !== "function") continue;
    Object.defineProperty(target, name, { configurable: true, writable: true, value: replacement });
  }
}

/**
 * Methods of a socket through which an application puts bytes on the wire, and whether a call
 * carries data. `end()` without data only closes the connection, which Node itself does when the
 * client leaves.
 */
const SOCKET_WRITERS: Record<string, (args: unknown[]) => boolean> = {
  write: () => true,
  end: (args) => args[0] !== undefined && args[0] !== null && typeof args[0] !== "function",
};

/** Runs a function with the writers of the guarded socket open: the adapter's own sends. */
export type Allow = <T>(fn: () => T) => T;

/**
 * How often, after a refused write, the socket is checked for being stuck. The refusal is answered
 * with a 500 that closes the connection; when nothing can send that answer (a plaintext response
 * from an earlier pipelined request still owns the socket, and Node's own write of it was the one
 * refused) the socket is destroyed, so the client sees a close and never a hang. A socket that
 * still has data queued (a sealed response the client is reading slowly) is left to drain.
 */
export const CLOSE_AFTER_REFUSAL_MS = 250;

interface SocketState {
  closing?: NodeJS.Timeout;
  /** One entry per encrypted exchange on the socket: what a refused write does to it. */
  exchanges: Set<() => void>;
  open: number;
}

const guarded = new WeakMap<object, SocketState>();

/**
 * Guards the real socket instance, not a view of it: every alias that reaches the same object
 * (`req.socket`, `req.client`, `res.connection`, `socket.parser.socket`, `socket._httpMessage.socket`,
 * `env.outgoing.req.socket`) is covered, whatever path the application took to get there.
 * The guard is installed once per socket and stays until the socket is destroyed: an encrypted
 * exchange always closes its connection, so there is nothing to give back. A refused write calls
 * `onWrite` for every exchange on the socket; a write that arrives when none is active is
 * dropped without effect. The deliberate use of Node's private internals (for example
 * `net.Socket.prototype.write.call(socket, ...)`) cannot be stopped in process.
 */
export function guardSocket(socket: unknown, onWrite: () => void): Allow {
  if (typeof socket !== "object" || socket === null) return (fn) => fn();
  let state = guarded.get(socket);
  if (state === undefined) {
    const created: SocketState = { exchanges: new Set(), open: 0 };
    state = created;
    guarded.set(socket, created);
    const refusing: Record<string, AnyFn> = {};
    for (const [name, carriesData] of Object.entries(SOCKET_WRITERS)) {
      const original = (socket as Record<string, unknown>)[name];
      refusing[name] = function (this: unknown, ...args: unknown[]) {
        if (created.open > 0 || !carriesData(args)) return (original as AnyFn).apply(this, args);
        for (const refuse of [...created.exchanges]) refuse();
        if (created.closing === undefined) {
          const target = socket as Partial<Socket>;
          const timer = setInterval(() => {
            if ((target.writableLength ?? 0) === 0) target.destroy?.();
          }, CLOSE_AFTER_REFUSAL_MS);
          timer.unref();
          created.closing = timer;
          target.once?.("close", () => clearInterval(timer));
        }
        return false;
      };
    }
    patchInstance(socket, refusing);
  }
  const own = state;
  own.exchanges.add(onWrite);
  return (fn) => {
    own.open++;
    try {
      return fn();
    } finally {
      own.open--;
    }
  };
}

/** Interim responses are dropped silently, as the sealing layer does for Express and Fastify. */
const INTERIM = ["writeEarlyHints", "writeProcessing"];

/** Methods of a `ServerResponse` that write to it or change what it will send. */
const RESPONSE_WRITERS = [
  "writeHead",
  "write",
  "end",
  "flushHeaders",
  "setHeader",
  "appendHeader",
  "setHeaders",
  "removeHeader",
  "writeContinue",
  "addTrailers",
];

/** The header that marks the one sealed response `@hono/node-server` sends; removed before it is written. */
export const SEND_HEADER = "x-pqe-send";

/** What a guarded `ServerResponse` is told about the sealed response that may be sent. */
export interface ResponseGuard {
  /** Allows exactly `body` to be written, in the `writeHead` that carries `nonce` in {@link SEND_HEADER}. */
  arm(nonce: string, body: Buffer): void;
}

const bytesOf = (chunk: unknown): Buffer | undefined =>
  Buffer.isBuffer(chunk) ? chunk : chunk instanceof Uint8Array ? Buffer.from(chunk) : undefined;

/**
 * Guards the real `ServerResponse` that `@hono/node-server` hands to the handler (`env.outgoing`).
 * Every write or header change by the application is refused (`refuse("raw_write")`), for the
 * whole exchange, and interim responses are dropped. The only way through is the sealed response:
 * after `arm`, the `writeHead` that carries the nonce, and then only the armed bytes, pass.
 */
export function guardResponse(res: object, refuse: Refuse, allow: Allow): ResponseGuard {
  const original = res as unknown as Record<string, AnyFn>;
  const real = (name: string): AnyFn => original[name] as AnyFn;
  const replacements: Record<string, AnyFn> = {};
  const refused = (): boolean => {
    refuse("raw_write");
    return false;
  };
  for (const name of RESPONSE_WRITERS) replacements[name] = refused;
  for (const name of INTERIM) replacements[name] = () => undefined;
  let armed: { nonce: string; body: Buffer; pos: number } | undefined;
  let sending = false;
  const accept = (chunk: unknown): boolean => {
    const bytes = bytesOf(chunk);
    const sealed = armed;
    if (!sending || sealed === undefined || bytes === undefined) return false;
    if (!bytes.equals(sealed.body.subarray(sealed.pos, sealed.pos + bytes.length))) return false;
    sealed.pos += bytes.length;
    return true;
  };
  const writeHead = real("writeHead");
  const write = real("write");
  const end = real("end");
  const flushHeaders = real("flushHeaders");
  replacements.writeHead = function (this: unknown, status: unknown, ...rest: unknown[]) {
    const headers = rest.find((v) => typeof v === "object" && v !== null && !Array.isArray(v)) as
      | Record<string, unknown>
      | undefined;
    if (armed === undefined || sending || headers?.[SEND_HEADER] !== armed.nonce) return refused();
    sending = true;
    const { [SEND_HEADER]: _marker, ...clean } = headers as Record<string, unknown>;
    return allow(() => writeHead.call(res, status, clean));
  };
  replacements.write = (chunk: unknown, ...rest: unknown[]) =>
    accept(chunk) ? allow(() => write.call(res, chunk, ...rest)) : refused();
  replacements.end = (chunk?: unknown, ...rest: unknown[]) => {
    const empty = chunk === undefined || chunk === null || typeof chunk === "function";
    return sending && (empty || accept(chunk)) ? allow(() => end.call(res, chunk, ...rest)) : refused();
  };
  replacements.flushHeaders = () => (sending ? allow(() => flushHeaders.call(res)) : refused());
  patchInstance(res, replacements);
  return {
    arm: (nonce, body) => {
      armed = { nonce, body, pos: 0 };
    },
  };
}

const REPLACED_HEADERS = new Set(["transfer-encoding", "content-type", "content-length"]);

/** Request headers that a decrypted request does not carry over from the envelope. */
const isOuterHeader = (name: string): boolean =>
  REPLACED_HEADERS.has(name.toLowerCase()) || isDroppedRequestHeader(name);

/**
 * `rawHeaders` of a decrypted request: the outer headers of the envelope are removed and the
 * inner Content-Type and Content-Length are put in their place, as in `headers`.
 */
export function innerRawHeaders(raw: readonly string[], contentType: string, length: number): string[] {
  const out: string[] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) {
    if (!isOuterHeader(raw[i] as string)) out.push(raw[i] as string, raw[i + 1] as string);
  }
  if (contentType !== "") out.push("Content-Type", contentType);
  out.push("Content-Length", String(length));
  return out;
}

/** `headersDistinct` for a raw header list (names lowercased). */
function distinctHeaders(raw: readonly string[]): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const name = (raw[i] as string).toLowerCase();
    out[name] = [...(out[name] ?? []), raw[i + 1] as string];
  }
  return out;
}

/** Makes `req.headers` and `req.rawHeaders` show the decrypted request (Contract 02, every header view). */
export function applyInnerHeaders(req: IncomingMessage, opened: { contentType: string; body: Buffer }): void {
  for (const name of Object.keys(req.headers)) if (isOuterHeader(name)) delete req.headers[name];
  if (opened.contentType !== "") req.headers["content-type"] = opened.contentType;
  req.headers["content-length"] = String(opened.body.length);
  req.rawHeaders = innerRawHeaders(req.rawHeaders, opened.contentType, opened.body.length);
  // Node derives `headersDistinct` from `rawHeaders` and a private count of the original
  // header lines, which no longer matches: set the value directly.
  Object.defineProperty(req, "headersDistinct", {
    configurable: true,
    enumerable: true,
    value: distinctHeaders(req.rawHeaders),
  });
}

/**
 * Buffers everything the application writes to `res`, however it writes it (`write`, `end`,
 * `writeHead`, pipes, `sendFile`), then sends what `opened.finish` says. Direct writes to the
 * socket, through any alias of it, are refused and answered with a 500
 * (Contract 02, "No plaintext bypass"). The sealed response closes the connection, and the
 * socket stays guarded until it is destroyed, so nothing the application does later can
 * reach the wire. After a refusal every later call on `res` does nothing.
 */
export function sealNodeResponse(req: IncomingMessage, res: ServerResponse, opened: OpenedForApp): void {
  const real = {
    write: res.write,
    writeHead: res.writeHead,
    end: res.end,
    flushHeaders: res.flushHeaders,
    writeEarlyHints: res.writeEarlyHints,
    writeProcessing: res.writeProcessing,
  };
  const chunks: Buffer[] = [];
  let buffered = 0;
  let sent = false;
  const allow = guardSocket(req.socket, () => refuse("socket_write"));

  const buffer = (chunk: Buffer): void => {
    buffered += chunk.length;
    if (buffered > opened.maxResponseBytes) {
      refuse("response_too_large");
      return;
    }
    chunks.push(chunk);
  };

  const restore = (): void => {
    Object.assign(res, real);
  };

  const send = (finished: Finished, plain: Buffer, callback?: Callback): void => {
    sent = true;
    for (const name of finished.reset ? res.getHeaderNames() : finished.remove) res.removeHeader(name);
    for (const [name, value] of Object.entries(finished.headers)) res.setHeader(name, value);
    const body = finished.body ?? plain;
    if (finished.body !== undefined) res.setHeader("Content-Length", body.length);
    res.statusCode = finished.status;
    allow(() => (real.end as AnyFn).call(res, body, callback));
  };

  // After a refusal the application keeps running, and anything it does to the response is
  // logged once and ignored: it must neither reach the wire nor throw.
  let logged = false;
  const ignore = (): ServerResponse => {
    if (!logged) opened.ignored("call on the response");
    logged = true;
    return res;
  };
  const refuse = (reason: string): void => {
    if (sent) return;
    restore();
    send(opened.fail(reason), Buffer.alloc(0));
    patch();
    patchInstance(res, { setHeader: ignore, appendHeader: ignore, setHeaders: ignore, removeHeader: ignore });
  };

  const swallow = (...args: unknown[]): boolean => {
    for (const fn of args) if (isFunction(fn)) fn();
    return true;
  };

  const patch = (): void => {
    res.writeHead = ((status: number, ...rest: unknown[]) => {
      if (sent) return ignore();
      res.statusCode = status;
      const headers = rest.find((v) => typeof v === "object" && v !== null) as
        | Record<string, string | string[]>
        | string[]
        | undefined;
      const pairs: [string, string | string[]][] = Array.isArray(headers)
        ? Array.from({ length: headers.length >> 1 }, (_, i): [string, string] => [
            headers[2 * i] as string,
            headers[2 * i + 1] as string,
          ])
        : Object.entries(headers ?? {});
      for (const [name, value] of pairs) res.setHeader(name, value);
      return res;
    }) as typeof res.writeHead;
    res.write = ((chunk: unknown, encoding?: unknown, cb?: unknown) => {
      if (sent) ignore();
      else buffer(toBuffer(chunk, encoding));
      return swallow(encoding, cb);
    }) as typeof res.write;
    // Early bytes (flushed headers, 1xx interim responses) would reveal the plaintext response.
    res.flushHeaders = () => undefined;
    res.writeEarlyHints = ((_hints: unknown, cb?: unknown) => {
      swallow(cb);
    }) as typeof res.writeEarlyHints;
    res.writeProcessing = ((cb?: unknown) => {
      swallow(cb);
    }) as typeof res.writeProcessing;
    res.end = ((chunk?: unknown, encoding?: unknown, cb?: unknown) => {
      const callback = [chunk, encoding, cb].find(isFunction);
      if (sent) {
        callback?.();
        return ignore();
      }
      if (chunk !== undefined && chunk !== null && !isFunction(chunk)) buffer(toBuffer(chunk, encoding));
      if (sent) {
        callback?.();
        return res;
      }
      const plain = Buffer.concat(chunks);
      let finished: Finished;
      try {
        finished = opened.finish({
          status: res.statusCode,
          contentType: headerValue(res, "content-type") ?? "",
          header: (name) => headerValue(res, name),
          body: plain,
        });
      } finally {
        restore();
      }
      send(finished, plain, callback);
      return res;
    }) as typeof res.end;
  };
  patch();
}
