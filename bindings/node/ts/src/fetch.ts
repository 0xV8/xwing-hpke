import { randomBytes } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { XWingHPKEError } from "./errors.js";
import {
  BodyTooLarge,
  type Finished,
  Guard,
  isDroppedRequestHeader,
  type OpenedForApp,
  type XWingHPKEOptions,
} from "./guard.js";
import { sealRequest } from "./http.js";
import { native } from "./internal.js";
import { PublicKey } from "./keys.js";
import { applyInnerHeaders, guardResponse, guardSocket, type ResponseGuard, SEND_HEADER } from "./raw.js";

export type { XWingHPKEOptions } from "./guard.js";

type Fetch = (request: Request, ...rest: never[]) => Response | Promise<Response>;

/** Options of {@link withXWingHPKE}. */
export interface FetchAdapterOptions extends XWingHPKEOptions {
  /**
   * The request target as the client sent it. The default is `env.incoming.url` under
   * `@hono/node-server` and the (normalised) URL path plus query elsewhere.
   */
  target?: (request: Request, env: unknown) => string | undefined;
}

function rawTarget(request: Request, env: unknown): string {
  const incoming = (env as { incoming?: { url?: unknown } } | undefined)?.incoming?.url;
  if (typeof incoming === "string" && incoming.startsWith("/")) return incoming;
  const url = new URL(request.url);
  return `${url.pathname}${url.search}`;
}

async function readLimited(body: ReadableStream<Uint8Array> | null, limit: number): Promise<Buffer> {
  if (body === null) return Buffer.alloc(0);
  const chunks: Buffer[] = [];
  let size = 0;
  const reader = body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return Buffer.concat(chunks);
    size += value.length;
    if (size > limit) {
      await reader.cancel();
      throw new BodyTooLarge();
    }
    chunks.push(Buffer.from(value));
  }
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null;

/**
 * `@hono/node-server` hands the handler its real Node request and response (`env.incoming`,
 * `env.outgoing`, also under `env.server`). For an encrypted request those objects themselves
 * are guarded for the whole exchange: the request shows the decrypted headers in every view,
 * the response refuses writes and header changes, and their one socket refuses writes (so every
 * alias of any of them is covered). `env` is passed on unchanged. The returned function arms
 * the guarded responses for the sealed body and returns the headers that let it through.
 */
function guardEnv(
  env: unknown,
  opened: OpenedForApp,
  refuse: (reason: string) => void,
): (body: Buffer) => Record<string, string> {
  const responses: ResponseGuard[] = [];
  const nonce = randomBytes(16).toString("hex");
  const visit = (holder: unknown): void => {
    if (!isObject(holder)) return;
    const { incoming, outgoing } = holder;
    if (isObject(incoming)) {
      if (isObject(incoming.headers) && Array.isArray(incoming.rawHeaders))
        applyInnerHeaders(incoming as unknown as IncomingMessage, opened);
      guardSocket(incoming.socket, () => refuse("socket_write"));
    }
    if (isObject(outgoing)) {
      const allow = guardSocket(outgoing.socket, () => refuse("socket_write"));
      responses.push(guardResponse(outgoing, refuse, allow));
    }
    if (holder === env) visit(holder.server);
  };
  visit(env);
  return (body) => {
    for (const response of responses) response.arm(nonce, body);
    const headers: Record<string, string> = responses.length === 0 ? {} : { [SEND_HEADER]: nonce };
    return headers;
  };
}

/** Reads a response body; the limit is the one thing that stops a large body from filling memory. */
async function readResponse(response: Response, limit: number): Promise<Buffer> {
  const declared = Number(response.headers.get("content-length") ?? 0);
  if (declared > limit) throw new BodyTooLarge();
  return readLimited(response.body, limit);
}

function toResponse(status: number, headers: Record<string, string>, body: Buffer): Response {
  return new Response(new Uint8Array(body), { status, headers });
}

/**
 * Wraps a Web-standard `(Request) => Response` handler (Hono, Next.js route handlers, Bun,
 * Deno). The handler sees the decrypted request; its response is buffered and encrypted.
 * Extra arguments (for example Hono's `env`) are passed on to the handler; under
 * `@hono/node-server` the real `env.incoming` and `env.outgoing` (and their socket) are guarded
 * while the handler runs: writes are refused and answered with a plaintext 500, so the handler
 * cannot write plaintext around the sealing.
 */
export function withXWingHPKE(
  handler: Fetch,
  options: FetchAdapterOptions,
): (request: Request, ...rest: unknown[]) => Promise<Response> {
  const guard = new Guard(options);
  const targetOf = options.target;
  return async (request, ...rest) => {
    const length = request.headers.get("content-length");
    const outcome = await guard.handle(
      {
        method: request.method,
        target: targetOf?.(request, rest[0]) ?? rawTarget(request, rest[0]),
        header: (name) => request.headers.get(name) ?? undefined,
        contentLength: length === null ? undefined : Number(length),
      },
      (limit) => readLimited(request.body, limit),
    );
    if (outcome.kind === "pass")
      return (handler as (...a: unknown[]) => Response | Promise<Response>)(request, ...rest);
    if (outcome.kind === "reply") return toResponse(outcome.reply.status, outcome.reply.headers, outcome.reply.body);
    const { opened } = outcome;
    const headers = new Headers(request.headers);
    for (const name of [...headers.keys()]) if (isDroppedRequestHeader(name)) headers.delete(name);
    headers.delete("content-length");
    if (opened.contentType === "") headers.delete("content-type");
    else headers.set("content-type", opened.contentType);
    const inner = new Request(request.url, {
      method: request.method,
      headers,
      ...(native.NativeUtil.isBodyless(request.method) ? {} : { body: new Uint8Array(opened.body) }),
    });
    let refused: string | undefined;
    const arm = guardEnv(rest[0], opened, (reason) => {
      refused ??= reason;
    });
    // A handler that throws, or a body that cannot be read, is a sealing failure (Contract 02):
    // answered with the plaintext 500, never left to the server's own error response.
    let response = new Response(null);
    try {
      response = await (handler as (...a: unknown[]) => Response | Promise<Response>)(inner, ...rest);
    } catch {
      refused ??= "handler_error";
    }
    // The response body is read with the guards still in place: a stream callback runs now.
    let plain: Buffer = Buffer.alloc(0);
    if (refused === undefined) {
      try {
        plain = await readResponse(response, opened.maxResponseBytes);
      } catch (err) {
        refused = err instanceof BodyTooLarge ? "response_too_large" : "response_read_error";
      }
    }
    // a write made while the body was read refuses the response as well
    const reason = refused as string | undefined;
    const finished: Finished =
      reason === undefined
        ? opened.finish({
            status: response.status,
            contentType: response.headers.get("content-type") ?? "",
            header: (name) => response.headers.get(name) ?? undefined,
            body: plain,
          })
        : opened.fail(reason);
    const out = new Headers(finished.reset ? undefined : response.headers);
    for (const name of finished.remove) out.delete(name);
    for (const [name, value] of Object.entries(finished.headers)) out.set(name, value);
    if (finished.body === undefined) {
      for (const [name, value] of Object.entries(arm(Buffer.alloc(0)))) out.set(name, value);
      return new Response(null, { status: finished.status, headers: out });
    }
    out.set("Content-Length", String(finished.body.length));
    for (const [name, value] of Object.entries(arm(finished.body))) out.set(name, value);
    return new Response(new Uint8Array(finished.body), { status: finished.status, headers: out });
  };
}

/** Options of {@link createFetch}. */
export interface CreateFetchOptions {
  /** Server public key. */
  publicKey: PublicKey | string;
  /** Underlying fetch; defaults to the global one. */
  fetch?: typeof fetch;
}

/**
 * A `fetch` that encrypts requests to `publicKey` and decrypts the responses.
 *
 * - A response to an encrypted request must itself be encrypted. A plaintext response is
 *   accepted only when the core says the server would not wrap it (HEAD, 1xx, 204, 205, 304)
 *   or when the status is >= 400; anything else is `invalid_format` (a man in the middle could
 *   otherwise forge it).
 * - Redirects are never followed (the `Location` header is not authenticated): a 3xx answer
 *   is decrypted and returned. `signal` and the other request options are forwarded.
 */
export function createFetch(options: CreateFetchOptions): typeof fetch {
  const key = typeof options.publicKey === "string" ? PublicKey.fromText(options.publicKey) : options.publicKey;
  const base = options.fetch ?? globalThis.fetch;
  return async (input, init) => {
    const request = new Request(input as RequestInfo, init);
    const url = new URL(request.url);
    const body = Buffer.from(await request.arrayBuffer());
    const sealed = sealRequest(
      key,
      request.method,
      `${url.pathname}${url.search}`,
      body,
      request.headers.get("content-type") ?? "application/octet-stream",
    );
    const headers = new Headers(request.headers);
    headers.delete("content-length");
    headers.delete("content-type");
    for (const [name, value] of Object.entries(sealed.headers)) headers.set(name, value);
    const outgoing = new Request(request, {
      headers,
      redirect: "manual",
      ...(sealed.body.length > 0 ? { body: new Uint8Array(sealed.body) } : { body: null }),
    });
    const response = await base(outgoing);
    if (!native.NativeUtil.isMediaType(response.headers.get("content-type") ?? "")) {
      const { status } = response;
      if (status >= 400 || !native.NativeUtil.wrapsResponse(request.method.toUpperCase(), status)) return response;
      throw new XWingHPKEError("invalid_format", "response to an encrypted request was not encrypted");
    }
    const plain = sealed.openResponse(response.status, Buffer.from(await response.arrayBuffer()));
    const out = new Headers(response.headers);
    out.delete("content-length");
    if (plain.contentType === "") out.delete("content-type");
    else out.set("content-type", plain.contentType);
    return new Response(new Uint8Array(plain.body), { status: response.status, headers: out });
  };
}
