import { guard, XWingHPKEError } from "./errors.js";
import {
  authenticateRequest,
  claimRequest,
  DEFAULT_MAX_BODY_BYTES,
  DEFAULT_WINDOW_SECONDS,
  MEDIA_TYPE,
  type OpenedRequest,
} from "./http.js";
import { constants, handleOf, native, seconds } from "./internal.js";
import { Keyring } from "./keyring.js";
import { MemoryReplayStore, type ReplayStore } from "./replay.js";

/** The well-known path of the public-key endpoint (Contract 01 A7). */
export const KEYS_PATH: string = constants.wellKnownPath;

/**
 * Whether the middleware removes a request header from the decrypted request: the core's
 * `STRIPPED_REQUEST_HEADERS` (A13: case-insensitive, `_` equals `-`; includes `PQE-Request`).
 * The core decides; no name is compared in TypeScript.
 */
export function isDroppedRequestHeader(name: string): boolean {
  return native.NativeUtil.isStrippedRequestHeader(name);
}

/** Response headers removed from every response to an encrypted request (A10), and the sendfile ones. */
const RESPONSE_HEADERS_TO_DROP: readonly string[] = [
  ...constants.strippedResponseHeaders,
  ...constants.sendfileHeaders,
];

/** Default for `maxResponseBytes` (Contract 02 section A): 16 MiB. */
export const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;

/** Warning sink; defaults to `console`. */
export interface Logger {
  warn(message: string): void;
}

/** Options shared by every HTTP adapter (Contract 02 section A). */
export interface XWingHPKEOptions {
  keyring: Keyring;
  /** Plaintext requests get 400. Default true. */
  requireEncryption?: boolean;
  /** Path prefixes that bypass encryption (matched on segment boundaries, see Contract 01 A9). Default none. */
  exemptPaths?: readonly string[];
  /** Accepted clock skew in seconds. Default 300. */
  windowSeconds?: number;
  /** Default: a new in-memory store. */
  replayStore?: ReplayStore;
  /** Bind method and request target into the AAD. Default true. */
  bindTarget?: boolean;
  /** Larger request bodies get 413. Default 16 MiB. */
  maxBodyBytes?: number;
  /**
   * A response body larger than this is not sealed: the client gets a plaintext 500. It bounds
   * the memory that anyone holding the public key can make the server use. Default 16 MiB.
   */
  maxResponseBytes?: number;
  /** Serve `GET /.well-known/xwing-hpke-keys`. Default false. */
  servePublicKeys?: boolean;
  logger?: Logger;
}

/** What an adapter must tell the guard about a request. */
export interface Incoming {
  method: string;
  /** Path plus `?query` exactly as the client sent it. */
  target: string;
  header(name: string): string | undefined;
  contentLength?: number | undefined;
  /** True when the framework marked the request as a protocol upgrade (`req.upgrade`). */
  upgrade?: boolean | undefined;
}

/** A reply the adapter must send instead of calling the application. */
export interface Reply {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

export type Outcome = { kind: "pass" } | { kind: "reply"; reply: Reply } | { kind: "opened"; opened: OpenedForApp };

/** What the application answered, as the guard needs to see it. */
export interface AppResponse {
  status: number;
  contentType: string;
  /** Value of a response header (lowercase name), if set. */
  header(name: string): string | undefined;
  body: Buffer;
}

/**
 * What an adapter must send for the application's response: remove `remove` (and everything
 * if `reset`), set `headers`, then send `body` (the application's own body when undefined).
 */
export interface Finished {
  status: number;
  headers: Record<string, string>;
  body: Buffer | undefined;
  remove: readonly string[];
  reset: boolean;
}

/** A decrypted request plus the means to encrypt the application's response. */
export interface OpenedForApp {
  contentType: string;
  body: Buffer;
  /** The most response bytes an adapter may buffer before it must call `fail("response_too_large")`. */
  maxResponseBytes: number;
  /** Decides, seals and never throws: failures become a plaintext 500 (see {@link REJECTION_BODY}). */
  finish(response: AppResponse): Finished;
  /** The 500 reply for a response that must not be sent as the application wrote it. */
  fail(reason: string): Finished;
  /** Logs that the application kept calling a response that was already refused (the calls do nothing). */
  ignored(what: string): void;
}

/** Thrown by an adapter's body reader when the body exceeds the limit. */
export class BodyTooLarge extends Error {
  constructor() {
    super("request body too large");
    this.name = "BodyTooLarge";
  }
}

/**
 * A reply the middleware generates itself (Contract 02): plaintext with `no-store`. A 503 says
 * `service unavailable`; every other status carries `REJECTION_BODY`, never the reason.
 */
const text = (status: number, extra: Record<string, string> = {}): Outcome => ({
  kind: "reply",
  reply: {
    status,
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...extra },
    body: Buffer.from(status === 503 ? "service unavailable" : constants.rejectionBody),
  },
});

function requireType(ok: boolean, message: string): void {
  if (!ok) throw new TypeError(`xwing-hpke: ${message}`);
}

function optionalBoolean(value: unknown, name: string, fallback: boolean): boolean {
  requireType(value === undefined || typeof value === "boolean", `${name} must be a boolean`);
  return (value as boolean | undefined) ?? fallback;
}

function integerAtLeast(value: unknown, min: number, name: string): number {
  requireType(
    typeof value === "number" && Number.isSafeInteger(value) && value >= min,
    `${name} must be an integer >= ${min}`,
  );
  return value as number;
}

/** Framework-independent request handling shared by the Express, Fastify and fetch adapters. */
export class Guard {
  readonly #keyring: Keyring;
  readonly #require: boolean;
  readonly #exempt: string[];
  readonly #window: number;
  readonly #store: ReplayStore;
  readonly #bind: boolean;
  readonly #max: number;
  readonly #maxResponse: number;
  readonly #serveKeys: boolean;
  readonly #logger: Logger;

  /** Validates every option; a bad option throws here, never per request. */
  constructor(options: XWingHPKEOptions) {
    requireType(typeof options === "object" && options !== null, "options are required");
    handleOf(options.keyring, Keyring);
    this.#keyring = options.keyring;
    this.#require = optionalBoolean(options.requireEncryption, "requireEncryption", true);
    this.#bind = optionalBoolean(options.bindTarget, "bindTarget", true);
    this.#serveKeys = optionalBoolean(options.servePublicKeys, "servePublicKeys", false);
    const exempt = options.exemptPaths ?? [];
    requireType(
      Array.isArray(exempt) && exempt.every((p) => typeof p === "string" && p.startsWith("/")),
      "exemptPaths must be an array of strings that start with /",
    );
    // An entry that the core's matcher can never match is a misconfiguration, caught here.
    for (const entry of exempt) {
      requireType(
        native.NativeUtil.isExemptPath(entry.replace(/\/+$/, "") || "/", [entry]),
        `exemptPaths entry ${JSON.stringify(entry)} can never match (no //, .., ?, # or %2f)`,
      );
    }
    this.#exempt = [...exempt];
    this.#window = seconds(options.windowSeconds ?? DEFAULT_WINDOW_SECONDS, "windowSeconds");
    this.#max = integerAtLeast(options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES, 1, "maxBodyBytes");
    this.#maxResponse = integerAtLeast(options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES, 1, "maxResponseBytes");
    const store = options.replayStore ?? new MemoryReplayStore();
    requireType(typeof store.checkAndStore === "function", "replayStore.checkAndStore must be a function");
    this.#store = store;
    const logger = options.logger ?? console;
    requireType(typeof logger.warn === "function", "logger.warn must be a function");
    this.#logger = logger;
  }

  /** Decides what to do with a request. `readBody` is called only for encrypted body requests. */
  async handle(req: Incoming, readBody: (limit: number) => Promise<Buffer>): Promise<Outcome> {
    const path = req.target.split("?", 1).join("");
    const method = req.method.toUpperCase();
    if (this.#serveKeys && path === KEYS_PATH) return this.#keysReply(method);

    const encrypted = native.NativeUtil.isEncryptedRequest(
      method,
      req.header("content-type") ?? null,
      req.header(constants.requestHeader) ?? null,
    );
    if (!encrypted) {
      if (this.#require && !native.NativeUtil.isExemptPath(path, this.#exempt)) return this.#plaintext();
      return { kind: "pass" };
    }

    // Never upgrade an encrypted request: an upgrade hands the connection to code that
    // writes plaintext to the socket. Refused before the app runs (Contract 02).
    if (req.upgrade === true || req.header("upgrade") !== undefined) {
      this.#warn("rejected encrypted request: upgrade_refused");
      return text(500);
    }

    let q: Buffer | string;
    try {
      if (native.NativeUtil.isBodyless(method)) {
        const header = req.header(constants.requestHeader) as string;
        if (header.length > this.#max) return this.#tooLarge();
        q = header;
      } else {
        if ((req.contentLength ?? 0) > this.#max) return this.#tooLarge();
        q = await readBody(this.#max);
      }
    } catch (err) {
      if (err instanceof BodyTooLarge) return this.#tooLarge();
      this.#warn("rejected encrypted request: body_read_error");
      return text(400);
    }

    const now = native.NativeUtil.nowUnix();
    let opened: OpenedRequest;
    try {
      opened = authenticateRequest(this.#keyring, method, this.#bind ? req.target : "", q, now, this.#window);
    } catch (err) {
      return this.#failure((err as XWingHPKEError).code);
    }
    let fresh: boolean;
    try {
      fresh = await claimRequest(this.#store, opened.requestId, now, this.#window);
    } catch (err) {
      return this.#storeFailure(err);
    }
    if (!fresh) return this.#failure("replay_detected");
    return { kind: "opened", opened: this.#forApp(method, opened) };
  }

  /** The reply for an authenticated request whose inner body the adapter cannot parse. */
  invalidInnerBody(): Reply {
    this.#warn("rejected encrypted request: invalid_format");
    return (this.#statusReply(400) as { reply: Reply }).reply;
  }

  #forApp(method: string, opened: OpenedRequest): OpenedForApp {
    const fail = (reason: string): Finished => {
      this.#warn(`response not sent: ${reason}`);
      return {
        status: 500,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", Connection: "close" },
        body: Buffer.from(constants.rejectionBody),
        remove: RESPONSE_HEADERS_TO_DROP,
        reset: true,
      };
    };
    return {
      contentType: opened.contentType,
      body: opened.body,
      maxResponseBytes: this.#maxResponse,
      fail,
      ignored: (what) => this.#warn(`ignored ${what} after the response was refused`),
      finish: (response) => {
        const { status } = response;
        if (status === 101) return fail("upgrade_refused");
        if (response.body.length > this.#maxResponse) return fail("response_too_large");
        if (constants.sendfileHeaders.some((name) => response.header(name) !== undefined))
          return fail("sendfile_header");
        if (!native.NativeUtil.wrapsResponse(method, status)) {
          return {
            status,
            headers: { "Cache-Control": "no-store", Connection: "close" },
            body: undefined,
            remove: RESPONSE_HEADERS_TO_DROP,
            reset: false,
          };
        }
        const encoding = response.header("content-encoding");
        if (encoding !== undefined && encoding.trim().toLowerCase() !== "identity") return fail("content_encoding");
        let sealed: Buffer;
        try {
          sealed = opened.sealResponse(status, response.contentType, response.body);
        } catch (err) {
          return fail((err as XWingHPKEError).code);
        }
        return {
          status,
          headers: { "Content-Type": MEDIA_TYPE, "Cache-Control": "no-store", Connection: "close" },
          body: sealed,
          remove: RESPONSE_HEADERS_TO_DROP,
          reset: false,
        };
      },
    };
  }

  #keysReply(method: string): Outcome {
    if (method !== "GET" && method !== "HEAD") {
      return text(405, { Allow: "GET, HEAD" });
    }
    const document = handleOf<InstanceType<typeof native.NativeKeyring>>(this.#keyring, Keyring).publicKeysDocument();
    return {
      kind: "reply",
      reply: {
        status: 200,
        headers: { "Content-Type": "application/json" },
        body: method === "HEAD" ? Buffer.alloc(0) : Buffer.from(document),
      },
    };
  }

  #warn(message: string): void {
    try {
      this.#logger.warn(`xwing-hpke: ${message}`);
    } catch {
      // a failing logger must not turn a rejection into a crash
    }
  }

  #plaintext(): Outcome {
    this.#warn("rejected plaintext request on a protected path");
    return text(400);
  }

  #tooLarge(): Outcome {
    this.#warn("rejected request body over the size limit");
    return text(413);
  }

  /** The reply for a failure while opening: the status comes from the core (A4). */
  #failure(code: string): Outcome {
    this.#warn(`rejected encrypted request: ${code}`);
    return this.#statusReply(guard(() => native.NativeUtil.httpStatus(code)));
  }

  /** A replay store that throws anything fails closed: 503, or 500 for `rng_failure`. */
  #storeFailure(err: unknown): Outcome {
    const code = err instanceof XWingHPKEError ? err.code : undefined;
    this.#warn(`replay store failed: ${code ?? (err instanceof Error ? err.name : "non_error")}`);
    return this.#statusReply(code === "rng_failure" ? 500 : 503);
  }

  /** The reason is logged, never sent to the client (Contract 00 section 8). */
  #statusReply(status: number): Outcome {
    return text(status);
  }
}

export { DEFAULT_MAX_BODY_BYTES };
