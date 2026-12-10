import { guard, XWingHPKEError } from "./errors.js";
import { type BytesLike, constants, handleOf, native, seconds, toBuffer, wellFormed } from "./internal.js";
import { Keyring } from "./keyring.js";
import { PublicKey } from "./keys.js";
import { MemoryReplayStore, type ReplayStore } from "./replay.js";

// Single source of truth: the core (Contract 01 A7, A10 and the HTTP defaults).
export const MEDIA_TYPE: string = constants.mediaType;
export const REQUEST_HEADER: string = constants.requestHeader;
export const DEFAULT_WINDOW_SECONDS: number = constants.defaultWindowSecs;
export const DEFAULT_MAX_BODY_BYTES: number = constants.defaultMaxBodyBytes;

type NativeClient = InstanceType<typeof native.NativeClientRequest>;
type NativeOpened = InstanceType<typeof native.NativeOpenedRequest>;
type NativePublic = InstanceType<typeof native.NativePublicKey>;
type NativeRing = InstanceType<typeof native.NativeKeyring>;

/** Content type and body of a decrypted message. */
export interface Content {
  contentType: string;
  body: Buffer;
}

/** A sealed client request. */
export interface SealedRequest {
  /** Headers to send: `Content-Type`, or `PQE-Request` for bodyless methods. */
  headers: Record<string, string>;
  /** Body to send; empty for bodyless methods. */
  body: Buffer;
  /** Decrypts the response to this request (usable once). */
  openResponse(status: number, body: BytesLike): Content;
}

/** Whether `method` is sent without a body (decided by the core). */
export function isBodyless(method: string): boolean {
  return native.NativeUtil.isBodyless(method);
}

/** Current Unix time in seconds. */
export function nowUnix(): number {
  return native.NativeUtil.nowUnix();
}

/**
 * Seals a request to `publicKey`. `target` is path plus `?query` exactly as sent.
 * `now` (Unix seconds) is for tests; it defaults to the current time.
 */
export function sealRequest(
  publicKey: PublicKey,
  method: string,
  target: string,
  body: BytesLike = Buffer.alloc(0),
  contentType = "application/octet-stream",
  now: number = native.NativeUtil.nowUnix(),
): SealedRequest {
  const pk = handleOf<NativePublic>(publicKey, PublicKey);
  const payload = toBuffer(body, "body");
  const bodyless = native.NativeUtil.isBodyless(method);
  if (bodyless && payload.length > 0) {
    throw new XWingHPKEError("invalid_argument", "bodyless methods cannot carry a body");
  }
  const at = seconds(now, "now");
  const client: NativeClient = guard(() =>
    native.NativeClientRequest.seal(
      pk,
      wellFormed(method, "method"),
      wellFormed(target, "target"),
      bodyless ? "" : wellFormed(contentType, "content type"),
      payload,
      at,
    ),
  );
  const q = client.request;
  return {
    headers: bodyless ? { [REQUEST_HEADER]: native.NativeUtil.encodeHeader(q) } : { "Content-Type": MEDIA_TYPE },
    body: bodyless ? Buffer.alloc(0) : q,
    openResponse(status, responseBody) {
      const r = toBuffer(responseBody, "body");
      const out = guard(() => client.openResponse(status, r));
      return { contentType: out.contentType, body: out.body };
    },
  };
}

/** Options of {@link openRequest}. */
export interface OpenRequestOptions {
  /** Server time in Unix seconds; defaults to now. */
  now?: number;
  /** Accepted clock skew; default 300. */
  windowSeconds?: number;
  /** Replay store; defaults to a process-wide in-memory store. */
  replayStore?: ReplayStore;
}

/** A decrypted request. */
export interface OpenedRequest extends Content {
  requestId: Buffer;
  timestamp: number;
  /** Encrypts the response with the status bound into the AAD (usable once). */
  sealResponse(status: number, contentType: string, body: BytesLike): Buffer;
}

let defaultStore: MemoryReplayStore | undefined;

function sharedStore(): MemoryReplayStore {
  defaultStore ??= new MemoryReplayStore();
  return defaultStore;
}

/**
 * Steps 1 to 4 of Contract 00 section 8: parse, window, key, decrypt. The replay check is
 * separate ({@link claimRequest}) so that callers can tell its failures from these.
 * @internal
 */
export function authenticateRequest(
  keyring: Keyring,
  method: string,
  target: string,
  request: BytesLike,
  now: number,
  window: number,
): OpenedRequest {
  const ring = handleOf<NativeRing>(keyring, Keyring);
  const q =
    typeof request === "string"
      ? guard(() => native.NativeUtil.decodeHeader(wellFormed(request, "request")))
      : toBuffer(request, "request");
  const opened: NativeOpened = guard(() =>
    native.NativeOpenedRequest.open(
      ring,
      wellFormed(method, "method"),
      wellFormed(target, "target"),
      q,
      seconds(now, "now"),
      seconds(window, "windowSeconds"),
    ),
  );
  return {
    contentType: opened.contentType,
    body: opened.body,
    requestId: opened.requestId,
    timestamp: opened.timestamp,
    sealResponse(status, contentType, body) {
      const b = toBuffer(body, "body");
      return guard(() => opened.sealResponse(status, contentType, b));
    },
  };
}

/**
 * Step 5: the replay store, with the core's TTL for the window. Anything the store throws
 * propagates unchanged; `false` (or any non-`true` answer) means a replay.
 * @internal
 */
export async function claimRequest(
  store: ReplayStore,
  requestId: Buffer,
  now: number,
  window: number,
): Promise<boolean> {
  const ttl = guard(() => native.NativeUtil.replayTtlSecs(window));
  const fresh: unknown = await store.checkAndStore(requestId, ttl, now);
  // a store answers with a real boolean; anything else is a store failure, never "not a replay"
  if (typeof fresh !== "boolean") throw new TypeError("replay store must return a boolean");
  return fresh;
}

/**
 * Server side, Contract 00 section 8 steps 1 to 5. `request` is the `Q` bytes, or the
 * `PQE-Request` header value (string).
 */
export async function openRequest(
  keyring: Keyring,
  method: string,
  target: string,
  request: BytesLike,
  options: OpenRequestOptions = {},
): Promise<OpenedRequest> {
  const now = seconds(options.now ?? native.NativeUtil.nowUnix(), "now");
  const window = seconds(options.windowSeconds ?? DEFAULT_WINDOW_SECONDS, "windowSeconds");
  const opened = authenticateRequest(keyring, method, target, request, now, window);
  if (!(await claimRequest(options.replayStore ?? sharedStore(), opened.requestId, now, window))) {
    throw new XWingHPKEError("replay_detected", "request id already seen");
  }
  return opened;
}
