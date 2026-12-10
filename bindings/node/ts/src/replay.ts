import { guard } from "./errors.js";
import { type BytesLike, handleOf, native, register, seconds, toBuffer } from "./internal.js";

/**
 * Remembers request ids until their time-to-live runs out. Called only after a request
 * decrypted successfully. Returns false when the id is a replay. May be asynchronous (Redis).
 * An id stored at time t is live while `now < t + ttlSeconds` (Contract 00 section 8).
 */
export interface ReplayStore {
  checkAndStore(requestId: Buffer, ttlSeconds: number, now: number): boolean | Promise<boolean>;
}

export const DEFAULT_REPLAY_CAPACITY = 100_000;

const MAX_CAPACITY = 2 ** 32 - 1;

type NativeStore = InstanceType<typeof native.NativeMemoryReplayStore>;

/** Process-local replay store backed by the core implementation. */
export class MemoryReplayStore implements ReplayStore {
  constructor(capacity: number = DEFAULT_REPLAY_CAPACITY) {
    if (seconds(capacity, "capacity") > MAX_CAPACITY) throw new TypeError("capacity is too large");
    register(
      this,
      guard(() => new native.NativeMemoryReplayStore(capacity)),
    );
  }

  checkAndStore(requestId: BytesLike, ttlSeconds: number, now: number): boolean {
    const id = toBuffer(requestId, "requestId");
    const [ttl, at] = [seconds(ttlSeconds, "ttlSeconds"), seconds(now, "now")];
    return guard(() => handleOf<NativeStore>(this, MemoryReplayStore).checkAndStore(id, ttl, at));
  }
}
