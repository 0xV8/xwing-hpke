import { Worker } from "node:worker_threads";
import { describe, expect, it } from "vitest";
import { SecretKey } from "../ts/src/index.js";

const script = new URL("./fixtures/worker.cjs", import.meta.url);

function runWorker(keys: string, rounds: number): Promise<{ errors: number }> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(script, { workerData: { keys, rounds } });
    worker.once("message", resolve);
    worker.once("error", reject);
    worker.once("exit", (code) => code === 0 || reject(new Error(`worker exited with ${code}`)));
  });
}

// Contract 02 "Locks and host callbacks": the glue holds no lock while it builds JS errors. Native
// objects cannot cross threads in Node, so each worker builds its own keyring from the same key
// text: this is a smoke test that two threads raising errors at the same time (error construction
// switches threads) neither deadlock nor crash. It cannot share one lock between threads.
describe("two threads", () => {
  it("encrypt, decrypt, raise errors and use replay stores concurrently without deadlock", async () => {
    const text = [SecretKey.generate().toText(), SecretKey.generate().toText()].join(" ");
    const timeout = new Promise<never>((_, reject) => setTimeout(() => reject(new Error("deadlock: timeout")), 30_000));
    const [a, b] = await Promise.race([Promise.all([runWorker(text, 300), runWorker(text, 300)]), timeout]);
    expect(a.errors).toBe(900);
    expect(b.errors).toBe(900);
  }, 60_000);
});
