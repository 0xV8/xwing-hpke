// Runs inside a worker thread: hammers the native glue (crypto, errors, host-visible stores).
const { parentPort, workerData } = require("node:worker_threads");
const native = require("../../native.cjs");

const { keys, rounds } = workerData;
const ring = native.NativeKeyring.fromText(keys);
const store = new native.NativeMemoryReplayStore(100000);
const empty = Buffer.alloc(0);
let errors = 0;
for (let i = 0; i < rounds; i++) {
  const ct = ring.encrypt(Buffer.from(`m${i}`), empty, empty);
  if (ring.decrypt(ct, empty, empty).toString() !== `m${i}`) throw new Error("round trip");
  for (const bad of [
    () => ring.decrypt(Buffer.from("garbage"), empty, empty),
    () => ring.addText("sk sk"),
    () => ring.addWrappedText("nope"),
  ]) {
    try {
      bad();
    } catch (err) {
      if (typeof err.code !== "string") throw err;
      errors++;
    }
  }
  const id = Buffer.alloc(16);
  id.writeUInt32BE(i, 0);
  if (!store.checkAndStore(id, 10, 1000)) throw new Error("fresh id reported as replay");
  if (store.checkAndStore(id, 10, 1000)) throw new Error("replay not detected");
}
parentPort.postMessage({ errors });
