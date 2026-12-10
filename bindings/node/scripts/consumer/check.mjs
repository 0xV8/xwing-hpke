// Run by the pack gate: import() every subpath, and check that the ESM and CJS entry points
// share one module instance (keys, errors, replay store).
import { createRequire } from "node:module";
import * as core from "xwing-hpke";
import { encryptedBytes, encryptedJson, encryptedText } from "xwing-hpke/drizzle";
import { xwingHPKE } from "xwing-hpke/express";
import fastifyDefault, { xwingHPKEPlugin } from "xwing-hpke/fastify";
import { createFetch, withXWingHPKE } from "xwing-hpke/fetch";
import { encryptedTransformer } from "xwing-hpke/typeorm";

const require = createRequire(import.meta.url);
const cjs = require("xwing-hpke");

const sk = core.SecretKey.generate();
const ring = new core.Keyring([sk]);
const plain = ring.decrypt(ring.encrypt("esm", ["a", 1], "c"), ["a", 1], "c").toString();

// an ESM key works in a CJS keyring, and the classes are the same
const mixed = new cjs.Keyring([sk]);
const mixedOk = mixed.decrypt(ring.encrypt("x")).toString() === "x";
const sameClasses = cjs.Keyring === core.Keyring && cjs.XWingHPKEError === core.XWingHPKEError;

// a request accepted through the ESM build is a replay for the CJS build
const sealed = core.sealRequest(sk.publicKey, "POST", "/r", "x", "text/plain");
await core.openRequest(ring, "POST", "/r", sealed.body);
let replay = "";
try {
  await cjs.openRequest(mixed, "POST", "/r", sealed.body);
} catch (err) {
  replay = `${err instanceof core.XWingHPKEError}:${err.code}`;
}
let code = "";
try {
  core.PublicKey.fromText("pqe1m:AAAA");
} catch (err) {
  code = `${err instanceof cjs.XWingHPKEError}:${err.code}`;
}
console.log(
  JSON.stringify({
    plain,
    code,
    mixedOk,
    sameClasses,
    replay,
    express: typeof xwingHPKE,
    fastify: typeof xwingHPKEPlugin === "function" && fastifyDefault === xwingHPKEPlugin ? "function" : "bad",
    fetch: [typeof withXWingHPKE, typeof createFetch],
    typeorm: typeof encryptedTransformer,
    drizzle: [typeof encryptedText, typeof encryptedBytes, typeof encryptedJson],
  }),
);
