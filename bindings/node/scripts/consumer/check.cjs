// Run by the pack gate inside a project that installed the tarball: require() every subpath.
const core = require("xwing-hpke");
const express = require("xwing-hpke/express");
const fastify = require("xwing-hpke/fastify");
const fetchAdapter = require("xwing-hpke/fetch");
const typeorm = require("xwing-hpke/typeorm");
const drizzle = require("xwing-hpke/drizzle");

const sk = core.SecretKey.generate();
const ring = new core.Keyring([sk]);
const plain = ring.decrypt(ring.encrypt("cjs", ["a", 1], "c"), ["a", 1], "c").toString();
const sealed = core.sealRequest(sk.publicKey, "POST", "/x", "hi", "text/plain");
let code = "";
try {
  core.PublicKey.fromText("pqe1m:AAAA");
} catch (err) {
  code = `${err instanceof core.XWingHPKEError}:${err.code}`;
}
module.exports = {
  sk,
  core,
  summary: {
    plain,
    code,
    sealed: sealed.headers["Content-Type"],
    express: typeof express.xwingHPKE,
    fastify: typeof fastify.xwingHPKEPlugin,
    fetch: [typeof fetchAdapter.withXWingHPKE, typeof fetchAdapter.createFetch],
    typeorm: typeof typeorm.encryptedTransformer,
    drizzle: [typeof drizzle.encryptedText, typeof drizzle.encryptedBytes, typeof drizzle.encryptedJson],
  },
};
if (require.main === module) console.log(JSON.stringify(module.exports.summary));
