# xwing-hpke for Node.js

Post-quantum encryption for Node.js. It uses X-Wing, a hybrid of X25519 and ML-KEM-768 (the NIST post-quantum KEM formerly known as Kyber), inside HPKE (RFC 9180). This package has adapters for Express, Fastify and Hono (verified on `@hono/node-server`), a `fetch` client, and encrypted database columns for TypeORM and Drizzle.

The encryption is hybrid, so it stays secure if either the classical X25519 half or the post-quantum ML-KEM-768 half holds. That protects data that someone records today against a quantum computer built later ("harvest now, decrypt later"). The cryptography and every byte format live in one Rust core. This package only moves bytes between JavaScript and that core.

This package is part of xwing-hpke. The source code, the full documentation and the issue tracker are on GitHub at https://github.com/0xV8/xwing-hpke, and this README is also at https://github.com/0xV8/xwing-hpke/blob/main/bindings/node/README.md. Report security problems privately through https://github.com/0xV8/xwing-hpke/security/advisories/new, not in a public issue.

## Features

- Keys, a rotation-aware keyring, and text or JSON encryption with associated data (AAD) and a context string.
- Encrypted HTTP for Express, Fastify and Hono (or any `(Request) => Response` handler), and a `fetch` client that encrypts requests and decrypts responses.
- Replay protection, a request time window, and an optional public-key endpoint.
- Encrypted columns for TypeORM (any dialect, text and JSON modes) and Drizzle (SQLite only).
- ES modules and CommonJS (`require`) both work and share one module instance. TypeScript types ship with the package.

## Install

```sh
npm install xwing-hpke
```

Requirements:

- Node.js 20 or newer.
- Optional peer dependencies, installed only for the adapters you use: `express` ^5, `fastify` ^5, `typeorm` ^1, `drizzle-orm` ^0.45. The Hono adapter has no peer dependency. It is verified with `hono` on `@hono/node-server`.
- Prebuilt native binary: version 0.1.0 ships one for linux-x64-gnu with glibc 2.34 or newer only. On any other OS or CPU, with musl, or with an older glibc, the package installs but cannot load, so build it from source.

To build from source instead, for example on a platform without the prebuilt binary, you need a Rust toolchain (1.89 or newer) and Node.js with npm. Run this from a clone of the repository:

```sh
cd bindings/node
npm install
npm run build:native
npm pack
```

`npm pack` builds the TypeScript and writes `xwing-hpke-0.1.0.tgz` into `bindings/node` of the clone. Install that file into your project with `npm install <path-to-clone>/bindings/node/xwing-hpke-0.1.0.tgz`. See [CONTRIBUTING](https://github.com/0xV8/xwing-hpke/blob/main/CONTRIBUTING.md) for the development environment and resource limits.

## Quickstart

<!-- check: run -->
```js
import assert from "node:assert";
import { Keyring, SecretKey } from "xwing-hpke";

const key = SecretKey.generate();
const ring = new Keyring([key]); // or Keyring.fromEnv() / Keyring.fromText(text)

// Text. The result is armored text that starts with "pqe1m:".
const token = ring.encryptText("hello", ["notes", "body"], "my-app");
assert.equal(ring.decryptText(token, ["notes", "body"], "my-app").toString(), "hello");

// JSON. The result is armored text that starts with "pqe1m:".
const sealed = ring.encryptJson({ ssn: "123-45-6789" }, ["people", "ssn"], "my-app");
const back = ring.decryptJson(sealed, ["people", "ssn"], "my-app");
assert.deepEqual(back, { ssn: "123-45-6789" });
console.log(token.slice(0, 6), sealed.slice(0, 6), back);
```

`aad` and `context` accept bytes, a string, or an array of strings, bytes and integers (encoded with `encodeAad`). Decryption must use the same `aad` and `context` as encryption, or it fails with `decryption_failed`. `encryptJson` returns armored text and `decryptJson` takes that text.

A `Keyring` cannot be shared between worker threads: build one per worker (for example with `Keyring.fromText`).

### Text, bytes and JSON

Text must be well-formed Unicode. A string with a lone surrogate (for example `"a\ud800b"`) is refused with `invalid_argument` wherever text is required: plaintext, `aad` and `context`, key and keyring text, armor, wrapped keys, the database text columns, and every string or key inside the value given to `encryptJson` (even though `JSON.stringify` would escape it). It is never replaced by U+FFFD, and the input never appears in the error message, stack, `inspect` output or JSON form. Pass bytes if you need arbitrary data.

JSON helpers and JSON columns follow one profile in every binding: nesting deeper than 512 arrays or objects is refused (`invalid_argument` on write, `invalid_format` on read, checked without recursion before parsing), a duplicate member name is accepted and the last one wins, and errors never echo the input. Integers outside ±(2^53 − 1) are not portable across bindings, because JavaScript reads them as doubles, so store them as strings.

## Keys and rotation

A secret key is saved as text that starts with `pqe1sk:`, and a public key as text that starts with `pqe1pk:`. Load them from text with `SecretKey.fromText` and `PublicKey.fromText`. `Keyring.fromEnv()` reads the variable `XWING_HPKE_KEYS`, which holds keys separated by commas or whitespace. Keep secret keys in the environment or a secret manager, never in source control, and never print or log them.

`new Keyring([...])` takes key objects and key text and behaves exactly like `Keyring.fromText` of the items' texts joined in argument order. The first secret or public key is the primary key, whether it is an object or text. Wrapped data keys (`pqe1wk:`) are processed last, so one may come before its secret key. `DataKey` objects are added after everything else. The text is joined inside the native module, so secret key text never becomes a JavaScript string. If any item is invalid, nothing is added (the constructor and `addText` are all-or-nothing). `addWrappedDataKey` accepts only a wrapped data key.

To rotate, put the new key first and keep the old keys for decryption. New data is encrypted to the first key (or with the first data key, if the keyring holds one, see Data keys below), and old data still opens.

A keyring with only public keys is encrypt-only. It can encrypt but never decrypt: decrypting with it raises `unknown_key`. Use it where a service should write data but never read it.

`publicKey.sealText(plaintext, aad, context)` and `secretKey.openText(text, aad, context)` seal to one public key and open with the matching secret key, in `pqe1m:` text armor. Any other kind of object is `invalid_format`. `seal` and `open` do the same with raw bytes.

<!-- check: run -->
```js
import assert from "node:assert";
import { Keyring, PublicKey, SecretKey, XWingHPKEError } from "xwing-hpke";

const aad = ["people", "ssn"];
const context = "my-app";

// The old key, as it sits in your secret manager. Nothing here prints it.
const oldKey = SecretKey.generate();
const oldText = oldKey.toText();
const sealedBefore = new Keyring([oldKey]).encryptText("old record", aad, context);

// Rotation: the new key goes first, the old key stays for decryption.
const newKey = SecretKey.generate();
process.env.XWING_HPKE_KEYS = `${newKey.toText()},${oldText}`; // normally set by your platform
const ring = Keyring.fromEnv();

assert.equal(ring.decryptText(sealedBefore, aad, context).toString(), "old record");
const sealedAfter = ring.encryptText("new record", aad, context); // encrypted to newKey
assert.throws(
  () => new Keyring([oldKey]).decryptText(sealedAfter, aad, context),
  (err) => err instanceof XWingHPKEError && err.code === "unknown_key",
);

// An encrypt-only keyring: public keys can write but not read.
const writer = new Keyring([PublicKey.fromText(newKey.publicKey.toText())]);
const written = writer.encryptText("write-only", aad, context);
assert.throws(
  () => writer.decryptText(written, aad, context),
  (err) => err instanceof XWingHPKEError && err.code === "unknown_key",
);
assert.equal(ring.decryptText(written, aad, context).toString(), "write-only");

// Seal to a public key, open with the secret key.
const message = newKey.publicKey.sealText("for you", aad, context);
assert.equal(newKey.openText(message, aad, context).toString(), "for you");
console.log("rotation ok");
```

### Data keys (smaller ciphertexts)

Encrypting to a public key costs over 1 KB per value, because each value carries its own key encapsulation. For many small values, such as database fields, use a `DataKey`: a symmetric key that you wrap once to a public key. `DataKey.generate()` makes one, `dataKey.wrapText(publicKey)` gives the wrapped key as text that starts with `pqe1wk:` (store it next to your data), and `dataKey.encrypt(...)` makes the small ciphertexts. For a 1-byte value, the example below gives 63 bytes with a data key and 1159 bytes with a public key (raw bytes, before any text armor). `keyring.encrypt` uses the first data key if the keyring holds one, and only otherwise the primary public key. So `addWrappedDataKey` switches encryption to that data key. (`keyring.seal` always encrypts to the primary public key.) To read the data, add the wrapped key to a keyring that holds the secret key, with `keyring.addWrappedDataKey(text)`, or unwrap it yourself with `DataKey.unwrap(text, secretKey)`.

The trade-off: anyone who holds the data key can decrypt everything encrypted with it. A data key is not encrypt-only. Never put it in an encrypt-only keyring or on a service that must only write.

**Rotating with data keys.** A keyring that holds a data key encrypts with its first data key, not with the primary public key, and rotating the secret key alone does not change that. Anyone who holds the old secret key can unwrap the stored `pqe1wk:` token and so read new data too. To rotate, make a new data key, wrap it to the new public key, and put its `pqe1wk:` token before the old one. Keep the old token so old data stays readable. Back up every `pqe1wk:` token: without it, the data it encrypted cannot be read.

<!-- check: run -->
```js
import assert from "node:assert";
import { DataKey, Keyring, PublicKey, SecretKey } from "xwing-hpke";

const aad = ["notes", "body"];
const context = "my-app";
const secret = SecretKey.generate();
const ring = new Keyring([secret]);

// One data key, wrapped once to the public key.
const dataKey = DataKey.generate();
const wrapped = dataKey.wrapText(secret.publicKey); // "pqe1wk:..."
assert.ok(wrapped.startsWith("pqe1wk:"));

const small = dataKey.encrypt("x", aad, context);
const large = ring.encrypt("x", aad, context);
assert.ok(small.length < large.length / 5);
console.log(`data key: ${small.length} bytes, public key: ${large.length} bytes`);

// Later, a keyring with the secret key unwraps the data key and reads the data.
ring.addWrappedDataKey(wrapped);
assert.equal(ring.decrypt(small, aad, context).toString(), "x");
assert.equal(DataKey.unwrap(wrapped, secret).decrypt(small, aad, context).toString(), "x");

// A keyring with only the public key cannot read it.
const writer = new Keyring([PublicKey.fromText(secret.publicKey.toText())]);
assert.throws(() => writer.decrypt(small, aad, context), { code: "unknown_key" });
```

This example rotates a keyring that holds data keys. New data must open only with the new data key, and old data must still open.

<!-- check: run -->
```js
import assert from "node:assert";
import { DataKey, Keyring, SecretKey } from "xwing-hpke";

const aad = ["notes", "body"];
const context = "my-app";

// Before rotation: one secret key and one data key wrapped to its public key.
const oldSecret = SecretKey.generate();
const oldData = DataKey.generate();
const oldToken = oldData.wrapText(oldSecret.publicKey); // store this
const oldRing = new Keyring([oldSecret, oldToken]);
const before = oldRing.encrypt("old record", aad, context); // uses oldData

// Rotation: a new secret key, and a new data key wrapped to the new public key.
const newSecret = SecretKey.generate();
const newData = DataKey.generate();
const newToken = newData.wrapText(newSecret.publicKey); // store this too
// New token before the old one. The old secret and token stay for old data.
const ring = new Keyring([newSecret, oldSecret, newToken, oldToken]);

const after = ring.encrypt("new record", aad, context); // uses newData
assert.equal(ring.decrypt(before, aad, context).toString(), "old record");
assert.equal(ring.decrypt(after, aad, context).toString(), "new record");

// A keyring that holds only the old keys cannot open the new data.
assert.throws(() => oldRing.decrypt(after, aad, context), { code: "unknown_key" });
// Each data key opens only its own data.
assert.throws(() => newData.decrypt(before, aad, context), { code: "unknown_key" });
console.log("data key rotation ok");
```

## HTTP server

The server layer decrypts encrypted requests, shows the application the plaintext request, and encrypts its response. A client encrypts to the server's public key. Plaintext requests are rejected with 400 unless `requireEncryption: false` or the path is in `exemptPaths`. Rejections are logged with the error code only and answered with a fixed text. The reason is never sent to the client.

### Express

`xwingHPKE(options)` returns a middleware. Mount it before the body parsers. The target bound into the encryption is `req.originalUrl`, so it works inside `app.use("/api", router)`. The decrypted body is available as `req.body`.

The raw request stream is spent, so stream consumers do not work with encrypted requests: reading `req` as a stream yields no data, and `end` listeners added later never fire. Use `req.body` (JSON, text or binary bodies). multer and busboy do not work. A raw body sent next to a header-form request is discarded.

Install what the example needs with `npm install xwing-hpke express`.

This program starts a server and calls it with the client from the HTTP client section below. It stops by itself.

<!-- check: run -->
```js
import assert from "node:assert";
import { once } from "node:events";
import express from "express";
import { Keyring, SecretKey } from "xwing-hpke";
import { xwingHPKE } from "xwing-hpke/express";
import { createFetch } from "xwing-hpke/fetch";

const key = SecretKey.generate();
const ring = new Keyring([key]);

const app = express();
app.use(xwingHPKE({ keyring: ring })); // before the body parsers
app.use(express.json());
app.post("/people", (req, res) => res.json({ received: req.body }));

const server = app.listen(0, "127.0.0.1"); // port 0: any free port
await once(server, "listening");
try {
  const secureFetch = createFetch({ publicKey: key.publicKey });
  const url = `http://127.0.0.1:${server.address().port}/people`;

  const res = await secureFetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name: "Ada" }),
  });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { received: { name: "Ada" } });

  // A plaintext request is refused.
  const plain = await fetch(url, { method: "POST", body: "{}" });
  assert.equal(plain.status, 400);
  console.log("express ok");
} finally {
  server.close();
  server.closeAllConnections();
}
```

### Fastify

Install what the example needs with `npm install xwing-hpke fastify`.

Register the plugin on the root instance before the routes. The bound target is `request.originalUrl`, so `rewriteUrl` does not break it. Fastify's own parsers see the inner content type. Fastify with `http2: true` is refused at registration (HTTP/1.1 only).

<!-- check: run -->
```js
import assert from "node:assert";
import Fastify from "fastify";
import { Keyring, SecretKey } from "xwing-hpke";
import { xwingHPKEPlugin } from "xwing-hpke/fastify";
import { createFetch } from "xwing-hpke/fetch";

const key = SecretKey.generate();
const app = Fastify();
await app.register(xwingHPKEPlugin, { keyring: new Keyring([key]) });
app.post("/people", async (request) => ({ received: request.body }));

await app.listen({ port: 0, host: "127.0.0.1" });
try {
  const secureFetch = createFetch({ publicKey: key.publicKey });
  const url = `http://127.0.0.1:${app.server.address().port}/people`;
  const res = await secureFetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name: "Ada" }),
  });
  assert.deepEqual(await res.json(), { received: { name: "Ada" } });
  console.log("fastify ok");
} finally {
  await app.close();
}
```

### Hono and Web-standard handlers

`withXWingHPKE(handler, options)` from `xwing-hpke/fetch` wraps any `(Request, ...rest) => Response` handler. It is verified with Hono on `@hono/node-server`. Next.js and Bun are not verified in 0.1.0.

Install what the example needs with `npm install xwing-hpke hono @hono/node-server`.

Extra arguments (Hono's `env`) are passed on. Under `@hono/node-server` the target is the raw URL from `env.incoming.url`, as the client sent it. Elsewhere the runtime only exposes the normalised URL (dot-segments resolved, `/a?` shortened to `/a`). Pass `target: (request, env) => string` if your runtime has the raw one. Streaming responses (`streamSSE`, `stream()`) are buffered and sealed as one response.

<!-- check: run -->
```js
import assert from "node:assert";
import { once } from "node:events";
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { Keyring, SecretKey } from "xwing-hpke";
import { createFetch, withXWingHPKE } from "xwing-hpke/fetch";

const key = SecretKey.generate();
const app = new Hono();
app.post("/people", async (c) => c.json({ received: await c.req.json() }));

const server = serve({
  fetch: withXWingHPKE(app.fetch, { keyring: new Keyring([key]) }),
  port: 0,
  hostname: "127.0.0.1",
});
await once(server, "listening");
try {
  const secureFetch = createFetch({ publicKey: key.publicKey });
  const url = `http://127.0.0.1:${server.address().port}/people`;
  const res = await secureFetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ name: "Ada" }),
  });
  assert.deepEqual(await res.json(), { received: { name: "Ada" } });
  console.log("hono ok");
} finally {
  server.close();
  server.closeAllConnections();
}
```

### Options

The three server adapters take the same options. They are validated when the middleware is created: a bad option throws a `TypeError` there, never per request.

| Option | Default | Meaning |
|---|---|---|
| `keyring` | required | The `Keyring` that decrypts requests. |
| `requireEncryption` | `true` | Plaintext requests get 400. |
| `exemptPaths` | `[]` | Path prefixes that skip encryption. They match on segment boundaries and must start with `/`. |
| `windowSeconds` | `300` | Accepted clock skew. A request outside it fails with `request_expired`. |
| `replayStore` | a new `MemoryReplayStore` | Remembers request ids. `checkAndStore` must return a real boolean, and anything else counts as a store failure and answers 503. |
| `bindTarget` | `true` | Bind the request target (path and query) into the encryption. The method is always bound. |
| `maxBodyBytes` | 16 MiB | A larger request body gets 413. |
| `maxResponseBytes` | 16 MiB | A larger response body is not sealed, and the client gets a plaintext 500. This bounds the memory that anyone holding the public key can make the server use. |
| `servePublicKeys` | `false` | Serve the public-key endpoint (below). |
| `logger` | `console` | An object with a `warn(message)` method. Fastify uses `app.log` by default. |

**Do not turn `bindTarget` off without a reason.** With it off, an attacker on the path can replay a captured request once, within `windowSeconds`, to a different path or query. `createFetch` always binds the target and cannot switch it off, so a server with `bindTarget: false` rejects every request from `createFetch`. Only clients that you control and that also leave the target unbound can talk to such a server.

`withXWingHPKE` also takes `target: (request, env) => string | undefined`, described above.

### Public keys

`servePublicKeys: true` answers `GET` and `HEAD` requests to `/.well-known/xwing-hpke-keys` with a JSON document of the keys the server can decrypt for (each `id` with its `public_key` text, and the `primary` id). Other methods get 405. With the option off, the path is an ordinary path.

This document is **not signed**. Fetch it over HTTPS, or ship the server's `pqe1pk:` text with the client (in its configuration or build). If an active attacker can swap the key a client uses, that attacker can read and change every request.

### Where the middleware goes in the stack

Mount xwing-hpke **first**: before body parsers, and before anything that reads or changes responses.

| Layer | Placement |
|---|---|
| Body parsers (`express.json()`, ...) | After xwing-hpke. It sets `req.body` from the inner content type (JSON object, text string, or Buffer) and `req._body = true`, so parsers skip the request. |
| `compression` | **After** xwing-hpke. xwing-hpke removes `Accept-Encoding` from encrypted requests so the compressor leaves the response alone. A compressor mounted before xwing-hpke would compress the ciphertext. A response that still has a `Content-Encoding` other than `identity` is not sent: the client gets a plaintext 500. |
| `method-override` | After xwing-hpke. The override headers (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) are removed from encrypted requests, because an on-path attacker could add them. The method bound into the encryption is the one the client sent. |
| ETag / `Last-Modified` / `Content-MD5` / digest headers | Removed from every response to an encrypted request (they describe the plaintext), wrapped or not. HEAD, 1xx, 204, 205 and 304 responses are not wrapped, but are stripped the same way. All carry `Cache-Control: no-store`. |
| Static files (`express.static`, `reply.sendFile`) | After xwing-hpke. A file response is buffered and sealed. Exempt paths are matched on segment boundaries and never match dot-segments or encoded slashes (`/public/../secret` is not exempt). X-Sendfile style headers (`X-Sendfile`, `X-Accel-Redirect`, ...) are not allowed on a response to an encrypted request: the client gets a plaintext 500. |
| Rewrite layers | `X-Original-URL`, `X-Rewrite-URL`, `Range` and `If-Range` are removed from encrypted requests. |
| WebSocket and other upgrades | An encrypted request that carries an `Upgrade` header (or `req.upgrade`) is refused with a plaintext 500 before the app runs, including with `@fastify/websocket`. A `101` answer is refused too. Plaintext upgrades on exempt paths are not touched. |

Raw writes cannot bypass the encryption. For an encrypted request the real objects are guarded, not views of them:

- `res.write`/`res.end`, `reply.raw`, `reply.hijack()`, `res.flushHeaders()` and interim (1xx) responses such as 103 Early Hints are buffered or suppressed.
- The one socket of the exchange refuses data writes, so every alias that reaches it is covered (`req.socket`, `req.client`, `res.connection`, `socket.parser.socket`, `socket._httpMessage`, Hono's `env.outgoing.req.socket`).
- A refused write is answered with a plaintext 500 (`socket_write` or `raw_write` in the log).
- Every later call on that response (`res.json`, `res.send`, `setHeader`, `writeHead`, writes) is logged once and ignored, and never throws, so the application's own late reply cannot crash the process.
- The guard on the socket is installed when the exchange starts and stays until the socket is destroyed, so a timer, a heartbeat or a pipelined follow-up cannot write plaintext after the response either.
- Under `@hono/node-server` the handler's real `env.incoming` and `env.outgoing` (also under `env.server`) are guarded through the handler, the reading of the response body (so a `stream()` callback is covered) and the sealed send, and their header views are cleaned in place.

**Protection boundary.** The public framework APIs and the objects they hand out are covered. A deliberate call into private runtime internals, such as `net.Socket.prototype.write.call(socket, ...)` or a write to the raw file descriptor, cannot be stopped from inside the process and is not covered.

Every view of the request headers (`headers`, `rawHeaders`, `headersDistinct`) is cleaned of the stripped headers (case-insensitive, `_` equals `-`). The core decides which: method override, Accept-Encoding, Range, If-Range, conditional headers such as If-None-Match, URL rewrite headers, and `PQE-Request`. Response buffering is bounded by `maxResponseBytes`.

**No keep-alive for encrypted exchanges (v1).** The response to an encrypted request carries `Connection: close` and the connection is closed after it. This is deliberate. While a connection is open the application can still reach its socket, and the only way to keep that socket guarded for good, without a window in which a late or pipelined write could go out as plaintext, is to end it with the exchange. Clients open a new connection per encrypted request. HTTP/2 and connection pools in front of the server, such as a reverse proxy, are unaffected on their own side. Plaintext requests and exempt paths keep normal keep-alive. Do not pipeline a plaintext request and an encrypted one on the same connection at the same time: the encrypted exchange takes over the socket, the plaintext response is dropped, and the connection is closed (destroyed after a quarter of a second at most) rather than left hanging. A handler that throws, or a response body that errors, under `@hono/node-server` is answered with the same plaintext 500 as any other sealing failure.

### Replay protection and clusters

The default `MemoryReplayStore` is **per process**. With Node's `cluster`, PM2 or several containers, a request replayed to another worker is accepted. Give every worker a shared store that implements `checkAndStore(requestId, ttlSeconds, now) -> boolean` (for example Redis `SET key 1 NX EX ttl`). It may be asynchronous. Any error from the store fails closed: 503, or 500 for `rng_failure`. A full in-memory store fails with `replay_store_full`. Put rate limiting in front of the server.

<!-- check: syntax -->
```js
import Redis from "ioredis";
import { Keyring } from "xwing-hpke";
import { xwingHPKE } from "xwing-hpke/express";

// A shared store. Return false when the id was already seen.
class RedisReplayStore {
  constructor(redis) {
    this.redis = redis;
  }
  async checkAndStore(requestId, ttlSeconds, now) {
    // ioredis argument order; with node-redis use set(key, "1", { NX: true, EX: ttlSeconds })
    const reply = await this.redis.set(`xwing:${requestId.toString("hex")}`, "1", "NX", "EX", ttlSeconds);
    return reply === "OK";
  }
}

export const middleware = xwingHPKE({
  keyring: Keyring.fromEnv(),
  replayStore: new RedisReplayStore(new Redis(process.env.REDIS_URL)),
});
```

This example is written for `ioredis`. With node-redis (the `redis` package) the same call ignores the `"NX"` and `"EX"` flags, a plain `SET` always returns `OK`, and every replay is accepted. Whatever client you use, test the store: call `checkAndStore` twice with the same id and check that the first call returns `true` and the second returns `false`.

## HTTP client

`createFetch({ publicKey, fetch? })` returns a `fetch` function that encrypts every request to the server's public key and decrypts the response. `publicKey` is a `PublicKey` or `"pqe1pk:..."` text. `fetch` is the underlying `fetch` and defaults to the global one. A working call is in the Express example above.

<!-- check: syntax -->
```js
import { createFetch } from "xwing-hpke/fetch";

const secureFetch = createFetch({ publicKey: process.env.SERVER_PUBLIC_KEY }); // "pqe1pk:...", shipped with the client or fetched over HTTPS
const res = await secureFetch("https://api.example/people/1", { signal: AbortSignal.timeout(5000) });
```

A response to an encrypted request must itself be encrypted. A plaintext response is accepted only when the core says the server leaves it unwrapped (HEAD, 1xx, 204, 205, 304) or for status 400 or above. Anything else throws `XWingHPKEError` with code `invalid_format`, because an attacker on the path could have forged it. Redirects are never followed, because `Location` is not authenticated: a 3xx answer is decrypted and returned, so treat its `Location` header as untrusted and do not follow it blindly. `signal` and the other request options are forwarded.

## Databases

TypeORM and Drizzle adapters encrypt a column on write and decrypt it on read. `mode` is `"text"` (armored text), `"binary"` (raw bytes) or `"json"` (JSON, stored as encrypted text). `aad` is `[table, column, ...extra]`, and the context is `xwing-hpke:db`. NULL passes through. Values are never coerced: text mode accepts only strings and binary mode only bytes (`invalid_argument` otherwise). Errors never contain the plaintext.

### TypeORM

`encryptedTransformer({ keyring, aad, mode })` from `xwing-hpke/typeorm` is a column `transformer`. The example uses `EntitySchema`, so it needs no decorators. It runs on sql.js (SQLite in memory). Install what it needs with `npm install xwing-hpke typeorm reflect-metadata sql.js`.

<!-- check: run -->
```js
import "reflect-metadata";
import assert from "node:assert";
import initSqlJs from "sql.js";
import { DataSource, EntitySchema } from "typeorm";
import { Keyring, SecretKey } from "xwing-hpke";
import { encryptedTransformer } from "xwing-hpke/typeorm";

const keyring = new Keyring([SecretKey.generate()]);

const Person = new EntitySchema({
  name: "Person",
  tableName: "people",
  columns: {
    id: { type: Number, primary: true, generated: true },
    ssn: {
      type: "text",
      nullable: true,
      transformer: encryptedTransformer({ keyring, aad: ["people", "ssn"], mode: "text" }),
    },
    profile: {
      type: "text",
      nullable: true,
      transformer: encryptedTransformer({ keyring, aad: ["people", "profile"], mode: "json" }),
    },
  },
});

const SQL = await initSqlJs();
const ds = new DataSource({ type: "sqljs", driver: SQL, entities: [Person], synchronize: true });
await ds.initialize();
try {
  const repo = ds.getRepository(Person);
  await repo.insert({ ssn: "123-45-6789", profile: { plan: "pro" } });

  const [row] = await repo.find();
  assert.equal(row.ssn, "123-45-6789");
  assert.deepEqual(row.profile, { plan: "pro" });

  // The database holds ciphertext.
  const [raw] = await ds.query("SELECT ssn FROM people");
  assert.ok(raw.ssn.startsWith("pqe1m:"));
  console.log("typeorm ok");
} finally {
  await ds.destroy();
}
```

### Drizzle

`encryptedText(name, options)`, `encryptedBytes(name, options)` and `encryptedJson(name, options)` from `xwing-hpke/drizzle` define the columns. `options` is `{ keyring, aad }`, and `aad` is required. This example runs on sql.js, as the end-to-end tests do. Install what it needs with `npm install xwing-hpke drizzle-orm sql.js`.

<!-- check: run -->
```js
import assert from "node:assert";
import { drizzle } from "drizzle-orm/sql-js";
import { integer, sqliteTable } from "drizzle-orm/sqlite-core";
import initSqlJs from "sql.js";
import { Keyring, SecretKey } from "xwing-hpke";
import { encryptedJson, encryptedText } from "xwing-hpke/drizzle";

const keyring = new Keyring([SecretKey.generate()]);

const people = sqliteTable("people", {
  id: integer("id").primaryKey(),
  ssn: encryptedText("ssn", { keyring, aad: ["people", "ssn"] }),
  profile: encryptedJson("profile", { keyring, aad: ["people", "profile"] }),
});

const SQL = await initSqlJs();
const sqlite = new SQL.Database();
sqlite.run("CREATE TABLE people(id INTEGER PRIMARY KEY, ssn TEXT, profile TEXT)");
const db = drizzle(sqlite);

await db.insert(people).values({ ssn: "123-45-6789", profile: { plan: "pro" } });
const [row] = await db.select().from(people);
assert.equal(row.ssn, "123-45-6789");
assert.deepEqual(row.profile, { plan: "pro" });

// The database holds ciphertext.
const stored = sqlite.exec("SELECT ssn FROM people")[0].values[0][0];
assert.ok(stored.startsWith("pqe1m:"));
sqlite.close();
console.log("drizzle ok");
```

### Limitations

- **Dialects.** TypeORM works with any dialect in text and JSON modes. **Drizzle is supported on SQLite only in v1** (`xwing-hpke/drizzle` is built on `drizzle-orm/sqlite-core`).
- **PostgreSQL `bytea`.** Binary mode is verified on SQLite. How `bytea` comes back (Buffer, hex string) depends on the ORM's driver, so use text or JSON mode on PostgreSQL.
- **Plaintext after a read.** Entities and Drizzle rows hold the decrypted values, and `util.inspect(entity)` and `JSON.stringify(entity)` show them. Neither TypeORM nor Drizzle can hide attributes, so do not log whole entities.
- **Loaded entities hold decrypted values.** The adapters keep no plaintext copy beyond the ORM's own attribute values, but a loaded TypeORM entity or Drizzle row contains the decrypted data. Do not cache it or serialize it to an untrusted store (a cache, a session, a log).
- **Encrypt-only keyrings** (public keys only) can `insert()` and `update()`. Every read with a keyring that lacks the row's secret key raises `unknown_key`, in TypeORM and Drizzle alike. TypeORM `save()` of an existing row first reads it back, so it fails with `unknown_key` too: use `insert()` or `update()` with such a keyring. With Drizzle, `update().returning()` commits the update and then throws `unknown_key` when it decrypts the returned row, so do not retry it.
- **No filtering.** Ciphertext is randomised, so `where` on an encrypted column never matches.
- **Swapping between rows.** `aad` binds a value to its table and column, not to its row. Someone who can write to the database can copy a value to another row of the same column. `aad` extras are static and do not prevent this.

## Errors

Every failure from the library is an `XWingHPKEError` with a stable `code`. The list is exported as `ERROR_CODES`. Messages never contain plaintext or keys. A bad adapter option throws a `TypeError` when the adapter is created.

| Code | Meaning for you |
|---|---|
| `invalid_format` | The bytes or text are malformed, or are not the kind of object you expected. On the client it also means an unencrypted response where an encrypted one was required. |
| `unsupported_version` | The data uses a format version this release does not know. |
| `unsupported_suite` | The data uses a cipher suite that is not allowed for this kind of object. |
| `invalid_key` | The key bytes failed validation. |
| `unknown_key` | The keyring has no secret key for this data. Either the key id is unknown, or you hold only the public half (an encrypt-only keyring). |
| `decryption_failed` | Decryption failed. A wrong key, wrong `aad` or `context`, and tampering all look the same on purpose. |
| `request_expired` | The request timestamp is outside `windowSeconds`. Check the clocks. |
| `replay_detected` | The request id was already seen. Do not retry the same request. |
| `replay_store_full` | The in-memory replay store is full of live ids. |
| `invalid_argument` | The input is bad: a lone surrogate, a wrong type, too-deep JSON, missing `aad`, a duplicate key id, or encrypting with a keyring that has no usable key. |
| `rng_failure` | The operating system's random number generator failed. This is a server fault. |

<!-- check: syntax -->
```js
import { Keyring, XWingHPKEError } from "xwing-hpke";

try {
  Keyring.fromEnv().decryptText(storedToken, ["people", "ssn"], "my-app");
} catch (err) {
  if (err instanceof XWingHPKEError && err.code === "unknown_key") {
    // this keyring cannot read the record
  } else {
    throw err;
  }
}
```

## Security notes

- **What is protected.** The server layer protects the body, the method and the request target of encrypted exchanges, and checks the response against the request. It does not hide that a connection happens, its size or timing. See the [threat model](https://github.com/0xV8/xwing-hpke/blob/main/docs/architecture/overview.md#threat-model) for the full list of what is and is not covered, including the unauthenticated 204, 205, 304 and HEAD responses and the wiping of secrets.
- **The sender is not authenticated.** Anyone who has the server's public key can encrypt a request to it. Encryption does not prove who sent a request, so keep your own authentication (sessions, tokens) in the application.
- **Some statuses can be forged.** 204, 205 and 304 responses, HEAD responses and error statuses (400 and above) are not authenticated. An active attacker can replace an exchange with one of these, so do not treat them as proof of success.
- **Plaintext in memory.** Loaded database records, decrypted request bodies and the strings you decrypt are plaintext in JavaScript memory. Do not cache them or write them to logs.
- **The protection boundary and keep-alive** are described under "Where the middleware goes in the stack".
- **Not audited.** The core is built on formally verified primitives (libcrux ML-KEM, X25519 and ChaCha20-Poly1305 through `hpke-rs`) and on RustCrypto crates. xwing-hpke itself has not been independently audited.
- **Reporting a vulnerability.** Use private reporting: https://github.com/0xV8/xwing-hpke/security/advisories/new

## Other languages

Every binding is byte-compatible, because all of them run the one Rust core and pass the shared test vectors. Data encrypted in one language opens in the others.

- [Python package](https://github.com/0xV8/xwing-hpke/blob/main/bindings/python/README.md)
- [Ruby gem](https://github.com/0xV8/xwing-hpke/blob/main/bindings/ruby/README.md)
- [Rust crate](https://github.com/0xV8/xwing-hpke/tree/main/crates/xwing-hpke)

## License

xwing-hpke is **source-available** under the [xwing-hpke License 1.1](https://github.com/0xV8/xwing-hpke/blob/main/LICENSE).

- Free use, including commercial use.
- Modifying the library or distributing a modified version needs prior written permission from the copyright holder.
- Contributions are welcome under section 5 of the license. Forking and changing the code to send a pull request is allowed; other modification and distributing modified versions still need permission. See [CONTRIBUTING.md](https://github.com/0xV8/xwing-hpke/blob/main/CONTRIBUTING.md).

Copyright (c) 2026 Vipin.

## Development

From `bindings/node` in a clone of the repository: `npm run build` builds the native module and the TypeScript, `npm test` runs the suite (vitest), `npm run coverage` runs it with the 100% coverage thresholds, and `npm run gate:pack` packs the package, installs the tarball and its peers into a temporary directory outside the repository, then loads every subpath with `require` and `import`. `npm pack` fails if the native binary (`xwing-hpke.node`, from `npm run build:native`) is missing. See [CONTRIBUTING](https://github.com/0xV8/xwing-hpke/blob/main/CONTRIBUTING.md).
