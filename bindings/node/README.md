# xwing-hpke for Node.js

Post-quantum hybrid encryption for Node.js: X-Wing (X25519 + ML-KEM-768) inside HPKE (RFC 9180). The cryptography and every byte format live in one Rust core; this package only moves bytes between JavaScript and that core. It provides keys, a rotation-aware keyring, an encrypted HTTP layer (Express, Fastify, Hono and any Web-standard handler, plus a client), and encrypted database columns (TypeORM, Drizzle).

Licence: xwing-hpke License 1.0, **source-available** (free use; modification only with permission). See `LICENSE`. Node 20 or newer. Both `require()` and `import` work, and they share one module instance.

## Quickstart

```js
import { Keyring, SecretKey } from "xwing-hpke";

const key = SecretKey.generate();
const ring = new Keyring([key]);            // or Keyring.fromEnv() / Keyring.fromText(text)
const sealed = ring.encryptJson({ ssn: "123-45-6789" }, ["people", "ssn"], "my-app"); // "pqe1m:..." text
const back = ring.decryptJson(sealed, ["people", "ssn"], "my-app");
```

`aad` and `context` accept bytes, a string, or an array of strings, bytes and integers (encoded with `encodeAad`). `encryptJson` returns armored text and `decryptJson` takes that text.

Text must be well-formed Unicode. A string with a lone surrogate (for example `"a\ud800b"`) is refused with `invalid_argument` wherever text is required: plaintext, `aad` and `context`, key and keyring text, armor, wrapped keys, the database text columns, and every string or key inside the value given to `encryptJson` (even though `JSON.stringify` would escape it). It is never replaced by U+FFFD, and the input never appears in the error message, stack, `inspect` output or JSON form. Pass bytes if you need arbitrary data.

JSON helpers and JSON columns follow one profile in every binding: nesting deeper than 512 arrays or objects is refused (`invalid_argument` on write, `invalid_format` on read, checked without recursion before parsing), a duplicate member name is accepted and the last one wins, and errors never echo the input. Integers outside ±(2^53 − 1) are not portable across bindings, because JavaScript reads them as doubles, so store them as strings.

`publicKey.sealText(plaintext, aad, context)` and `secretKey.openText(text, aad, context)` are `seal`/`open` in `pqe1m:` text armor; any other kind of object is `invalid_format`.

`new Keyring([...])` takes key objects and key text and behaves exactly like `Keyring.fromText` of the items' texts joined in argument order: the first secret or public key is primary, whether it is an object or text (`new Keyring([process.env.NEW_KEY, oldKey])` encrypts to the new key). Wrapped data keys (`pqe1wk:`) are processed last, so one may come before its secret key; `DataKey` objects are added after everything else. The text is joined inside the native module, so secret key text never becomes a JavaScript string. The constructor is atomic. `addText` is atomic. `addWrappedDataKey` accepts only a wrapped data key.

A `Keyring` cannot be shared between worker threads: build one per worker (for example with `Keyring.fromText`).

## HTTP server

The server layer decrypts encrypted requests, shows the application the plaintext request, and encrypts its response. Plaintext requests are rejected with 400 unless `requireEncryption: false` or the path is in `exemptPaths`.

```js
import express from "express";
import { xwingHPKE } from "xwing-hpke/express";

const app = express();
app.use(xwingHPKE({ keyring: ring }));      // before the body parsers
app.use(express.json());
```

Options (validated when the middleware is created; a bad option throws a `TypeError` there): `keyring` (required), `requireEncryption` (true), `exemptPaths` (`[]`), `windowSeconds` (300), `replayStore` (new `MemoryReplayStore`; `checkAndStore` must return a real boolean, anything else counts as a store failure and answers 503), `bindTarget` (true), `maxBodyBytes` (16 MiB, larger is 413), `maxResponseBytes` (16 MiB: a larger response body is not sealed and the client gets a plaintext 500; this bounds the memory that anyone holding the public key can make the server use), `servePublicKeys` (false), `logger` (`console`; Fastify: `app.log`).

Rejections are logged with the error code only and answered with a fixed text. The reason is never sent to the client.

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

Raw writes cannot bypass the encryption. For an encrypted request the real objects are guarded, not views of them: `res.write`/`res.end`, `reply.raw`, `reply.hijack()`, `res.flushHeaders()` and interim (1xx) responses such as 103 Early Hints are buffered or suppressed, and the one socket of the exchange refuses data writes, so every alias that reaches it is covered (`req.socket`, `req.client`, `res.connection`, `socket.parser.socket`, `socket._httpMessage`, Hono's `env.outgoing.req.socket`). A refused write is answered with a plaintext 500 (`socket_write` or `raw_write` in the log); every later call on that response (`res.json`, `res.send`, `setHeader`, `writeHead`, writes) is logged once and ignored, and never throws, so the application's own late reply cannot crash the process. The guard on the socket is installed when the exchange starts and stays until the socket is destroyed, so a timer, a heartbeat or a pipelined follow-up cannot write plaintext after the response either. Under `@hono/node-server` the handler's real `env.incoming` and `env.outgoing` (also under `env.server`) are guarded through the handler, the reading of the response body (so a `stream()` callback is covered) and the sealed send, and their header views are cleaned in place. **Boundary:** the public framework APIs and the objects they hand out are covered. A deliberate call into private runtime internals, such as `net.Socket.prototype.write.call(socket, ...)` or a write to the raw file descriptor, cannot be stopped from inside the process and is not covered. Every view of the request headers (`headers`, `rawHeaders`, `headersDistinct`) is cleaned of the stripped headers (case-insensitive, `_` equals `-`; the core decides which: method override, Accept-Encoding, Range, If-Range, conditional headers such as If-None-Match, URL rewrite headers, `PQE-Request`). Fastify with `http2: true` is refused at registration (HTTP/1.1 only). Response buffering is bounded by `maxResponseBytes`.

**No keep-alive for encrypted exchanges (v1).** The response to an encrypted request carries `Connection: close` and the connection is closed after it. This is deliberate: while a connection is open the application can still reach its socket, and the only way to keep that socket guarded for good, without a window in which a late or pipelined write could go out as plaintext, is to end it with the exchange. Clients open a new connection per encrypted request (HTTP/2 and connection pools in front of the server, such as a reverse proxy, are unaffected on their own side). Plaintext requests and exempt paths keep normal keep-alive. Do not pipeline a plaintext request and an encrypted one on the same connection at the same time: the encrypted exchange takes over the socket, the plaintext response is dropped, and the connection is closed (destroyed after a quarter of a second at most) rather than left hanging. A handler that throws, or a response body that errors, under `@hono/node-server` is answered with the same plaintext 500 as any other sealing failure.

### Express

`xwingHPKE(options)` returns a middleware. The target bound into the encryption is `req.originalUrl`, so it works inside `app.use("/api", router)`. The decrypted body is available as `req.body`; the raw request stream is spent, so stream consumers do not work with encrypted requests: reading `req` as a stream yields no data, and `end` listeners added later never fire. Use `req.body` (JSON, text or binary bodies); multer and busboy do not work. A raw body sent next to a header-form request is discarded.

### Fastify

```js
import Fastify from "fastify";
import { xwingHPKEPlugin } from "xwing-hpke/fastify";
const app = Fastify();
await app.register(xwingHPKEPlugin, { keyring: ring });
```

Register on the root instance before the routes. The bound target is `request.originalUrl`, so `rewriteUrl` does not break it. Fastify's own parsers see the inner content type.

### Hono and Web-standard handlers (`xwing-hpke/fetch`)

```js
import { serve } from "@hono/node-server";
import { withXWingHPKE } from "xwing-hpke/fetch";
serve({ fetch: withXWingHPKE(app.fetch, { keyring: ring }) });
```

Extra arguments (Hono's `env`) are passed on. Under `@hono/node-server` the target is the raw URL from `env.incoming.url`, as the client sent it. Elsewhere the runtime only exposes the normalised URL (dot-segments resolved, `/a?` shortened to `/a`); pass `target: (request, env) => string` if your runtime has the raw one. Streaming responses (`streamSSE`, `stream()`) are buffered and sealed as one response.

### Replay protection and clusters

The default `MemoryReplayStore` is **per process**. With Node's `cluster`, PM2 or several containers, a request replayed to another worker is accepted. Give every worker a shared store that implements `checkAndStore(requestId, ttlSeconds, now) -> boolean` (for example Redis `SET key 1 NX EX ttl`). Any error from the store fails closed (503, or 500 for `rng_failure`). Put rate limiting in front of the server.

### Public keys

`servePublicKeys: true` answers `GET`/`HEAD /.well-known/xwing-hpke-keys` with the core's document (only keys that the server can decrypt for) and 405 for other methods. With the option off, the path is an ordinary path.

## HTTP client

```js
import { createFetch } from "xwing-hpke/fetch";
const secureFetch = createFetch({ publicKey });  // PublicKey or "pqe1pk:..." text
const res = await secureFetch("https://api.example/people/1");
```

A response to an encrypted request must itself be encrypted. A plaintext response is accepted only when the core says the server leaves it unwrapped (HEAD, 1xx, 204, 205, 304) or for status 400 or above; anything else throws `XWingHPKEError` with code `invalid_format` (it could have been forged by an attacker on the path). Redirects are never followed, because `Location` is not authenticated: a 3xx answer is decrypted and returned. `signal` and the other request options are forwarded.

## Databases

```js
import { encryptedTransformer } from "xwing-hpke/typeorm";
@Column({ type: "text", transformer: encryptedTransformer({ keyring: ring, aad: ["people", "ssn"], mode: "text" }) })
ssn;
```

`mode` is `"text"` (armored text), `"binary"` (raw bytes) or `"json"` (JSON, stored as encrypted text). `aad` is `[table, column, ...extra]`; the context is `xwing-hpke:db`. NULL passes through. Values are never coerced: text mode accepts only strings and binary mode only bytes (`invalid_argument` otherwise). Errors never contain the plaintext.

- **Dialects.** TypeORM works with any dialect in text and JSON modes. **Drizzle is supported on SQLite only in v1** (`xwing-hpke/drizzle` is built on `drizzle-orm/sqlite-core`).
- **PostgreSQL `bytea`.** Binary mode is verified on SQLite. How `bytea` comes back (Buffer, hex string) depends on the ORM's driver, so use text or JSON mode on PostgreSQL.
- **Plaintext after a read.** Entities and Drizzle rows hold the decrypted values; `util.inspect(entity)` and `JSON.stringify(entity)` show them. Neither TypeORM nor Drizzle can hide attributes, so do not log whole entities.
- **Loaded entities hold decrypted values.** The adapters keep no plaintext copy beyond the ORM's own attribute values, but a loaded TypeORM entity or Drizzle row contains the decrypted data. Do not cache it or serialize it to an untrusted store (a cache, a session, a log).
- **Encrypt-only keyrings** (public keys only) can `insert()` and `update()`. Every read with a keyring that lacks the row's secret key raises `unknown_key`, in TypeORM and Drizzle alike. TypeORM `save()` of an existing row first reads it back, so it fails with `unknown_key` too: use `insert()`/`update()` with such a keyring. With Drizzle, `update().returning()` commits the update and then throws `unknown_key` when it decrypts the returned row, so do not retry it.
- **No filtering.** Ciphertext is randomised: `where` on an encrypted column never matches.
- **Swapping between rows.** `aad` binds a value to its table and column, not to its row. Someone who can write to the database can copy a value to another row of the same column. `aad` extras are static and do not prevent this.

## Packaging and checks

`npm pack` builds the TypeScript and fails if the native binary (`xwing-hpke.node`, from `npm run build:native`) is missing. `npm run gate:pack` packs, installs the tarball and its peers into a temporary directory outside the repository, then `require`s and `import`s every subpath. `npm test` runs the suite (vitest, 100% coverage thresholds).
