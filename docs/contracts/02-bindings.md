# Contract 02 — Language bindings and framework adapters (Python · Node · Ruby)

Bindings wrap the Rust core API ([Contract 01](01-rust-core.md)) and never implement cryptography or byte formats themselves. Gates: [Contract 05](05-quality-gates.md). Names follow each language's conventions: `snake_case` in Python and Ruby, `camelCase` in JS.

## A. Common surface (every language)

| Item | Requirements |
|---|---|
| `SecretKey` | `generate()`, `from_text(str)`, `from_bytes(bytes)`, `to_text()`, `to_bytes()`, `public_key`, `id` (hex str), `open(msg, aad, context)`, `open_text(text, aad, context)` (core A3). Printing or inspecting shows only `id`. |
| `PublicKey` | `from_text`, `from_bytes`, `to_text`, `to_bytes`, `id`, `seal(pt, aad, context)`, `seal_text(pt, aad, context)` (`pqe1m:` armor, core A3). |
| `DataKey` | `generate()`, `id`, `wrap(pk) → bytes`, `wrap_text(pk) → str`, `DataKey.unwrap(bytes\|str, sk)`, `encrypt`, `decrypt`. |
| `Keyring` | Constructor from a list of keys and/or text tokens; `from_text(str)`; `from_env(var = "XWING_HPKE_KEYS")`; `add_*`; `primary_public_key`; `public_keys`; `encrypt`/`decrypt` (bytes); `encrypt_text`/`decrypt_text` (armored str); `encrypt_json`/`decrypt_json` (host JSON values via the host's standard JSON library, UTF-8); `seal`/`open` (always kind M). Safe to share across threads. |
| `encode_aad(parts)` | Contract 00 §10. |
| `inspect(bytes\|str)` | Returns kind, version, suite, key id and length. Never shows secrets. |
| **aad / context arguments** | Optional, default empty. Accept bytes (raw), str (UTF-8, raw), or a list/array of str\|bytes\|int (encoded with `encode_aad`). Anything else is a type error. |
| **Errors** | Base class `XWingHPKEError` with `.code` = a Contract 00 §12 string. Python and Ruby also have subclasses: `InvalidFormatError` (invalid_format, unsupported_version, unsupported_suite), `InvalidKeyError`, `UnknownKeyError`, `DecryptionError`, `ReplayError` (request_expired, replay_detected, replay_store_full), `InvalidArgumentError` (Python: also a `ValueError`), `RandomnessError`. Node uses the single class with `.code`. |

### HTTP (client + server), identical semantics in every language

- **Client:** `seal_request(public_key, method, target, body = empty, content_type = "application/octet-stream")` returns:
  - `headers`: `{"Content-Type": "application/vnd.xwing-hpke"}`, or `{"PQE-Request": …}` for bodyless methods;
  - `body`: bytes, empty when bodyless;
  - `open_response(status, body) → (content_type, body)`.

  The bodyless decision is the core's `is_bodyless`.
- **Server primitive:** `open_request(keyring, method, target, body_or_header, now = current time, window = 300, replay_store = default)` returns `content_type`, `body`, `request_id`, `timestamp` and `seal_response(status, content_type, body) → bytes`.
- **Replay stores:**
  - `MemoryReplayStore(capacity = 100_000)` wraps the core store.
  - Custom stores (for example Redis) implement `check_and_store(request_id: bytes, ttl_seconds: int, now: int) → bool` in the host language. They are called only after successful decryption (Contract 00 §8 step 5).
- **Middleware options** (same meaning everywhere):

  | Option | Default |
  |---|---|
  | `keyring` | required |
  | `require_encryption` | true; plaintext request → 400 with body `REJECTION_BODY` |
  | `exempt_paths` | [] (path prefixes) |
  | `window_seconds` | 300 |
  | `replay_store` | `MemoryReplayStore()` |
  | `bind_target` | true |
  | `max_body_bytes` | 16 MiB → 413 |
  | `max_response_bytes` | 16 MiB. A buffered response body that exceeds it is not sealed; the client gets a plaintext 500 with `REJECTION_BODY`, and the server logs it. This bounds the server memory that anyone holding the public key can make it use. |
  | `serve_public_keys` | false |

- **Public-key endpoint.** When `serve_public_keys` is on, `GET /.well-known/xwing-hpke-keys` returns `{"primary": kid, "keys": [{"id": kid, "public_key": "pqe1pk:…"}]}` as `application/json`. The path is always exempt.
- **What the app sees.** The application sees the decrypted body and the inner Content-Type, and never needs to know the request was encrypted. Responses to encrypted requests are buffered and encrypted with the response status bound into the AAD. Streaming responses are passed through unencrypted only on exempt paths. On a protected path a streamed body is buffered: correctness over latency.
- **Failures** follow Contract 00 §8 (400/413/503). The reason is logged at warning level through the host's standard logger, never sent to the client.

### Cross-binding rules fixed during Stage 2 (normative for all three bindings)
- **JSON helpers.** `encrypt_json(value, …)` returns **armored text** (`pqe1f:`/`pqe1m:`), and `decrypt_json(text, …)` takes that text. The same rule applies to DB JSON columns.
- **Bodyless methods.** `seal_request` with a bodyless method (GET, HEAD, DELETE, OPTIONS) and a non-empty body → `invalid_argument`. The body is never silently dropped.
- **Downgrade protection in clients.** A response to an encrypted request must itself be encrypted. A plaintext response is accepted only when the core's `wraps_response(method, status)` (A11) is false, or when the status is ≥ 400. That covers HEAD, 1xx, 204, 205 and 304. Anything else raises `invalid_format`.
- **Which requests are encrypted.** The server middleware treats a request as encrypted only when:
  - a bodyless method carries a non-empty `PQE-Request` header, or
  - any other method has `Content-Type: application/vnd.xwing-hpke`.

  Everything else counts as plaintext: rejected when `require_encryption` is on, unless the path is exempt.
- **`max_body_bytes`** bounds the bytes on the wire (the encrypted body), checked before decryption. This applies to a declared Content-Length and to streamed bodies alike.
- **Target.** Bind the request target the client sent: path plus `?query`, taken from the raw request URI where the framework exposes it.
- **Errors from the application itself** propagate normally. They are never turned into 400.
- **Validators stripped from encrypted responses.** When the middleware encrypts a response, it removes `ETag`, `Content-MD5`, `Last-Modified` and `Content-Encoding`, because they describe the plaintext. It sets `Content-Type: application/vnd.xwing-hpke` and the length of the ciphertext.
- **Replay store failures fail closed.** If a replay store raises anything other than `rng_failure`, the request is answered with 503 and the failure is logged (code or class only). It is never treated as "not a replay".
- **Logging.** Rejections are logged with the error code only. Keys, plaintext, request ids and ciphertext are never logged, and the response body never contains the reason.
- **Known limitation, documented in each README:** binary DB mode is verified on SQLite. PostgreSQL `bytea` decoding depends on the ORM's driver.

### Rules from the Stage 2 reviews (normative for all three bindings; core helpers are in Contract 01 Amendment A)
- **Exempt paths.** Decided only by `is_exempt_path` (A9): segment-boundary matching, and paths with dot-segments or encoded slashes are never exempt. Exemption only *allows plaintext*. An encrypted request to an exempt path is still decrypted, and its response is still encrypted. The well-known path is answered by the middleware itself.
- **Request headers.** For an encrypted request the middleware deletes every header in `STRIPPED_REQUEST_HEADERS` (A10) before the app sees it. That list covers method override, `Accept-Encoding`, `Range`/`If-Range` and the rewrite headers. Never upgrade an encrypted request: a 101 or a websocket upgrade is refused with 500/1008.
- **Response wrapping.** `wraps_response` (A11) decides which responses get encrypted.
  - For every response to an encrypted request, including unwrapped ones, the middleware removes the `STRIPPED_RESPONSE_HEADERS` and sets `Cache-Control: no-store`.
  - Wrapped responses get `Content-Type: application/vnd.xwing-hpke` and the length of the ciphertext.
- **No plaintext bypass.** For an encrypted request:
  - connection hijacking (Rack `rack.hijack`, and equivalents) is disabled;
  - a response that carries any `SENDFILE_HEADERS` is replaced by a 500 and logged;
  - streaming and file responses are buffered, then sealed.
- **Sealing failures.** If the response cannot be sealed (invalid inner content type, `rng_failure`, or any other error), the client gets a plaintext `500` with the body `REJECTION_BODY`, and the error code is logged. The process never crashes, the app's plaintext is never sent, and framework patches are always restored (`try/finally`).
- **Well-known path.** The path is special only when `serve_public_keys` is on. Then the middleware answers GET/HEAD with `public_keys_document` (A8) and returns 405 for other methods. When the option is off, it is an ordinary path.
- **Clients never follow redirects automatically**, because `Location` is not authenticated. A 3xx response is decrypted and returned to the caller. Clients forward the remaining host options (for example a fetch `signal`) unchanged.
- **Target binding** uses the raw request target as the client sent it. If a framework only exposes a rewritten or normalised URL, the adapter uses the raw URL where the server provides one (for example `request.originalUrl`, or `env.incoming.url` on `@hono/node-server`). Any remaining limitation goes in the README.
- **Raw writes (Node).** For an encrypted request, writes to the raw response object (`reply.raw`, `reply.hijack()`, `res.socket`) are buffered and sealed, or fail closed with 500. They are never sent as plaintext.
- **One module instance (Node).** CJS and ESM entry points share one handle registry, one error class and one default replay store. For example, the ESM build re-exports the CJS build, or the shared state lives on `globalThis[Symbol.for("xwing-hpke")]`.
- **Strict DB inputs.** Text mode accepts only strings, and binary mode accepts only bytes. Anything else raises `invalid_argument`; values are never silently coerced.
- **Dialect scope (v1).** Drizzle is supported on SQLite only; TypeORM, SQLAlchemy, Django and ActiveRecord work with any dialect, in text and JSON modes. The README states this.
- **Compression.**
  - `Accept-Encoding` is in `STRIPPED_REQUEST_HEADERS`, so inner compression layers (Rack::Deflater, Starlette/Django GZip, Express `compression`) leave the response alone.
  - If a response to an encrypted request still has a `Content-Encoding` other than `identity`, the middleware does not seal it. It answers a plaintext 500 with `REJECTION_BODY` and logs the error.
- **No plaintext in ORM or driver errors.** Errors raised while writing or reading encrypted columns never contain plaintext parameter values.
  - SQLAlchemy: a `handle_error` listener, or `hide_parameters`, for the affected statements.
  - Other ORMs: check for the same leak and fix it.
  - Each binding needs a test that provokes a bind failure and checks the error text.
- **`aad_extra` in every ORM adapter**, Django included. It holds static extra AAD parts appended after `[table, column]`. Per-row AAD (for example the primary key) is not in v1. The README explains that ciphertexts can be swapped between rows of the same column, and that `aad_extra` does not prevent this.
- **Keyring constructor order.** `Keyring([...])` with any mix of key objects and text behaves exactly like `from_text` applied to the items' text forms joined **in argument order**. The primary key is therefore the first secret or public key in argument order. Wrapped-key tokens are processed last, as in §11. `DataKey` objects are added after everything else, and the whole constructor is atomic. Bindings build the joined text inside the Rust glue, as a `Zeroizing<String>`, so secret text never becomes a host string.
- **Every header view is cleaned.** The `STRIPPED_REQUEST_HEADERS` are removed from every view of the request headers the framework exposes:
  - Node: `req.headers`, `req.rawHeaders` and `request.raw.rawHeaders`;
  - Rack: `HTTP_*` keys in env;
  - ASGI: `scope["headers"]`;
  - WSGI: `HTTP_*` keys in environ.
- **No escape hatches.** For an encrypted request, every raw channel the framework hands the application is guarded or refused:
  - Upgrades of any kind (`Upgrade` header, `req.upgrade`, websocket plugins) are refused before the app runs.
  - Raw sockets and outgoing streams cannot be written: Hono `c.env.incoming`/`c.env.outgoing`, HTTP/2 `reply.raw.stream`, `res.socket`, Rack hijack, the ASGI `pathsend` and `zerocopysend` extensions.
  - Interim 1xx responses carrying headers (103 Early Hints) are suppressed.
  - Guard the real objects, not views of them. In Node, the socket instance and the raw request/response instances are patched for the duration of an encrypted exchange. Every alias that reaches the same object is then covered: `req.client`, `parser.socket`, `_httpMessage` and `outgoing.req`.
  - The protection boundary covers the framework's public APIs and the objects they hand out. Code that deliberately calls private runtime internals (for example `net.Socket.prototype.write.call(...)`) is outside the boundary. The README states this boundary.
- **Replay store results are strict.** A store's `check_and_store` must return a real boolean. Any other value (`0`, `nil`/`None`/`undefined`, a string) counts as a store failure: reply 503 and log it.
- **Bodies of middleware-generated replies.** A 503 carries the body `service unavailable`. Every other status the middleware generates (400, 405, 413 and 500) carries the body `REJECTION_BODY`. All of these are plaintext with `Cache-Control: no-store`.
- **No hidden plaintext copies.** A binding keeps no plaintext copy beyond the ORM's own attribute values. That rules out snapshots or memoised plaintext attached to ciphertext objects, because they leak into `Marshal`, `pickle` or cache serialization. Each README warns that loaded model objects hold decrypted values and must not be cached or serialized to untrusted stores. Change detection for in-place edits may keep only a keyed digest of a decrypted value: HMAC-SHA256 under a random per-process key that is never persisted. The digest is held in a side table the GC cannot drop while the value lives, never on the value or ciphertext objects. This is local bookkeeping, not part of the wire format.
- **Release profile in source distributions.** The standalone manifest generated for gems and sdists carries the workspace `[profile.release]` settings (opt-level, LTO, codegen-units).
- **Node connection ownership.** For an encrypted exchange the Node adapters:
  - send `Connection: close`, and keep the socket guarded from the start of the exchange until the socket is destroyed, never releasing it early. Late writes, timers, heartbeats and pipelined follow-ups therefore cannot reach the wire in plaintext. Keep-alive is not used for encrypted exchanges in v1, and the README states this trade-off;
  - after a refusal (500), make every later write, header call and send on that response a logged no-op that never throws, so the app's own late `res.send` cannot crash the process.
- **No host code inside native constructors.** Native code never holds host object references in memory the host GC cannot see while host code runs. Constructors that take lists accept only real host strings and key objects, with no implicit conversion such as `to_str`, `__str__` or `toString`, so no app code runs mid-construction.
- **Limits work across threads and fibers.** A size limit is enforced with an ordinary exception (or a flag checked before appending), never with non-local control flow that cannot cross a thread or fiber boundary.
- **Text that is not valid UTF-8** (lone surrogates in Python or JS strings, invalid byte sequences in strings tagged as UTF-8) raises `invalid_argument` wherever text is required: key text, keyring text, JSON helpers and armor. The error message names only the problem. The input never appears in the message, `args`, `repr` or any serialized form of the error, and it is never silently replaced (for example with U+FFFD). Plaintext passed as bytes is never interpreted as text.
  JSON helpers check strings before encoding: a value containing a string that is not well-formed Unicode (for example a lone surrogate) raises `invalid_argument`, even where the host's JSON encoder would escape it as `\ud800`. Every binding must be able to decode what any other binding encrypts.
- **One JSON profile for every binding.** The JSON helpers (`encrypt_json`/`decrypt_json` and the ORM JSON columns) share a single profile:
  - **Encoding:** UTF-8 text with no NaN or ±Infinity.
  - **Depth:** writers refuse any value nested deeper than 512 arrays or objects (`invalid_argument`). Readers accept every document of depth 512 or less, and refuse anything deeper (`invalid_format`). No host parser default, such as Ruby's `max_nesting: 100`, may refuse a smaller depth.
  - **Duplicate member names:** readers accept them and the last one wins. This matches how Python and JavaScript parse.
  - **No echo:** errors never echo the input.
  - **Large integers:** integers outside ±(2^53 − 1) are not portable. JavaScript reads them as the nearest double, as I-JSON (RFC 7493) warns. Writers do not refuse them. Each binding's README JSON paragraph says to store such values as strings.
  - **Tests.** Each binding's own suite covers:
    - a depth-512 round trip;
    - depth 513 refused on write, and refused on read (craft the document with `encrypt_text`, then call `decrypt_json`);
    - a duplicate-key document, encrypted with `encrypt_text` and decoded with `decrypt_json`, where the last key wins.
  - **Cross-language interop** is tested in e2e (Contract 06), not with fixtures copied between bindings.
- **Tests must kill mutants.** Each of these behaviours needs a test that fails if the behaviour is broken: replay TTL `2w+1`, target binding, validator stripping, exempt-path matching, downgrade refusal, method-override stripping, and fail-closed replay errors. A reviewer will check this by mutating the code.
- **Replay-store failures.** A replay store that raises any host exception (not only an `XWingHPKEError`) causes a 503 and a log line. The one exception is `rng_failure`, which gives 500.
- **Locks and host callbacks.** Glue never holds a Rust lock while it runs host-language code: error construction, callbacks or allocation that can switch threads. Each binding needs a two-thread regression test with a timeout, covering errors raised under a read lock while another thread writes.
- **Options.** Middleware options are validated at construction. A bad option raises `invalid_argument` or a type error; it never fails per request.
- **ORM.** Encrypted attributes are filtered out of model `inspect`/`repr`/log output wherever the ORM supports it (ActiveRecord `filter_attributes`, and the equivalent elsewhere). An encrypt-only keyring must be able to insert **and update**. Reads with a keyring that lacks the row's secret key always raise `unknown_key`, in every ORM. If an ORM decrypts before it updates (for example TypeORM `save()`), that update also raises `unknown_key`. The README then names the decrypt-free update path (`update()`/`insert()`).
- **Encodings (Ruby).** Strings are taken as their raw bytes whatever their encoding. Inputs are never transcoded, and the bytes never appear in error messages.
- **README (required, one per binding; structure, examples and checks in [Contract 09](09-package-readmes.md)).** It covers:
  - quickstart;
  - where the middleware sits in each supported framework's stack, relative to ETag, compression, method-override, sendfile and static-file layers;
  - that `MemoryReplayStore` is per process, so multi-process servers (Puma cluster, gunicorn workers, Node cluster) need a shared store;
  - the PostgreSQL `bytea` limitation;
  - the licence (source-available).
- **Source distributions build outside the repo.**
  - Gems and sdists ship a standalone native crate: concrete manifest fields, an empty `[workspace]` table, the core vendored from `cargo package` output and referenced by path, and `Cargo.lock`.
  - Gate: install the built artifact into a temporary directory outside the repo, then import/require every adapter.
  - The documented gate command must produce the LICENSE itself; a separate rake/npm step must not be needed first.

### Database adapters, identical semantics

- `aad = encode_aad([table, column, ...extra])` and `context = "xwing-hpke:db"`.
- Text columns store `keyring.encrypt_text(...)`. Binary columns store the raw bytes. JSON is serialized, then stored as encrypted text.
- `NULL` passes through unchanged. A decryption failure raises; it never returns placeholder data.
- Querying or filtering by an encrypted column is not supported. Where the ORM allows it, raise a clear error; Django allows only `isnull`.
- An encrypt-only keyring (public keys only) can write; reads raise `UnknownKeyError` (the write-only producer pattern).

### Packaging (all languages)
Licence metadata and the bundled `LICENSE` copy follow `docs/architecture/overview.md` (Licensing). Generate the copy at build or pack time from the root `LICENSE` and git-ignore it. Package descriptions say "source-available".

## B. Python — `bindings/python` (PyPI `xwing-hpke`)

- maturin + PyO3 0.30, `abi3-py311`, module `xwing_hpke._native`, pure-Python package in `python/xwing_hpke/`, `py.typed` + `_native.pyi`. Use `Python::detach` around every crypto call.
- Modules:
  - `xwing_hpke` (core re-exports)
  - `xwing_hpke.http` (client helpers + `open_request`)
  - `xwing_hpke.asgi.XWingHPKEMiddleware` (FastAPI, Starlette, any ASGI)
  - `xwing_hpke.wsgi.XWingHPKEMiddleware` (Flask, Django-WSGI, any WSGI)
  - `xwing_hpke.httpx.XWingHPKETransport` (sync and async)
  - `xwing_hpke.sqlalchemy`: `EncryptedBytes`, `EncryptedText`, `EncryptedJSON` TypeDecorators. Default AAD = `[table, column]`, filled in automatically when the column attaches to a Table; an explicit `aad_extra=` is allowed. Using one without a table/column raises `InvalidArgumentError` at bind time.
  - `xwing_hpke.django`: `EncryptedTextField`, `EncryptedBinaryField`, `EncryptedJSONField`. The keyring comes from `settings.XWING_HPKE_KEYRING` (a Keyring or a callable), otherwise from the `XWING_HPKE_KEYS` env var. AAD = `[db_table, column]`.
- Optional extras in `pyproject.toml`: `sqlalchemy`, `django`, `httpx`. The core has no runtime Python dependencies.
- Tests (pytest, real frameworks):
  - FastAPI + Starlette TestClient;
  - Flask test client;
  - Django test client with sqlite (settings module inside `tests/`);
  - SQLAlchemy 2 with a sqlite file;
  - httpx transport against the FastAPI app (ASGI transport) and against a live uvicorn server on localhost;
  - threads: `Keyring` used from 8 threads concurrently.
- Dev environment: `uv venv bindings/python/.venv`, install dev deps there. Install `maturin` with `uv tool install maturin`.

## C. Node — `bindings/node` (npm `xwing-hpke`)

- napi-rs v3 (crate `xwing-hpke-node`) plus TypeScript sources in `ts/`, compiled to `dist/`. `exports` subpaths:

  | Subpath | Exports |
  |---|---|
  | `xwing-hpke` | Core API + types |
  | `xwing-hpke/express` | `xwingHPKE(options)` middleware. Must run before body parsers; it sets `req.body` from the inner content type (JSON → object, text/* → string, other → Buffer) and marks `req._body = true`. |
  | `xwing-hpke/fastify` | Plugin |
  | `xwing-hpke/fetch` | `withXWingHPKE(handler, options)` for Web-standard `(Request) => Response` servers (Hono, Next.js route handlers, Bun, Deno) and `createFetch({ publicKey, fetch? })` client |
  | `xwing-hpke/typeorm` | `encryptedTransformer({ keyring, aad: [table, column], mode: 'text'\|'binary'\|'json' })` |
  | `xwing-hpke/drizzle` | `encryptedText`, `encryptedBytes`, `encryptedJson` custom types (`aad` required) |

- Inputs accept `Buffer | Uint8Array | string`; outputs are `Buffer`. Both `require()` and `import` must work, with a test for each.
- Node ≥ 20. Tests:
  - vitest;
  - Express 5 via supertest;
  - Fastify 5 via `inject`;
  - Hono `app.request`, plus a live `node:http` server;
  - TypeORM and Drizzle on **sql.js** (WASM SQLite, no native compile);
  - `createFetch` against a live local server.

## D. Ruby — `bindings/ruby` (gem `xwing-hpke`)

- magnus 0.9 + rb-sys (ext crate `xwing-hpke-ruby` in `ext/xwing_hpke/`, workspace member). Ruby ≥ 3.3, needed for `ObjectSpace::WeakKeyMap` (local: 4.0). Module `XWingHPKE`.
- Strings: binary results are `ASCII-8BIT`; text armor and plaintext from `decrypt_text` follow the Python rule (bytes stay binary; `decrypt_json` returns Ruby objects).
- Files:
  - `lib/xwing_hpke.rb` (core)
  - `lib/xwing_hpke/http.rb`: `seal_request`, `open_request`, and `XWingHPKE::HTTP::Client` built on Net::HTTP
  - `lib/xwing_hpke/rack.rb`: `XWingHPKE::Rack::Middleware` for Rails, Sinatra and any Rack app. It replaces `rack.input`, `CONTENT_TYPE` and `CONTENT_LENGTH`.
  - `lib/xwing_hpke/active_record.rb`: `pq_encrypts :ssn, :notes, type: :text|:binary|:json, aad_extra: []` plus the attribute `Type`. The keyring comes from `XWingHPKE.configure { |c| c.keyring = … }` or `XWING_HPKE_KEYS`.
- Gems install with bundler into `vendor/bundle`; never install system-wide.
- Tests (minitest):
  - Rack::MockRequest with a Rack app and a Sinatra app;
  - ActiveRecord with sqlite3 (file DB);
  - `HTTP::Client` against a live Puma or WEBrick server on localhost;
  - threads: `Keyring` used from 8 threads.

## Acceptance checks (each language)

1. Common surface complete. The API-surface test enumerates every export and asserts each is exercised.
2. Shared vectors pass (Contract 05 rule 3), including the HTTP `Q` vectors.
3. Error mapping: one test per error code, checking the class and `.code`.
4. Every adapter is tested with its real framework. HTTP tests cover:
   - success for POST/JSON and GET (header form);
   - tampered body → 400;
   - replay → 400;
   - expired → 400;
   - plaintext request → 400 when required;
   - exempt path passes;
   - `max_body_bytes` → 413;
   - `serve_public_keys` endpoint;
   - wrong target → 400 with `bind_target`.
5. DB tests cover write/read round trips, NULL, rotation (old rows readable after a new primary), cross-column copy → error, and encrypt-only keyring behaviour.
6. All Contract 05 gates for the language are green; the package builds (wheel / npm pack / gem build).
