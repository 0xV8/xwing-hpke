# Stage 2 review: Node binding (`bindings/node`)

Scope: `bindings/node/**` (excluding `node_modules`, `dist`, `coverage`). Checked against:
- Contract 02 §A, including "Cross-binding rules fixed during Stage 2" and "Rules from the Stage 2 reviews";
- Contract 02 §C;
- Contract 00 §8, §10, §11, §12;
- Contract 01 Amendment A;
- Contract 05 (Node row, binding-glue coverage);
- the threat model and Licensing sections of `docs/architecture/overview.md`.

This file is the fixer's work order and the re-review checklist. Every finding has a stable ID. A finding is closed when its fix is in place and the named test exists, fails on the old code and passes on the new code.

Status labels:
- **CONFIRMED**: reproduced by a test run or a scratch experiment.
- **CONFIRMED (code)**: evident from the source alone.
- **PLAUSIBLE**: inferred, not reproduced.

Evidence scripts are in `$SCRATCH/review-node/`, cited below by file name only. That directory is temporary and may be cleared. Each script imports the compiled `dist/` build and the frameworks from `bindings/node/node_modules`.

## Baseline (state at review time)

| Check | Result |
|---|---|
| `npx vitest run` | 11 files, 175 tests, all pass |
| `npx vitest run --coverage` | 100% statements/branches/functions/lines over 14 files. The include is `ts/src/**/*.ts`, so all adapters are measured. |
| `tsc --noEmit -p tsconfig.json` | clean |
| `biome check .` | clean |
| Glue coverage | Re-reported from the existing `target/node-cov/crypt.profdata` with `llvm-cov report --ignore-filename-regex '(/crates/\|\.cargo/registry\|/rustc/)'`: 100% lines, 98.48% regions (8 regions missed; see N21a). |
| `catch_unwind` | Present on every exported function and method. |
| Error mapping | All 11 Contract 00 §12 codes are mapped. Unknown native errors become `invalid_argument`. |
| Packed tarball, built tree | Installed outside the repo, `require` and `import` work for every subpath. `xwing-hpke/drizzle` needs its optional peer `drizzle-orm`. |
| Not run | `cargo clippy -p xwing-hpke-node`, `napi build --release` (the reviewer was told not to rebuild native code). |

Verified correct (no action needed):
- Single-use response opener and sealer.
- The replay check runs after authentication with TTL `2w+1`.
- `max_body_bytes` applies to a declared Content-Length, to chunked bodies and to the header form. A live 12 MiB slow upload got 413 on Express, Fastify and Hono (`e5-limit.mjs`). A successful chunked POST works on all three (`e11-chunked-ok.mjs`).
- Express binds `originalUrl`.
- The 400/413/500/503 mapping (except N11).
- Application errors propagate.
- When a response is wrapped, the old validator set is stripped (see ND2 for the new set).
- The inner content type cannot inject headers.
- `inspect`, `toString` and `toJSON` show only the id.
- Native handles cannot be reached or forged (`exports` blocks `native.cjs` and `dist/*/internal.js`).
- The default replay store is bounded at 100 000.
- `pool: "threads"` is fine: child processes cover `fromEnv` and the dist checks.
- Tarball contents: no tests, source maps or `.env`. `"license": "SEE LICENSE IN LICENSE"`. The description says "source-available". Every subpath has `.d.ts` files for both `import` and `require`. All peers are optional.
- `vectors.test.ts` runs all 45 entries of `test-vectors/v1.json`. The 46th test is an extra `inspect` check (verified with `--reporter=verbose`).
- No TypeScript code parses armor prefixes, headers or kinds. The one parser duplication is in the Rust glue (N6).

---

## Findings from the first review (N1–N21)

### N1: `createFetch` accepts plaintext responses for any status (downgrade attack)
- **Severity:** critical. CONFIRMED (`e1-downgrade.mjs`).
- **Where:** `ts/src/fetch.ts:107-108`. Contradicts the Stage 2 rule "Downgrade protection in clients".
- **Failure:** when the response Content-Type is not `application/vnd.xwing-hpke`, the code returns the response unchanged, whatever its status. A man-in-the-middle answered an encrypted POST with a plaintext `200 application/json {"balance":1000000000,"note":"forged by MITM"}`, and the client accepted it as genuine. The suite asserts this bug: `test/fetch.test.ts:144-156` ("uses a custom underlying fetch") expects a plaintext 200 to be accepted.
- **Fix:** accept a plaintext response only when the status is 204 or 304, the method is HEAD, or the status is ≥ 400. In every other case throw `XWingHPKEError("invalid_format")`. Use A12 `is_media_type` for the content-type check (see the mapping section).
- **Killing test:** a live server returns a plaintext 200 → `createFetch` rejects with `code: "invalid_format"`. Plaintext 204, 304, HEAD, 400 and 503 responses are still passed through. Invert `fetch.test.ts:144-156`.

### N2: Fastify sends plaintext when the app writes to `reply.raw` or calls `reply.hijack()`
- **Severity:** important. CONFIRMED (`e4-fastify.mjs`).
- **Where:** `ts/src/fastify.ts:68-80`. Encryption only happens in `onSend`, and Fastify never runs `onSend` for raw writes or hijacked replies.
- **Failure:** on a protected path, with an encrypted request:
  - `reply.raw.writeHead(200, {"content-type": "text/event-stream"}); reply.raw.write("data: account=12345 balance=999")` reaches the wire in plaintext;
  - `reply.hijack(); reply.raw.end("hijacked secret")` reaches the wire in plaintext.
- **Fix:** for opened requests, patch `reply.raw` write/writeHead/end in `onRequest`. Use one buffering helper shared with Express (see N3). Disable or reject hijacking: `reply.hijack()` for an encrypted request must give a 500 with a log line, or destroy the socket. See also NC1.
- **Killing test:** a live Fastify server with an encrypted GET to an SSE route that writes through `reply.raw`. The wire body is not plaintext and is either decryptable or a 500. A `reply.hijack()` route never emits plaintext.

### N3: an Express response-sealing failure crashes the process
- **Severity:** important. CONFIRMED (`e3-express.mjs`, `e3b-crash.mjs`; the process exits with code 1).
- **Where:**
  - `ts/src/express.ts:70-71`: `finish()` runs before `restore()`, so the patched methods stay installed when it throws.
  - `ts/src/guard.ts:145-152`: `wrap` has no error handling.
  - `src/http.rs:152`: `self.sealer.take()` runs before `seal()`, so a failed seal still uses up the single-use sealer.
- **Failure:** a response Content-Type longer than 255 bytes or containing non-ASCII bytes (for example `res.type(req.query.format)`, i.e. reflected from the request) makes sealing fail with `invalid_argument`. Express's error handler calls the still-patched `res.end`, which throws `XWingHPKEError: response already used` uncaught, and Node exits. An `rng_failure` during sealing has the same effect. On Fastify the same app path produces a plaintext 500 whose message is "response already used".
- **Fix:**
  - `wrap` catches any failure, logs the code, and returns a plaintext 500 reply. Use A4 for the status.
  - Express uses `try { reply = finish(...) } finally { restore() }`.
  - Optionally, the glue validates its arguments before taking the sealer.
- **Killing test:** an Express route sets a 300-byte Content-Type and receives an encrypted GET. The response is a 500, the process keeps running, and a second request still works. Same test for Fastify and the fetch adapter.

### N4: unwrapped HEAD responses leak a hash of the plaintext through validators
- **Severity:** important. CONFIRMED (`e7-head.mjs`).
- **Where:** `ts/src/guard.ts:146`, `ts/src/express.ts:72`, `ts/src/fetch.ts:66`, `ts/src/fastify.ts:76`.
- **Failure:** HEAD responses to encrypted requests are not wrapped and keep Express's automatic weak ETag, which is `W/"len-sha1(body)"`. An encrypted HEAD to `/diagnosis` returned `etag: W/"12-972Orl6wVD0HYnG11aFC6ZlWia0"` and `content-length: 18`. A passive observer can confirm the guess `{"hiv":"positive"}` offline.
- **Fix:** for every response to an encrypted request, including unwrapped ones (HEAD, 1xx, 204, 205, 304), remove the A10 `STRIPPED_RESPONSE_HEADERS` and set `Cache-Control: no-store`. This is the new Stage 2 rule; it is tracked jointly with ND1 and ND3.
- **Killing test:** an encrypted HEAD to an Express `res.json` route returns no `etag`, no `content-md5`, no `last-modified` and no plaintext `content-length`, and does return `cache-control: no-store`. Same test for Fastify and the fetch adapter.

### N5: the Drizzle adapter only works with SQLite
- **Severity:** important. CONFIRMED (a scratch `pgTable` check: runtime error `colBuilder.buildExtraConfigColumn is not a function` and `tsc` error TS2769).
- **Where:** `ts/src/drizzle.ts:1` imports `customType` from `drizzle-orm/sqlite-core`; `ts/src/drizzle.ts:9` hard-codes `blob`/`text`.
- **Failure:** `pgTable(..., { ssn: encryptedText(...) })` throws at runtime and does not type-check, so the adapter cannot be used with PostgreSQL or MySQL.
- **Fix:** provide per-dialect custom types (pg-core with `bytea`/`text`, mysql-core with `varbinary`/`text`), or a dialect parameter. At minimum, the README states "SQLite only" and the orchestrator accepts that.
- **Killing test:** a Postgres-dialect table built with `encryptedText` and `encryptedBytes` type-checks and generates SQL (for example via `PgDialect.sqlToQuery` on an insert). If a real database is required, use PGlite or document the gap.

### N6: the glue re-implements keyring text parsing (repo-rule violation)
- **Severity:** important. CONFIRMED (`e9-keyring.mjs`).
- **Where:** `src/keyring.rs:40-71` (`add_text`) duplicates the core's `Keyring::from_text` (`crates/xwing-hpke/src/keyring.rs:26-43`): comma/whitespace tokenizing, dispatch on the `pqe1sk:`/`pqe1wk:` prefixes, and the ordering rule "wrapped keys after the others" (Contract 00 §11). Related: `ts/src/keyring.ts:16` (constructor) and `ts/src/keyring.ts:70` (`addWrappedDataKey`).
- **Failure:**
  - `new Keyring([wkText, skText])` fails with `unknown_key`, while `Keyring.fromText("wk sk")` succeeds, because each item is processed on its own.
  - `addWrappedDataKey(string)` forwards to `addText` and silently accepts `pqe1pk:` and `pqe1sk:`. On an empty ring, a supplied public key becomes the **primary encryption key**.
  - When `addText` fails part-way, it leaves the ring partly changed.
- **Fix:**
  - The glue's `add_text` calls the core's A2 `Keyring::add_text`, which is atomic.
  - The constructor joins all string items into one `add_text` call. Key objects are added first, in list order.
  - `addWrappedDataKey(string)` accepts only `pqe1wk:`: decode in the core, then `add_wrapped_data_key`. Anything else is `invalid_format`.
- **Killing tests:**
  - `new Keyring([wk, sk])` succeeds.
  - `addWrappedDataKey(pkText)` is `invalid_format`, and the ring is unchanged.
  - `addText("sk sk")` is `invalid_argument`, and the ring is unchanged (0 keys).

### N7: tests still pass when security logic is broken
- **Severity:** important. CONFIRMED (scratch copy `mut/`: all 4 mutations below survive, 68/68 HTTP, Express, Fastify and fetch tests pass).
- **Surviving mutations:**
  - TTL `2 * window + 1` changed to `window` (`ts/src/http.ts:120`). This re-opens replays.
  - Express `target: req.originalUrl` changed to `req.url` (`ts/src/express.ts:93`).
  - Validator-stripping lists emptied (`ts/src/express.ts:73`, `ts/src/fetch.ts:68`).
  - Exempt matching changed from `startsWith` to `includes` (`ts/src/guard.ts:116`).
- **Weak tests:**
  - `test/fetch.test.ts:144-156` asserts the N1 bug.
  - `test/express.test.ts:160` ("copes with a client that aborts mid-body") has no assertion.
  - `test/http-suite.ts:217` ("uses console as the default logger") never checks the logger.
  - The Hono `/etag` route (`test/fetch.test.ts:21`) is never requested.
  - No Express test checks header stripping.
  - `test/http-suite.ts:138` has no negative exempt case.
  - `test/core.test.ts:22` (the API-surface test) enumerates only the root exports. Contract 05 requires every exported class, method and function, including subpaths.
- **Fix and killing tests:**
  - A custom store records the `ttlSeconds` and `now` it receives. Assert `ttl === 2*window+1` (A5) and that `now` is the server time.
  - Mount Express as `app.use("/api", router)`, with the middleware inside the router, and assert an encrypted request to `/api/x?q=1` succeeds.
  - Header-stripping assertions on all three adapters (see ND2).
  - Negative exempt cases (see NA1).
  - An abort test that asserts the logged code and that nothing hangs.
  - A logger test that spies on `console.warn`.
  - Extend the API-surface test to the subpath exports and to class methods.

### N8: exempt paths match by raw string prefix
- **Status:** superseded by **NA1**, which keeps this issue's checks and adds the new rule. Close N8 when NA1 is closed.

### N9: an empty `PQE-Request` header counts as encrypted
- **Severity:** minor. CONFIRMED (`e2-guard.mjs`).
- **Where:** `ts/src/guard.ts:122` checks only `header === undefined`.
- **Failure:** with `requireEncryption: false`, a GET with `PQE-Request: ""` gets 400 "invalid encrypted request" instead of passing as plaintext. The Stage 2 rule says a *non-empty* header. Python uses a truthiness check.
- **Fix:** classify with A12 `is_encrypted_request`.
- **Killing test:** lax mode with an empty header passes. Strict mode with an empty header gives 400 "encrypted request required".

### N10: the keys path always passes through as plaintext
- **Severity:** minor. CONFIRMED (`e2-guard.mjs`).
- **Where:** `ts/src/guard.ts:115` and `ts/src/guard.ts:161`.
- **Failure:** with `servePublicKeys` off, POST, PUT and DELETE to `/.well-known/xwing-hpke-keys` pass to the app unencrypted, even when encryption is required. Python and Ruby give the path special treatment only when serving keys.
- **Fix:** treat `WELL_KNOWN_PATH` (A7) specially only when `servePublicKeys` is on. The middleware answers GET itself (body from A8). Every other request to that path is classified normally.
- **Killing test:** with serving off and strict mode, a plaintext POST to the path gives 400. With serving on, GET returns exactly the A8 document bytes.

### N11: replay-store failures and body-read failures are misclassified
- **Severity:** minor. CONFIRMED (`e2-guard.mjs`, `e10-abort.mjs`).
- **Where:** `ts/src/guard.ts:182-188`; option checks at `ts/src/guard.ts:96-108`.
- **Failure:**
  - A custom store that throws `XWingHPKEError` with a code other than `rng_failure` or `replay_store_full` gets 400. The rule is 503 for any host exception except `rng_failure`.
  - Every client abort or body-read error, on all three adapters, is logged as `store_error` (not a real code) and answered 503.
  - A keyring option that is not a `Keyring` gives 503 `store_error` on every request.
- **Fix:**
  - Run the native open and the store call in separate try blocks. Any exception from the store gives 503 and a log line, except `rng_failure`, which gives 500.
  - Map open errors through A4.
  - Classify body-read errors on their own (log `body_read_error`, nothing to send).
  - Validate the keyring at construction (see NE).
- **Killing test:**
  - A store that throws `XWingHPKEError("invalid_format")` → 503.
  - A store that throws a plain `Error` → 503.
  - A store that throws `rng_failure` → 500.
  - A client abort is logged with a non-store code.

### N12: Fastify binds a rewritten URL
- **Severity:** minor. CONFIRMED (`e4-fastify.mjs`).
- **Where:** `ts/src/fastify.ts:44` uses `request.url`, which is the rewritten `raw.url`.
- **Failure:** with `rewriteUrl`, every encrypted request fails with 400 `decryption_failed`.
- **Fix:** use `request.originalUrl` (Fastify 5).
- **Killing test:** a Fastify app with `rewriteUrl` mapping `/v1/*` to `/internal/*` decrypts an encrypted GET to `/v1/x` that was sealed for `/v1/x`.

### N13: the fetch adapter binds the normalised URL, not the raw target
- **Severity:** minor. CONFIRMED (`e6-target.mjs`).
- **Where:** `ts/src/fetch.ts:37` and `ts/src/fetch.ts:42`.
- **Failure:** targets `/a/./b`, `/a/../b`, `/a?` and `/a?q="x"` get 400 on the Hono adapter and 200 on Express. Clients that send the target as-is (Python, Ruby, curl) break.
- **Fix:** use the raw target when the runtime exposes it (`@hono/node-server`: `env.incoming.url`; accept an optional `target(request, env)` hook). Document the normalisation everywhere else.
- **Killing test:** under `@hono/node-server`, a raw `/a/./b` request sealed for `/a/./b` succeeds.

### N14: Express stream consumers hang; the raw body is left readable
- **Severity:** minor. CONFIRMED (`e3-express.mjs`, route `/rawstream`).
- **Where:** `ts/src/express.ts:103-118`, together with `readStream` at `ts/src/express.ts:6-22`.
- **Failure:**
  - The guard has consumed the request stream, and the decrypted body is only in `req.body`. `req.on("data"/"end")` never fires, so multer and busboy would hang.
  - With the header form (GET/DELETE), an unauthenticated raw body stays readable on `req`.
- **Fix:** make the plaintext readable again as `req`'s stream (for example by pushing it back), or replace `req`'s readable side. Discard any raw body on header-form requests. If neither is done, document both limitations.
- **Killing test:** a route that reads `req` as a stream receives the plaintext and finishes. A GET with a header-form `Q` plus a raw body exposes no raw bytes to the app.

### N15: Express drops `res.end` callbacks
- **Severity:** minor. CONFIRMED (`e3-express.mjs`, route `/endcb`).
- **Where:** `ts/src/express.ts:67-68`, `ts/src/express.ts:72` and `ts/src/express.ts:79`.
- **Failure:** `res.end(cb)` and `res.end(chunk, cb)` never call `cb`.
- **Fix:** take the callback from the end arguments and pass it to the real `end`.
- **Killing test:** an end callback fires for both the wrapped and the unwrapped (HEAD) path.

### N16: `createFetch` drops most request options
- **Severity:** minor. CONFIRMED (code).
- **Where:** `ts/src/fetch.ts:102-106` forwards only `method`, `headers` and `body`.
- **Failure:** `signal` (timeouts and aborts), `redirect` and the other `RequestInit` fields are silently ignored.
- **Fix:** forward `signal: request.signal`, `redirect: request.redirect` and the remaining fields of `init`.
- **Killing test:** `AbortSignal.timeout(50)` against a server that delays 1 s rejects with an `AbortError`. `redirect: "manual"` returns the 3xx response.

### N17: dual-package hazard between the CJS and ESM builds
- **Severity:** minor. CONFIRMED (`consumer/dual.mjs`).
- **Where:** the two separate builds under `package.json` `exports`; the handle registry at `ts/src/internal.ts:16`; the default store at `ts/src/http.ts:95-100`; the `#add` fallthrough at `ts/src/keyring.ts:37-42`.
- **Failure:**
  - An ESM `SecretKey` passed to the CJS `Keyring` throws `TypeError: expected a DataKey`. The message is misleading because `#add` falls through to the DataKey branch.
  - A request accepted by the ESM `openRequest` is **accepted again** by the CJS `openRequest`, because each build has its own "process-wide" default store.
  - `XWingHPKEError` is a different class in each build, so `instanceof` fails across them.
- **Fix:** make the ESM entry a thin re-export of the CJS build, or keep the registry, the default store and the error class on `globalThis[Symbol.for("xwing_hpke.v1")]`. Make `#add` raise "expected a key or key text" for unknown items.
- **Killing test:** a mixed `import` + `require` test: an ESM key works in a CJS keyring, a replay across the two builds is rejected, and `instanceof` holds both ways.

### N18: DB text mode silently converts non-strings
- **Severity:** minor. CONFIRMED (`e8-db.mjs`).
- **Where:** `ts/src/db.ts:38` and `ts/src/db.ts:50` use `String(v)`.
- **Failure:** an object round-trips as `"[object Object]"`, and a Buffer comes back corrupted (lossy UTF-8).
- **Fix:** in text mode, accept only `typeof v === "string"`; anything else throws `invalid_argument` (or a `TypeError`). Keep NULL/undefined passing through.
- **Killing test:** `encode({a: 1})` and `encode(Buffer)` in text mode both throw.
- Verified correct: garbage stored values raise `invalid_format`; NULL passes through; encrypt-only rings fail reads with `unknown_key`; AAD is `[table, column, …]`; context is `xwing-hpke:db`.

### N19: README missing
- **Severity:** important (required by the new rule).
- **Where:** `bindings/node/README.md` does not exist.
- **Failure:** none of the required README content exists.
- **Fix:** write the README with:
  - quickstart;
  - for Express, Fastify and Hono: where the middleware sits relative to ETag, compression, method-override, sendfile and static-file layers, and that it must come before body parsers;
  - `MemoryReplayStore` is per process, so Node cluster and multi-worker deployments need a shared store;
  - a `Keyring` cannot be shared across worker threads; build one per worker;
  - the PostgreSQL `bytea` limitation, and the Drizzle dialect support (N5);
  - ORM entities hold plaintext after a read (NG1);
  - encrypt-only update behaviour (NG2);
  - header-form and normalisation notes (N13, N14);
  - licence: "source-available".
- **Killing test:** review checklist only.

### N20: smaller contract mismatches
- **Severity:** minor. CONFIRMED (`e9-keyring.mjs`, code).
- **Problems:**
  - N20a: `Keyring.open` accepts kind F (`ts/src/keyring.ts:133-135`). The contract says seal/open are always kind M.
    - Fix: call A1 `Keyring::open`.
    - Test: `open(F)` → `invalid_format`.
  - N20b: `decryptJson` also accepts bytes (`ts/src/keyring.ts:116-118`). The Stage 2 rule says it takes armored text.
    - Fix: either accept only text, or have the contract owner accept the superset explicitly.
    - Test: per that decision.
  - N20c: Express answers an invalid inner JSON body with 400 but does not log it (`ts/src/express.ts:107-115`).
    - Fix: log the rejection code.
    - Test: the logger captures the code.

### N21: nits
- **N21a: untested glue error branches.** Region coverage shows untested error branches:
  - `SecretKey.fromText(bad)` (`src/keys.rs:80`);
  - `DataKey.unwrapText(bad)` (`src/keys.rs:153`);
  - `inspect(bad)` (`src/util.rs:56`);
  - `addText` with a duplicate secret key (`src/keyring.rs:54`);
  - `addText` with a bad wrapped key or a duplicate data key (`src/keyring.rs:67-68`).

  Add one test each. The `NativeUtil` static-method layout hides no logic.
- **N21b: `vectors.test.ts` gaps.**
  - Unknown ops fall into the open-request `default:` branch (`test/vectors.test.ts:36`). Switch on `"open_request"` explicitly and fail on unknown ops.
  - "inspects every vector input" (`test/vectors.test.ts:62`) inspects one vector. Inspect all of them, or rename the test.
  - `load_keyring` with expect `ok` asserts nothing.
- **N21c:** `test/core.test.ts:185`, named "invalid_key", asserts `invalid_format`. Rename it.
- **N21d:** `PublicKey._wrap` is public in the `.d.ts` (`ts/src/keys.ts:48`) and can wrap any object. Make it module-private.
- **N21e:** the fetch adapter does not set the ciphertext Content-Length itself (`ts/src/fetch.ts:71`); the runtime adds it. The rule requires it to be set.
- **N21f:** Fastify's default logger is `console` (`ts/src/guard.ts:108`) instead of `app.log`.
- **N21g:** the peer ranges (`package.json`) allow Express 4, Fastify 4 and TypeORM 0.3, none of which are tested. Narrow the ranges or test them.
- **N21h:** `xwing-hpke.node` contains 39 `$HOME/...` build paths. Build releases with `--remap-path-prefix` / `trim-paths`.
- **N21i:** copies of secret material in the glue are not zeroized:
  - `to_text`/`to_bytes` (`src/keys.rs:94-102`);
  - the `add_text` input (`src/keyring.rs:43`);
  - the opened request body (`src/http.rs:82`).

  Use `Zeroizing` where the copy stays on the Rust side.
- **N21j:** the TS constants copy the core's (`ts/src/http.ts:7-10`, `ts/src/replay.ts:13`, `ts/src/errors.ts` `ERROR_CODES`). Export them from the glue. Media-type parsing is written three times (`guard.ts:80`, `fetch.ts:107`, `express.ts:26`); see the A12 mapping.

---

## Findings against "Rules from the Stage 2 reviews" (addendum)

### NA1: exempt paths use a raw prefix match and accept dot-segments (replaces N8)
- **Severity:** important. CONFIRMED (`e2-guard.mjs`, `e13-exempt.mjs`).
- **Where:** `ts/src/guard.ts:113` and `ts/src/guard.ts:116`.
- **Failure:**
  - With `exemptPaths ["/health", "/public"]`, all of these are exempt: `/healthcare`, `/healthz-evil`, `/publicity/admin`, `/public/../secret.json`, `/public/%2e%2e/secret.json`, `/public%2f..%2fsecret.json`, `/public\..\secret.json`.
  - Real bypass: `express.static` normalises dot-segments *after* the guard has exempted the raw path.
    - Plaintext `GET /secret.json` → 400 "encrypted request required".
    - Plaintext `GET /public/../secret.json` → 200 `{"db_password":"hunter2"}`.
    - Plaintext `GET /public/%2e%2e/secret.json` → 200, same file.
- **Fix:** decide exemption only with A9 `is_exempt_path(path, exempt)`. Remove the TS matching.
- **Killing test:** a table-driven test over all three adapters:
  - `/health` matches `/health` and `/health/x`, and does not match `/healthcare`;
  - an entry ending in `/` matches its subtree;
  - these are never exempt: `.` and `..` segments (also `%2e`/`%2E`), `%2f`, `%5c`, `\`, and paths that do not start with `/`;
  - the Express static-file reproduction above returns 400.

### NA2: encrypted requests to exempt paths are not decrypted, and their responses are not encrypted
- **Severity:** important. CONFIRMED (`e13-exempt.mjs`).
- **Where:** `ts/src/guard.ts:116`. The exempt check returns `pass` before the request is classified.
- **Failure:** an encrypted POST to `/public/echo` reached the app as raw ciphertext (`ct=application/vnd.xwing-hpke len=1207`), and the response went out in plaintext.
- **Fix:** classify first (A12). If the request is encrypted, open it and wrap the response whether or not the path is exempt. Exemption only allows plaintext.
- **Killing test:** an encrypted POST to an exempt path: the app sees the plaintext body and inner content type, and the response decrypts. Same test for all three adapters.

### NB: method-override headers survive on encrypted requests
- **Severity:** important. CONFIRMED for Hono (`e14-override.mjs`, real `hono/method-override`). For Express and Fastify, CONFIRMED that the header reaches the app. That Express's `method-override` package then switches the method is PLAUSIBLE: it was not installed and could not be fetched offline.
- **Where:** `ts/src/express.ts:103-106`, `ts/src/fastify.ts:56-59` and `ts/src/fetch.ts:51-55` delete only `pqe-request`.
- **Failure:** a client seals a POST to `/item`. A man-in-the-middle adds `X-HTTP-Method-Override: DELETE`, and Hono runs the **DELETE** handler. The AAD's method binding is defeated. On Express and Fastify the app sees `x-http-method-override: DELETE`.
- **Fix:** for encrypted requests, delete every header in A10 `METHOD_OVERRIDE_HEADERS` (`x-http-method-override`, `x-http-method`, `x-method-override`) before the app runs. In Express, `req.headers`. In Fastify, `request.raw.headers`. In the fetch adapter, the inner `Headers`.
- **Killing test:** for each adapter, an encrypted POST with each override header: the app sees none of them, and with Hono `methodOverride` configured, the POST handler runs.

### NC1: plaintext bypass through direct socket writes
- **Severity:** important. CONFIRMED (`e15-bypass.mjs`).
- **Where:** `ts/src/express.ts:40-81`. `bufferResponse` patches `res`, not the socket. Fastify hijacking is N2.
- **Failure:** on an encrypted request, `res.socket.end(...)` sent `PLAINTEXT "socket-write secret"` and `res.connection.end(...)` sent `PLAINTEXT "connection secret"`. Buffering covers `res.sendFile`, `pipe` and `stream.pipeline`; those are encrypted correctly.
- **Fix:** for encrypted requests, block direct socket writes. For example, guard `res.socket` and `res.connection` write/end until the sealed response has been written, or give 500 plus a log line, or destroy the socket if they are used. Fastify: N2. Document that WebSocket upgrades never pass through the middleware.
- **Killing test:** an encrypted GET to a route that calls `res.socket.end(...)` never puts plaintext on the wire.

### NC2: sendfile headers are not handled
- **Severity:** important. CONFIRMED (`e15-bypass.mjs`) that the header passes through. That nginx would then serve the file in plaintext is PLAUSIBLE (no nginx in the test environment).
- **Where:** `ts/src/guard.ts:145-152` (`wrap`) and the three adapters' wrap paths.
- **Failure:** `X-Accel-Redirect: /internal/secret.json` passes through on a 200 with an encrypted empty body.
- **Fix:** if a response to an encrypted request carries any header in A10 `SENDFILE_HEADERS` (`x-sendfile`, `x-accel-redirect`, `x-lighttpd-send-file`), replace it with a 500 and log it. `wrap` needs the response headers passed in.
- **Killing test:** for each adapter and each sendfile header: status 500, the header is absent, and a log line is written.

### NC3: Hono `streamSSE` responses are malformed on the wire
- **Severity:** important. CONFIRMED (`e15-bypass.mjs`, `e15b-sse.mjs`).
- **Where:** `ts/src/fetch.ts:67-71`. `transfer-encoding` is not stripped.
- **Failure:** the wrapped response keeps `transfer-encoding: chunked` (and `cache-control: no-cache`). `@hono/node-server` then adds `Content-Length`, and the client fails with `HPE_INVALID_CONTENT_LENGTH`. Called directly, the handler's output decrypts fine.
- **Fix:** apply the full A10 `STRIPPED_RESPONSE_HEADERS` (it includes `transfer-encoding` and `content-length`), then set the ciphertext length and `Cache-Control: no-store`.
- **Killing test:** an encrypted GET to a live `@hono/node-server` route that uses `streamSSE` and `stream()`. The response parses, decrypts, and has no `transfer-encoding`.

### ND1: `Cache-Control: no-store` is never set
- **Severity:** important. CONFIRMED (`e15-bypass.mjs`, `e15b-sse.mjs`).
- **Where:** all three adapters' wrapped and unwrapped paths: `ts/src/express.ts:72-79`, `ts/src/fastify.ts:76-79`, `ts/src/fetch.ts:66-71`.
- **Failure:** no response to an encrypted request carries `Cache-Control: no-store`. An app's `no-cache` passes through.
- **Fix:** set `Cache-Control: no-store` on every response to an encrypted request, wrapped or unwrapped (1xx excepted).
- **Killing test:** for each adapter, a wrapped 200, a HEAD, a 204 and a 304 to encrypted requests all carry `cache-control: no-store`.

### ND2: the stripped-header set is incomplete
- **Severity:** important. CONFIRMED (`e15-bypass.mjs`, route `/digest`: `digest`, `content-digest` and `repr-digest` all survive on a wrapped response).
- **Where:**
  - `ts/src/express.ts:73-75` and `ts/src/fetch.ts:68-69` lack `digest`, `repr-digest`, `content-digest` and `transfer-encoding`.
  - `ts/src/fastify.ts:77` also lacks `content-length` (it is overwritten afterwards) and `transfer-encoding`.
- **Fix:** strip exactly A10 `STRIPPED_RESPONSE_HEADERS`, imported from the glue, not copied.
- **Killing test:** a route that sets every A10 header gets none of them back on a wrapped response. Same test for all three adapters.

### ND3: unwrapped responses to encrypted requests are not stripped
- **Severity:** important. CONFIRMED (`e7-head.mjs`; `e15-bypass.mjs`, route `/304`, kept `etag="plaintext-etag"`).
- **Where:** `ts/src/express.ts:72`, `ts/src/fastify.ts:76` and `ts/src/fetch.ts:66`.
- **Failure:** HEAD, 204 and 304 responses keep ETag, Last-Modified, Content-MD5, the digest headers and the plaintext Content-Length.
- **Fix:** same as N4, with ND1 and ND2 applied to the unwrapped branch too.
- **Killing test:** the N4 test plus a 304 case.

### ND4: `wraps_response` mismatch (205 and 1xx are wrapped)
- **Severity:** minor. CONFIRMED (`e15-bypass.mjs`, route `/205`, returned a 205 with an `application/vnd.xwing-hpke` body).
- **Where:** `ts/src/guard.ts:146` excludes only HEAD, 204 and 304.
- **Fix:** use A11 `wraps_response(method, status)`: false for HEAD, 1xx, 204, 205 and 304.
- **Killing test:** an encrypted request answered with 205 has no body and no vnd Content-Type.

### NE: middleware options are not validated at construction
- **Severity:** important (normative rule). CONFIRMED (`e16-options.mjs`).
- **Where:** `ts/src/guard.ts:96-108`.
- **Failure:** every one of these is accepted at construction and fails on each request instead:
  - `keyring` given as a string: 503 on every encrypted request;
  - `exemptPaths: "/public"`: 500 on every request (`#exempt.some is not a function`);
  - `replayStore: {}`: 503;
  - `logger: {}`: 500 on plaintext requests;
  - `maxBodyBytes: 0`: every encrypted request gets 413;
  - `requireEncryption: "no"` and `servePublicKeys: "yes"`: silently treated as true.
- **Fix:** in the `Guard` constructor, check each type and throw `invalid_argument` (or a `TypeError`) there:
  - `keyring` is a `Keyring` (via `handleOf`);
  - `exemptPaths` is an array of strings, each starting with `/`;
  - `windowSeconds` is an integer ≥ 0;
  - `maxBodyBytes` is an integer ≥ 1;
  - `replayStore.checkAndStore` and `logger.warn` are functions;
  - the booleans are real booleans.
- **Killing test:** for each bad option above, `xwingHPKE(opts)`, `fastify.register(plugin, opts)` and `withXWingHPKE(h, opts)` throw at construction.

### NF: no two-thread regression test for locks and host callbacks
- **Severity:** minor.
- **Where:** `test/` has no `worker_threads` test.
- **Failure:** the rule requires a two-thread regression test with a timeout. The glue itself complies, CONFIRMED (code): no Mutex or RwLock in `src/*.rs`, no `static` state, no JS callbacks, no ThreadsafeFunction. The core `MemoryReplayStore` lock is released inside `check_and_store` before the glue builds the napi `Error`. napi classes are per worker.
- **Fix:** add a test with two `worker_threads` workers, each building a keyring from the same text and a store. Each loops for N iterations over encrypt/decrypt, error-raising calls (bad input, unknown key) and `checkAndStore`. The test has a timeout.
- **Killing test:** that test, which fails on deadlock or crash.

### NG1: ORM entities expose decrypted plaintext in `inspect`/`toJSON`
- **Severity:** minor. CONFIRMED (`e17-orm.mjs`).
- **Where:** `ts/src/typeorm.ts`, `ts/src/drizzle.ts`.
- **Failure:** `util.inspect(entity)` and `JSON.stringify(entity)` show `ssn: '123-45-6789'`, and a Drizzle row prints the same way. Neither TypeORM nor Drizzle has a `filter_attributes` equivalent. TypeORM query logs contain only ciphertext (checked).
- **Fix:** document this in the README. An opt-in redacting wrapper type is optional.
- **Killing test:** review checklist (README). If a wrapper is added, an inspect test for it.

### NG2: encrypt-only update through TypeORM `save()` fails with the wrong error
- **Severity:** minor. CONFIRMED (`e17-orm.mjs`).
- **Where:** `ts/src/db.ts`, the decode path used during TypeORM's reload before an update.
- **Failure:** with an encrypt-only keyring, `insert()` and `update()` work, but `save()` on an existing row fails with `unknown_key`, because TypeORM selects and decrypts first. The rule wants `invalid_argument` with a clear message, and a README note.
- **Fix:** document "use `update()`/`insert()`; `save()` needs to decrypt". Map the decode failure for keyrings with no secret key to `invalid_argument("encrypt-only keyring cannot read; use update()/insert()")`. This decode error also needs a TypeORM test.
- **Killing test:** encrypt-only `save()` on an existing row → `invalid_argument` with that message. `update()` still works.

### NG3: Drizzle `update().returning()` commits, then throws
- **Severity:** nit. CONFIRMED (`e17-orm.mjs`).
- **Failure:** with an encrypt-only keyring, the row is updated and the call then throws `unknown_key`, so a caller may retry an update that already happened.
- **Fix:** document in the README.
- **Killing test:** README checklist.

### NH1: `npm pack` from a clean checkout ships a broken package
- **Severity:** important. CONFIRMED (scratch `clean/`).
- **Where:** `scripts/prepack.mjs` only copies LICENSE; `package.json` `files`.
- **Failure:** in a checkout without `dist/` and `xwing-hpke.node`, `npm pack --dry-run` (the Contract 05 gate command) succeeds but ships only `LICENSE, native.cjs, native.d.cts, package.json`. There is no JS, no native binary and no types. npm silently drops missing `files` entries. The LICENSE part of the rule is met; the package is unusable.
- **Fix:** `prepack` runs `npm run build:ts` and fails if `xwing-hpke.node` or `native-binding.d.ts` is missing. A native build is the release step's job, but its absence must fail the pack.
- **Killing test:** a gate script runs `npm pack` in a clean copy without the native binary and must exit non-zero.

### NH2: no test installs the tarball outside the repo
- **Severity:** important (normative gate).
- **Where:** `test/dist.test.ts`. It resolves `xwing-hpke` by self-reference inside the repo, and `drizzle-orm` from the repo's `node_modules`.
- **Failure:** the rule's gate (install the built artifact into a temporary directory outside the repo, then import/require every adapter) does not exist. A manual run with a built tree passed (`consumer/c.cjs`, `consumer/e.mjs`).
- **Fix:** add a gate test: `npm pack` → `npm install <tgz>` into an `os.tmpdir()` project that also installs the peers → `require` and `import` every subpath and do a round trip.
- **Killing test:** that gate, run in CI, which fails if any subpath is missing from the tarball.

### README rule
Tracked as **N19**. Close it only when every required section listed there exists.

---

## What Amendment A replaces in the Node code

After Amendment A lands, the binding deletes its own logic and calls the core items through the glue.

| Core item | Node code it replaces |
|---|---|
| A9 `is_exempt_path` | `ts/src/guard.ts:113` (target → path split) and `ts/src/guard.ts:116` (`#exempt.some(startsWith)`). Exemption must also move after classification (NA2). |
| A10 `STRIPPED_RESPONSE_HEADERS` | The lists at `ts/src/express.ts:73-75`, `ts/src/fastify.ts:77` and `ts/src/fetch.ts:68-69`. Also apply them on the unwrapped paths `ts/src/express.ts:72`, `ts/src/fastify.ts:76` and `ts/src/fetch.ts:66` (ND3). |
| A10 `METHOD_OVERRIDE_HEADERS` | New deletion next to `ts/src/express.ts:103`, `ts/src/fastify.ts:56` and `ts/src/fetch.ts:52` (NB). |
| A10 `SENDFILE_HEADERS` | New check in `wrap`, `ts/src/guard.ts:145-152` (NC2). |
| A11 `wraps_response` | The condition at `ts/src/guard.ts:146` (ND4). |
| A12 `is_media_type` | `mediaType()` at `ts/src/guard.ts:80-82` and the client check at `ts/src/fetch.ts:107` (N1). `parseInner` in `ts/src/express.ts:25-31` stays: it detects JSON or text in the inner content type. |
| A12 `is_encrypted_request` | The classification at `ts/src/guard.ts:120-126`, which also fixes `ts/src/guard.ts:122` (N9). |

Items from A1–A8 that the earlier findings also depend on:

| Core item | Node code it replaces |
|---|---|
| A1 `Keyring::open` | `ts/src/keyring.ts:133-135` (N20a) |
| A2 `Keyring::add_text` | `src/keyring.rs:40-71` and the TS routing at `ts/src/keyring.ts:16,70` (N6) |
| A4 `ErrorCode::http_status` | The mapping at `ts/src/guard.ts:182-188` (N11) |
| A5 `replay_ttl_secs` | `2 * window + 1` at `ts/src/http.ts:120` (N7) |
| A7 `REJECTION_BODY` / `WELL_KNOWN_PATH` | `KEYS_PATH` at `ts/src/guard.ts:14` and the literals at `ts/src/guard.ts:187` and `ts/src/express.ts:113` (N10) |
| A8 `public_keys_document` | `#keysReply` JSON at `ts/src/guard.ts:160-168` (N10) |
| Core constants | `ts/src/http.ts:7-10`, `ts/src/replay.ts:13` and `ERROR_CODES` in `ts/src/errors.ts`. Expose them from the glue (N21j). |

## Release gate

**Must be closed before release:**
- N1, N2, N3, N4, N6, N7, N19.
- NA1, NA2, NB, NC1, NC2, NC3, ND1, ND2, ND3, NE, NH1, NH2.
- N5, unless the orchestrator accepts "SQLite only" and the README says so.

**Should be closed in the same fix round:** N9–N18, N20, ND4, NF, NG1–NG3.

**Nits:** N21a–N21j.

---

## Re-review (round 2)

Re-checked against the extended contracts: Contract 02 §A "Rules from the Stage 2 reviews" (request/response header lists, compression, ORM errors, `aad_extra`, 101, redirects, mutant-killing tests) and Contract 01 Amendment A (A9 now fails closed on `#`, `?`, `//` entries and `%25`). The core helpers A1–A12 exist in `crates/xwing-hpke/src/http.rs` and `error.rs`, and the glue exposes them through `NativeUtil` (`src/util.rs`).

Round 2 evidence is in `$SCRATCH/review-node/r2/`; the round 1 scripts `e1`–`e17` are one level up. Two of them were adapted to the new `dist/` layout, where the ESM tree only re-exports the entry points: `common.mjs` now loads `guard.js` from `dist/cjs`, and `e8-db.mjs` loads `db.js` from `dist/cjs`.

### Baseline (round 2)

| Check | Result |
|---|---|
| `npx vitest run --coverage` | 13 files, 277 tests, all pass (53 s). v8: statements 644/644, branches 330/330, functions 212/212, lines 541/541, all 100%. |
| `tsc --noEmit -p tsconfig.json` | clean |
| `biome check .` | clean (45 files) |
| `scripts/check-attribution.sh` | OK |
| Pack gate (`test/package.test.ts` → `scripts/pack-gate.mjs`) | passes inside the suite (all 4 checks) |
| Own out-of-repo install (`r2/pack`, `r2/consumer`) | `npm pack` gives 60 files: `xwing-hpke.node`, `LICENSE`, `README.md` and `dist` for both formats, with no tests or sources. Installed in a scratch project, `c.cjs` and `e.mjs` load every subpath and round trip. `dual.mjs` prints "ESM key in CJS Keyring: ok" and "replay rejected: replay_detected", so N17 is fixed. |
| Glue | No locks and no JS callbacks in `src/*.rs`; `catch_unwind` on every export. All 49 `#[napi]` functions are called from the tests (`r2/glue-fns.txt`). I did not rebuild the instrumented native module (RAM limits), so the fixer's "glue 100% lines and regions" was **not re-measured**. |

### Mutation run (my own mutants, on a scratch copy)

`r2/mutants.mjs` (63 mutants) and `r2/mutants2.mjs` (11) work on a copy at `r2/../mut2/`. Each mutant applies one source edit, runs the relevant test files, then restores the file. Results are in `r2/mutants.out` and `r2/mutants2.out`. **66 of 74 were killed.**

Every behaviour the coordinator listed was killed:
- **Replay TTL:** `2*window` and `now=0`.
- **Target binding:**
  - binding `""`;
  - ignoring `bindTarget:false`;
  - Express `req.url`;
  - Fastify `request.url`;
  - Hono normalised URL;
  - the `target` option ignored.
- **Response stripping:**
  - wrapped `remove: []`;
  - unwrapped `remove: []`;
  - list replaced by the sendfile names only;
  - list without `etag`, `transfer-encoding`, `accept-ranges`, `last-modified` or `digest`.
- **Exempt paths (A9):**
  - `startsWith` matching;
  - exemption checked before classification.
- **Downgrade:**
  - plaintext accepted;
  - `>= 300` accepted;
  - 200 accepted.
- **Redirects:**
  - `redirect` default (follow);
  - `signal` dropped.
- **Request-header stripping:**
  - removed on each of the 3 adapters;
  - list reduced to `PQE-Request`;
  - list without `range`.
- **Replay-store failures:**
  - fail open;
  - 400 instead of 503;
  - `rng_failure` → 503;
  - `undefined` counted as fresh.
- **Sendfile:**
  - check removed;
  - only the first header checked.
- **Other responses:**
  - 101 passed through;
  - `Content-Encoding` passed through.
- **Raw writes:**
  - `write` unguarded;
  - `end` unguarded;
  - `res.socket` not guarded;
  - `req.socket` not guarded;
  - `connection` not guarded;
  - early hints;
  - no re-patch after a refusal;
  - no restore;
  - no Content-Length.
- **Body handling:**
  - discard removed;
  - Fastify `preParsing` returning `undefined`.
- **Other paths:**
  - well-known path served always;
  - option checks;
  - header-form limit;
  - abort log label.
- **Database:**
  - DB coercion (text and binary);
  - TypeORM mapping.
- **Round 1 regressions:** N3, N6, N9, N10, N15, N18, N20b, N20c, N21e, N21f, NE.

There were 8 survivors:
- 2 are equivalent:
  - `raw-flushHeaders-real`: the patched `writeHead` already neutralises `flushHeaders`;
  - `N9-header-nonempty`: the core treats `""` and absent the same way.
- 6 are real test gaps; see N2-9.

### Round 1 findings: status

| ID | Status | Evidence |
|---|---|---|
| N1 downgrade | **Closed** | `e1`: `invalid_format`; 3 downgrade mutants killed. A new 205 problem is N2-4. |
| N2 Fastify `reply.raw` / hijack | **Closed** for HTTP/1.1 | `e4`: SSE and hijack sealed. HTTP/2 is N2-3. |
| N3 Express crash | **Closed** | `e3b`: 500, process alive; mutant `N3-seal-uncaught` killed |
| N4 HEAD validators | **Closed** (behaviour) | `e7`: no ETag or Content-Length on HEAD. The test does not cover Content-Length on unwrapped responses (N2-9). |
| N5 Drizzle SQLite-only | **Closed** (accepted) | Contract 02 "Dialect scope (v1)" now allows it; README:110 states it |
| N6 glue keyring parsing | **Closed** | `src/keyring.rs` calls core `add_text`. `add_wrapped_text` checks the kind with core `inspect`. `e9`. Mutant killed. |
| N7 tests do not kill mutants | **Closed** | Mutation run above |
| N9 empty `PQE-Request` | **Closed** | core A12; test in `http-rules.ts:283` |
| N10 keys path | **Closed** | `e2`; mutants `wellknown-always` and `N10-405-dropped` killed |
| N11 misclassified failures | **Closed** | `e2`, `e10`: `body_read_error`; store failures 503 |
| N12 Fastify rewriteUrl | **Closed** | `e4`; mutant killed |
| N13 fetch target | **Closed** | `e6`: 8/8 targets 200 on Express and Hono; `target` option; README:80 |
| N14 stream consumers | **Partly closed** (accepted won't-fix) | Header-form raw bodies are discarded; mutant killed. The body-form remainder is N2-10. |
| N15 `res.end` callbacks | **Closed** | `e3`; mutant killed |
| N16 `createFetch` options | **Closed** | `signal-dropped` mutant killed |
| N17 dual package | **Closed** | `dual.mjs`; pack gate `sameClasses`, `replay` |
| N18 DB coercion | **Closed** | `e8` throws `invalid_argument`; mutants killed |
| N19 README | **Closed** | Every required section is present (quickstart, stack placement, per-process store, `bytea`, licence, `aad` swap note) |
| N20a/b/c | **Closed** | tests in `rules.test.ts`, `core.test.ts`, `express.test.ts`; mutants killed |
| N21a glue error branches | Tests added (`native.test.ts:38-41`); regions not re-measured | |
| N21b–N21f, N21j | **Closed** | |
| N21g peer ranges | Open (won't-fix); see N2-14 | |
| N21h path remap | Open (left to release); see N2-14 | |
| N21i zeroize | Accepted won't-fix: the JS heap keeps copies anyway | |
| NA1, NA2 exempt paths | **Closed** | `e13`; mutants killed. The fragment case is untested (N2-9). |
| NB method override | **Closed** | `e14`: no override on any adapter. rawHeaders caveat: N2-5. |
| NC1 socket writes | **Closed** for Express and Fastify (HTTP/1.1) | `e15`. Still open on Hono `env` and HTTP/2: N2-2, N2-3. |
| NC2 sendfile | **Closed** | `e15` `/accel` 500; mutants killed |
| NC3 Hono SSE | **Closed** | `e15b` |
| ND1, ND3 no-store / unwrapped stripping | **Closed** | mutants killed (the failure reply is not asserted: N2-9) |
| ND2 stripped set | **Closed** (core list) | |
| ND4 `wraps_response` | **Closed** on the server | The client still disagrees: N2-4 |
| NE options | **Closed** | `e16`; mutants killed. Nit: N2-11. |
| NF two-thread test | **Closed** | `threads.test.ts`. Nit: N2-12. |
| NG1, NG3 | **Closed** (README:112-113) | |
| NG2 | Closed for `save()`. The reading that extends it to every read is N2-6. | |
| NH1, NH2 | **Closed** | pack-gate checks 1–4; own install in `r2/consumer` |

### Fixer's readings

1. **TypeORM maps `unknown_key` to `invalid_argument` on every read of an encrypt-only keyring, `find()` included.** Not accepted as is; see N2-6.
2. **After a refused raw write, the patches stay as no-ops.** Accepted.
   - The patches live on the one response object, which is already finished, so no other request sees them.
   - Without them, the app's later writes throw `ERR_STREAM_WRITE_AFTER_END`. Mutant `raw-no-repatch` dies on exactly that unhandled error.
   - The "patches are always restored" rule protects later requests, and that still holds.
3. **`Connection: keep-alive` is kept.** Accepted.
   - Nothing reaches the wire before the 500, because socket writes are refused before they are sent.
   - Node writes the 500 with a correct Content-Length, so the HTTP framing stays intact.
4. **A body-read error gives 400.** Accepted. It is a failure before authentication (Contract 00 §8), it is logged as `body_read_error`, and it is not counted as a store error.
5. **A sealing or sendfile failure drops all app headers.** Accepted. App headers can carry data that belongs to the refused response (`Location`, `Content-Disposition`, `Set-Cookie`). The 500 carries only Content-Type, `Cache-Control: no-store` and Content-Length.
6. **`req.rawHeaders` keeps the stripped headers.**
   - Common Express middleware reads `req.headers`, not `rawHeaders`, so it never sees the stripped headers. That covers `method-override`, `compression`/negotiator, `send`/`serve-static` (Range, If-Range), body-parser/type-is, cors and morgan.
   - Consumers that rebuild headers from `rawHeaders` do see them. **CONFIRMED** with `@hono/node-server`'s `getRequestListener` mounted behind the Express middleware, and with Fastify `request.raw.rawHeaders`. See N2-5.

### New findings (round 2), most severe first

#### N2-1: an encrypted request can be upgraded to a plaintext WebSocket (Fastify + `@fastify/websocket`)
- **Severity:** important. **CONFIRMED** (`r2/e23-fastify-ws.mjs`, with `@fastify/websocket` and `ws` installed in `r2/ws/`).
- **Where:** `ts/src/fastify.ts:35-61`. The guard never checks for an upgrade; it only refuses a 101 written through `res` (`ts/src/guard.ts:245`).
- **Failure:**
  - `@fastify/websocket` routes the upgrade request through Fastify, so the plugin's `onRequest` hook decrypts and authenticates it. The plugin then writes `101` and the frames straight to the socket it captured in the `upgrade` event.
  - Output:
    - plaintext upgrade: `refused with HTTP 400`;
    - encrypted upgrade: `OPEN, got frame "account=12345 balance=999 (plaintext frame)"`.
  - Headers are not authenticated. An on-path attacker can therefore add `Upgrade: websocket`, `Connection: Upgrade` and `Sec-WebSocket-*` to a client's authenticated GET on a route that also has a `wsHandler`. The attacker then receives the route's data as plaintext frames.
  - Contract 02 says "Never upgrade an encrypted request: a 101 or a websocket upgrade is refused with 500/1008". README:53 says upgrades "never pass through the middleware", which is false for Fastify.
  - PLAUSIBLE for Express with `express-ws`, which also routes the upgrade through the app.
- **Fix:** for an encrypted request with `req.upgrade === true`, or with an `Upgrade` header, refuse before the app runs: answer 500 with `REJECTION_BODY` and log `upgrade_refused`. Do this in the guard input (`Incoming.upgrade`) so that all adapters share it. Correct README:53.
- **Killing test:** add `@fastify/websocket` and `ws` as devDependencies. An encrypted GET with upgrade headers must get HTTP 500 (`unexpected-response`), receive no frames, and log `upgrade_refused`. Add an Express variant that sends an `Upgrade` header on an encrypted request and expects 500.

#### N2-2: the fetch adapter under `@hono/node-server` lets the app write plaintext through `env.outgoing`, `env.incoming.socket` and `earlyHints()`
- **Severity:** important. **CONFIRMED** (`r2/e21-hono-outgoing.mjs`, `r2/e21b-hono-incoming-socket.mjs`).
- **Where:** `ts/src/fetch.ts:84`. The handler gets `...rest` (Hono's `env`, which holds the raw Node request and response) unchanged. Only the returned `Response` is sealed.
- **Failure:** the wire, for an encrypted request:
  - **`c.env.outgoing.end(...)` with `RESPONSE_ALREADY_SENT`**, a pattern that `@hono/node-server` documents. Wire: `HTTP/1.1 200 OK … {"db_password":"hunter2"}`, followed by an `ERR_HTTP_HEADERS_SENT` stack in the server log.
  - **`c.env.incoming.socket.write(...)`**. Wire: `socket secret` in plaintext, ahead of the sealed response.
  - **`earlyHints()` from `@hono/node-server/early-hints`.** It writes a plaintext `103 Early Hints` with `Link: </private/report-2026-q4.pdf>; rel=preload` before the sealed 200. The Express and Fastify adapters block this one (`raw.ts` patches `writeEarlyHints`).
  - These violate Contract 02 "Raw writes (Node)". The README:55 claim "Raw writes cannot bypass the encryption" does not hold for Hono.
- **Fix:** for an encrypted request, pass the handler a copy of `env`:
  - `outgoing` (also `env.server.outgoing`, which `earlyHints` reads) and `incoming.socket` become guarded views. Every writer (`writeHead`, `write`, `end`, `flushHeaders`, `writeEarlyHints`, `writeProcessing`) and every socket writer refuses.
  - A refusal turns the result into the 500 with `REJECTION_BODY` and a log line, whatever the handler returns.
  - Reuse `raw.ts`'s socket view; do not copy it.
- **Killing test:** the three `e21` routes on a live `serve()`. In each case the raw wire contains no plaintext and no `103`; `/outgoing` and `/sock` give 500 and log `socket_write`/`raw_write`.

#### N2-3: Fastify over HTTP/2 sends plaintext through `reply.raw.stream`
- **Severity:** minor. HTTP/2 is neither tested nor documented, and the API is low-level, but the rule says "never sent as plaintext". **CONFIRMED** (`r2/e20-fastify-h2.mjs`).
- **Where:** `ts/src/raw.ts:57-152`. It guards `socket` and `connection`, but not the `Http2ServerResponse.stream` (`respond`, `respondWithFile`, `write`, `end`, `pushStream`) or `createPushResponse`.
- **Failure:** with `Fastify({ http2: true })`, `/normal` is sealed, but `reply.hijack(); reply.raw.stream.respond(...); reply.raw.stream.end("h2 stream secret")` puts `text/plain "h2 stream secret"` on the wire.
- **Fix:** guard `res.stream` the way `guardSocket` guards the socket, and make `createPushResponse` refuse. Alternatively, reject `http2: true` at registration with a `TypeError` and document HTTP/1.1 only.
- **Killing test:** the `e20` shape: an h2c Fastify server where `reply.raw.stream.end` produces no plaintext on the wire (500 or sealed).

#### N2-4: `createFetch` rejects a legitimate 205, because Contract 02 line 50 and A11 disagree
- **Severity:** minor. It is cross-binding and needs a contract change. **CONFIRMED** (`r2/e19-client205-order.mjs`).
- **Where:** `ts/src/fetch.ts:144` and Contract 02 §A line 50 ("accepted only for 204, 304, HEAD or status ≥ 400").
- **Failure:** the server leaves 205 unwrapped, as A11 requires. The client then throws: `createFetch POST /form: threw invalid_format`. A 204 works.
- **Fix:**
  - Amend line 50 to say "a plaintext response is accepted when the server would not wrap it (`!wraps_response(method, status)`) or when status ≥ 400".
  - Have the client call `NativeUtil.wrapsResponse` (single source, A11) instead of its own list.
  - The Python and Ruby clients probably have the same gap; the coordinator should check them.
- **Killing test:** `createFetch` against a server answering 205 returns status 205. A plaintext 200 still throws.

#### N2-5: stripped request headers stay in `req.rawHeaders` (reading 6)
- **Severity:** minor. It needs an unusual stack, and single-header lookups are not affected. **CONFIRMED** (`r2/e18-rawheaders.mjs`, `r2/e18b-rawheaders-iter.mjs`).
- **Where:** `ts/src/express.ts:74-79` and `ts/src/fastify.ts:52-56` edit only `headers`. The fetch adapter passes `env.incoming` through unchanged.
- **Failure:**
  - Express followed by a Hono sub-app through `getRequestListener`:
    - `c.req.header()` (iteration) shows `range`, `accept-encoding`, `x-http-method-override`, `x-original-url` and `pqe-request`;
    - `new Headers(c.req.raw.headers)`, which `hono/proxy` forwards upstream, also shows the outer `content-type: application/vnd.xwing-hpke` and the outer length.
  - Fastify: `request.raw.rawHeaders` keeps `range` and `x-http-method-override`.
  - Node's `req.headersDistinct` is also built from `rawHeaders`.
  - Single lookups such as `c.req.header("range")` read `incoming.headers` and are clean.
- **Fix:** after stripping, rewrite `rawHeaders` to match: drop the `REQUEST_HEADERS_TO_DROP` names and `transfer-encoding`, and use the inner Content-Type and Content-Length. This is one helper shared by Express and Fastify. For Hono, it is covered by the guarded `env.incoming` from N2-2.
- **Killing test:** the `e18b` shapes. Iterating the headers shows none of the stripped names, and Fastify `request.raw.rawHeaders` contains none of them.

#### N2-6: TypeORM turns every encrypt-only read into `invalid_argument` (reading 1)
- **Severity:** minor (needs a contract decision). **CONFIRMED (code)**, plus `e17-orm.mjs`.
- **Where:** `ts/src/typeorm.ts:24-26`; README:113.
- **Failure:**
  - The Contract 02 DB section says "An encrypt-only keyring … can write; reads raise `UnknownKeyError`". `find()` here raises `invalid_argument`, while Drizzle in the same package raises `unknown_key` for the same read.
  - Callers that detect the write-only producer by `unknown_key` behave differently under TypeORM.
  - The ORM rule's `invalid_argument` is meant for "the ORM makes updating impossible", and the transformer cannot tell the reload done by `save()` from a `find()`.
- **Fix (recommended):**
  - Reads keep `unknown_key`, with a message that names `save()` ("encrypt-only keyring cannot read; use insert()/update(), not save()").
  - README:113 says `save()` fails with `unknown_key`.
  - The coordinator amends the ORM rule so that it allows `unknown_key` where the ORM's update path is itself a read.
  - Alternatively, the owner amends the DB section for TypeORM. Either way it must be written down.
- **Killing test:** encrypt-only `find()` → `unknown_key`. `save()` of an existing row → the code the owner chooses.

#### N2-7: `new Keyring([...])` makes a key object primary over earlier text items
- **Severity:** minor (affects rotation; cross-binding). **CONFIRMED** (`r2/e19-client205-order.mjs`).
- **Where:** `ts/src/keyring.ts:18-26`. Objects are added first and the texts are joined after them. Python's `keyring_new` does the same.
- **Failure:** `new Keyring([a.toText(), b])` makes **b** primary: "the first key is primary" no longer follows the list order. A typical rotation, `new Keyring([process.env.NEW_KEY, oldKeyObject])`, keeps encrypting to the old key, silently. The behaviour is in the TSDoc only, not in the README or the contract.
- **Fix:** the primary is the first non-wrapped item in list order, with objects and text tokens interleaved; only `pqe1wk:` tokens are deferred. If the owner prefers the current rule instead, put it in Contract 02 and the README. Both bindings should change together.
- **Killing test:** `new Keyring([a.toText(), b]).primaryPublicKey.id === a.id`, and the wrapped-before-secret case still works.

#### N2-8: no bound on buffered responses
- **Severity:** minor. **CONFIRMED (code)**; the DoS impact is PLAUSIBLE.
- **Where:**
  - `ts/src/raw.ts:115,132`: `chunks.push` without a limit, and `write` always returns `true`, so there is no backpressure;
  - `ts/src/fetch.ts:85`: `await response.arrayBuffer()`.
- **Failure:** anyone holding the public key, which the server publishes, can send valid encrypted requests to a large static file or a long stream. The server then buffers the whole body per request, while the plaintext path would have streamed it. Concurrent requests can exhaust memory.
- **Fix:** add a contract-level `max_response_bytes` (all bindings buffer). When the limit is exceeded, answer 500 with `REJECTION_BODY` and log `response_too_large`.
- **Killing test:** a route that streams more than the limit gets a 500, and the buffer stops at the limit.

#### N2-9: mutation survivors (test gaps)
- **Severity:** nit. **CONFIRMED** (`r2/mutants.out`).
- **Survivors:**
  - `nostore-fail`: the 500 failure reply is never asserted to carry `Cache-Control: no-store` (`test/http-rules.ts:259-280`).
  - `strip-list-minus-content-length`: unwrapped HEAD/204/304 responses are never checked for Content-Length. The hand-written `VALIDATORS` list (`test/http-rules.ts:63-75`) omits it, so a plaintext length leak on HEAD would pass.
  - `strip-list-minus-content-encoding`, `-content-range`, `-trailer`: no route sets these headers.
  - `exempt-fragment-stripped`: every `#` case in the never-list (`test/http-rules.ts:181-182`) also contains `..`, so a Node-side mutant that drops the fragment before A9 survives.
- **Fix:**
  - Iterate `constants.strippedResponseHeaders` in the assertions, and have the `/validators` and `/status` routes set every one of those headers.
  - Assert `no-store` on the failure reply.
  - Add `/public/ping#x` to the never-exempt list.
- **Killing test:** the same mutants, re-run, are killed.

#### N2-10: body-form stream consumers hang or read nothing (remainder of N14, accepted won't-fix)
- **Severity:** nit. **CONFIRMED** (`r2/e22-stream-consumer.mjs`).
- **Failure:** on an encrypted POST:
  - `req.on("end")` never fires: no response after 3 s;
  - `pipe` and `for await` complete, but with 0 bytes instead of the decrypted body;
  - the same hang stopped round 1's `e13-exempt.mjs` at its last step.
- **Fix:**
  - README:59 should say exactly this: reading `req` as a stream yields no data, `end` listeners added later never fire, and `req.body` must be used instead.
  - Optional: replay the decrypted body into the stream.
- **Killing test:** README checklist. If the replay is implemented, the `e22` routes see the decrypted length.

#### N2-11: `exemptPaths` entries that A9 can never match are accepted
- **Severity:** nit. **CONFIRMED (code)** (`ts/src/guard.ts:157-162`).
- **Failure:** entries such as `/a//b`, `/a/../b`, `/x?y` and `/p%2fq` pass validation and then silently match nothing. That fails closed, but it is a misconfiguration the Options rule expects to be caught at construction.
- **Fix:** reject an entry unless `NativeUtil.isExemptPath(entryWithoutTrailingSlash || "/", [entry])` is true.
- **Killing test:** each of those entries throws a `TypeError` at construction.

#### N2-12: the two-thread test cannot share a lock
- **Severity:** nit.
- **Where:** `test/threads.test.ts`, `test/fixtures/worker.cjs`.
- **Problem:** each worker builds its own native objects. napi objects cannot cross threads, so the test is a smoke test and cannot detect lock-order bugs. The comment says "using the same key set", which overstates it. The rule is met as far as Node allows; the glue has no locks.
- **Fix:** reword the comment.

#### N2-13: the pack gate runs inside the unit suite
- **Severity:** nit.
- **Where:** `test/package.test.ts`.
- **Problem:** `npx vitest run` now needs npm on PATH and a registry or cache, takes about 40 s longer, and rewrites `dist/` and `bindings/node/LICENSE` in the working tree through `prepack`. Both are git-ignored, so this is harmless but surprising.
- **Fix:** consider an opt-in variable (`PQE_PACK_GATE=1`) in local runs, always set in CI.

#### N2-14: release items still open
- **Severity:** nit.
- **Items:**
  - N21g: the peer ranges are still `>=4` / `>=0.3`, but only Express 5, Fastify 5, TypeORM 1.x and drizzle 0.45 are tested.
  - N21h: no release checklist records `--remap-path-prefix` / `trim-paths`; `docs/releases/` does not exist.
- **Fix:** narrow the ranges to the tested majors, and add both items to a release checklist before the first publish.

### Release verdict (round 2)

**Not ready to release.**

Every must-close item from round 1 is closed, and the fixer's tests kill all the mutants the contract names. The fixer's readings 2–5 are accepted.

**Must close:**
- **N2-1:** encrypted WebSocket upgrade on Fastify.
- **N2-2:** Hono `env` raw writes and early hints.

Both send plaintext for an encrypted request, against explicit Contract 02 rules.

**Should close in the same round:**
- N2-3.
- N2-5.
- N2-9, cheap.
- N2-4, N2-6 and N2-7: these need a coordinator or owner decision first. N2-4 and N2-7 affect every binding.

**May follow:** N2-8, which needs a contract change, and N2-10 to N2-14.

## Re-review (round 3)

Re-checked against Contract 02 §A from "Keyring constructor order" to the end, and Contract 01 A10 (the longer `STRIPPED_REQUEST_HEADERS`, now with the If-* conditionals and `pqe-request`) and A13 (`is_stripped_request_header`: ASCII case-insensitive, `_` equals `-`).

Round 3 evidence is in `$SCRATCH/review-node/r3/`. All the earlier scripts (`e1`–`e23`) were copied there and run against a `dist/` built from the current source in `r3/build/` (a scratch copy), so the repository working tree was not touched. New scripts: `e24`–`e28`, `mutants3.mjs`.

### Baseline (round 3)

| Check | Result |
|---|---|
| `npx vitest run --coverage` | 12 files, 322 tests, all pass. v8: statements 747/747, branches 397/397, functions 236/236, lines 619/619, all 100%. |
| `tsc --noEmit -p tsconfig.json` | clean |
| `biome check ts test` | clean |
| `scripts/check-attribution.sh` | OK |
| Pack gate (`npm run gate:pack`, now a separate gate as Contract 05 lists it) | run in the scratch copy: all 4 checks pass (tarball contents with no stray or missing files, `require` and `import` of every subpath with one module instance, pack fails without the binary) |
| Glue | `from_items` (`src/keyring.rs:39-63`) builds the joined text as `Zeroizing<String>` and adds `DataKey` objects last. I did not rebuild the instrumented native module (RAM limits), so the reported 389/389 lines and 639/639 regions were **not re-measured**. |

### Mutation run (round 3)

`r3/mutants3.mjs` has 77 mutants and works on a fresh copy of the current source at `review-node/mut3/` (baseline there: 322 green). Results are in `r3/mutants3.out`. **All 77 were killed.**

The set is the round 2 mutants re-based on the new code, plus:
- **Hono `env` guards:** `env` passed unguarded; `env.server` unguarded; refusal ignored; 1xx passed through or refused instead of suppressed; `set` allowed; real `socket` on `env.outgoing` and on `env.incoming`.
- **Upgrade refusal:** removed; the `req.upgrade` flag only; the `Upgrade` header only; 101 passed.
- **`maxResponseBytes`:** guard `finish` check removed; Express/Fastify buffer limit removed; fetch body read unbounded; fetch declared-length check removed.
- **Keyring:** objects before text in `fromItems`.
- **Header views:** `rawHeaders` not rewritten; `headersDistinct` not set; Hono `headers`, `rawHeaders` and `headersDistinct` unguarded; each adapter's strip call removed.
- **`isStrippedRequestHeader`:** never strips; case-sensitive list lookup; `_` not equal to `-`; list minus `if-none-match`; list minus `pqe-request`.
- **Strict store:** `fresh !== false`; `fresh === true` (both lax).
- **Generated replies:** no `no-store`; 503 body `REJECTION_BODY`; plaintext 400 body back to `encrypted request required`.
- **Other:** Fastify `http2: true` allowed; TypeORM mapping `unknown_key` to `invalid_argument`; DB text mode coercion.

On the first run, `upgrade-header-only` and `maxresp-finish-off` survived only because I left `test/rules.test.ts` out of their test list. With it, both are killed ("upgrade refusal in the guard", "response size limit in the guard").

No mutant covers the socket aliases in N3-1 and N3-2: the suite has no test for them.

### Round 2 findings: status

| ID | Status | Evidence |
|---|---|---|
| N2-1 encrypted WebSocket upgrade | **Closed** | `e23`: plaintext upgrade 400, encrypted upgrade 500; upgrade mutants killed |
| N2-2 Hono `env` raw writes, early hints | **Closed** for the channels named | `e21`, `e21b`: plaintext 500 `invalid encrypted request`, no secret, no 103 on the wire; Hono mutants killed. Aliases that remain: N3-1, N3-2. |
| N2-3 Fastify HTTP/2 | **Closed** (refused) | `e20`: `TypeError` at registration; mutant killed; README:57 says HTTP/1.1 only |
| N2-4 `createFetch` and 205 | **Closed** | `e19`: 204 and 205 accepted; `fetch.ts:195-198` uses `wrapsResponse` and `status >= 400`; downgrade mutants killed |
| N2-5 `rawHeaders` | **Closed** for Express, Fastify and `env.incoming` | `e18`, `e18b`; `e27` (underscore spellings removed from `headers` and `rawHeaders` in all three). `env.outgoing.req` is not cleaned: N3-1. |
| N2-6 TypeORM encrypt-only reads | **Closed** | `e17`: `save()` → `unknown_key`, `update()` ok; `test/typeorm.test.ts:107-118` (`find()` → `unknown_key`); README:116 names `insert()`/`update()` |
| N2-7 keyring primary | **Closed** | `e19`: `[a.toText(), b]` → a. Own check: `[dataKey, b.publicKey.toText(), a]` → b; `[a, "pqe1sk:garbage"]` throws `invalid_format` (atomic). Mutant killed. |
| N2-8 response bound | **Closed** | 16 MiB default; buffer, guard and fetch limits each killed by a mutant |
| N2-9 mutation survivors | **Closed** | the round 2 survivors are in `mutants3.mjs` and are killed |
| N2-10 stream consumers | **Won't fix, documented** (accepted) | README:61 states it; `e22` unchanged (`/on-end` hangs; `/pipe` and `/for-await` read 0 bytes) |
| N2-11 unmatchable `exemptPaths` | **Closed** | mutant `exempt-entry-unchecked` killed; `e16` |
| N2-12 two-thread test comment | **Closed** | `test/threads.test.ts:16-19` now says it cannot share a lock |
| N2-13 pack gate in the unit suite | **Closed** | `test/package.test.ts` removed; `npm run gate:pack` is separate and passes |
| N2-14 release items | **Partly closed** | Peer ranges narrowed to `express ^5`, `fastify ^5`, `typeorm ^1`, `drizzle-orm ^0.45`. The path remap is deferred to Stage 4 but is not written down anywhere: N3-5. |

### New rules: checks

- **Conditional-header oracle (A10).** `e24` gets each validator from a plaintext exempt mirror of the same content, then sends it on an encrypted GET. Every case answered 200, and the sealed body decrypted to the full document, while the plaintext mirror answered 304 or 412:
  - Express `res.send` with its built-in ETag: `If-None-Match` exact, and `IF-NONE-MATCH`;
  - `express.static`: `If-None-Match`, `If-Modified-Since` (future), `If-Match` (wrong tag), `If-Unmodified-Since` (epoch);
  - Hono `etag()` on `@hono/node-server`: `If-None-Match`, both cases;
  - Fastify, with conditional GET done by the app from `request.headers`.
- **Only the core decides (A13).** `guard.ts:22` calls `NativeUtil.isStrippedRequestHeader`. `e27` sends `X_HTTP_Method_Override`, `If_None_Match`, `Accept_Encoding`, `RANGE`, `Pqe_Request` and `X_Original_URL`; none reaches `headers` or `rawHeaders` in Express, Fastify or Hono. The case and underscore mutants are killed.
- **Strict store results.** `http.ts:146-149`. `e27`: `1`, `0`, `"true"`, `undefined`, `null` and `{}` each give 503 `service unavailable` with `no-store` and the log line `replay store failed: TypeError`; `true` and `Promise(true)` give 200; `false` gives 400 and logs `replay_detected`.
- **Generated reply bodies.** `guard.ts:130-137`: 503 → `service unavailable`; 400/405/413/500 → `REJECTION_BODY`; always `no-store`. Killed by mutants. The plaintext 400 now carries `REJECTION_BODY`, which conflicts with one line of the contract: N3-3. The public-keys 200 has no `no-store`; the rule names only the error statuses, so this is not a finding.
- **No hidden plaintext copies.** The only maps are the handle `WeakMap` (`internal.ts:19`) and Fastify's per-request state (`fastify.ts:39`). The DB codecs keep nothing. The README warning is at README:115.
- **`sealText` / `openText`.** `ts/src/keys.ts:74`, `:129`; glue `src/keys.rs:61`, `:132`; tests `test/core.test.ts:71-86` (round trip, AAD and context mismatch, wrong armor, `unknown_key`, type check).
- **Escape hatches.** Upgrades, the guarded Hono `env` channels, HTTP/2 and 103 are all handled. Node's own aliases of the same socket are not: N3-1 and N3-2.
- **`max_response_bytes`, downgrade rule, keyring constructor:** as in the table above.

### New findings (round 3), most severe first

#### N3-1: `req.client` and Hono `env.outgoing.req` bypass the socket guard (plaintext on the wire)
- **Severity:** important. **CONFIRMED** (`r3/e25-socket-aliases.mjs`, `r3/e28-outgoing-req-headers.mjs`).
- **Where:**
  - `ts/src/raw.ts:49`: `guardSocket` replaces only `socket` and `connection`.
  - `ts/src/raw.ts:170-173`: `guardedIncoming` guards only `socket` and `connection`, and returns every other property raw.
  - `ts/src/raw.ts:134`: `guardedOutgoing` returns every non-function property raw, including `req`, which is the real `IncomingMessage` (`response.req` is documented Node API).
- **Failure:**
  - `req.client` is Node's own property on every `IncomingMessage`, set in its constructor to the same object as `req.socket`.
  - Raw wire for an encrypted GET, from `e25`; each shows the plaintext response *ahead of* the sealed one:
    - Express, `req.client.write(...)`: `HTTP/1.1 200 OK … express req.client secret`;
    - Fastify, `request.raw.client.write(...)`: `… fastify raw.client secret`;
    - Hono, `c.env.incoming.client.write(...)`: `… hono incoming.client secret`;
    - Hono, `c.env.outgoing.req.socket.write(...)`: `… hono outgoing.req.socket secret`.
  - `e28`: `c.env.outgoing.req.headers` and `rawHeaders` still carry the injected `X-HTTP-Method-Override`, `Range` and `If-None-Match`, while `c.env.incoming.headers` is clean. That breaks "every header view is cleaned".
  - This is the same class as NC1 and N2-2. It breaks Contract 02 "No escape hatches", and README:57 ("Raw writes cannot bypass the encryption").
- **Fix:**
  - Add `client` to the names in `guardSocket` (`raw.ts:49`) and to the socket properties in `guardedIncoming` (`raw.ts:170`).
  - In `guardedOutgoing`, return the guarded incoming view for `req`: pass it in from `guardEnv` (`fetch.ts:61-69`).
  - The structural fix in N3-2 would cover these as well.
- **Killing test:** the four `e25` routes, one per adapter test file. The raw wire contains no plaintext; the answer is 500 with `REJECTION_BODY`; `socket_write` is logged. The `e28` route: `env.outgoing.req.headers` and `rawHeaders` hold no stripped name.

#### N3-2: the read-only socket view hands out the socket's back-references
- **Severity:** minor. These are undocumented internals, and no in-process guard can be complete (for example, `process._getActiveHandles()` returns the socket). **CONFIRMED** (`r3/e26-deep-aliases.mjs`).
- **Where:** `ts/src/raw.ts:27`. `readOnlySocket` returns every non-function property unwrapped.
- **Failure:**
  - `req.socket.parser.socket.write(...)` (Express), `request.raw.socket.parser.socket.write(...)` (Fastify) and `c.env.outgoing.socket.parser.socket.write(...)` (Hono) each put plaintext on the wire.
  - Hono, `c.env.incoming.socket._httpMessage.end(...)`: the real `ServerResponse` sends a complete plaintext `HTTP/1.1 200 OK` with the body. `@hono/node-server` then logs `ERR_HTTP_HEADERS_SENT`.
  - Express `req.socket._httpMessage.socket.write(...)` is refused, because the real `res` holds the guarded socket there. So the gaps are the parser back-reference and the Hono path.
- **Fix:**
  - (a) Guard the object, not the references to it. For an encrypted exchange, replace the real socket instance's public writers (`write`, `end`, `destroySoon`) with ones that refuse and lead to a 500. Lift them only around the adapter's own final send: `send` in `sealNodeResponse`, and for Hono until the sealed `Response` is handed back. This catches every alias that ends in a socket write, including N3-1. The minimum alternative is to wrap `parser` and `_httpMessage` in the view.
  - (b) Reword README:57. State the boundary: the channels Node and the frameworks document are guarded; code that deliberately reaches Node internals can always bypass in-process middleware.
- **Killing test:** the `e26` routes. The raw wire contains no plaintext.

#### N3-3: Contract 02 contradicts itself on the plaintext 400 body
- **Severity:** minor (contract, cross-binding; not a Node defect). **CONFIRMED.**
- **Where:**
  - `docs/contracts/02-bindings.md:35`: the options table says "plaintext request → 400 `encrypted request required`".
  - `docs/contracts/02-bindings.md:102`: every generated 400 carries `REJECTION_BODY`.
  - `e2e/rust/src/bin/server.rs:76`: still answers `encrypted request required`.
- **Failure:** Node follows line 102 (`guard.ts:130-137`; `e13`: plaintext GET → 400 `invalid encrypted request`). The e2e clients expect `invalid encrypted request` for rejections, so the Rust e2e server and the contract table disagree with the bindings.
- **Fix:** change line 35 to `REJECTION_BODY`, and align `e2e/rust/src/bin/server.rs:76`.
- **Killing test:** the e2e plaintext-request check compares the exact body against every server.

#### N3-4: a stray napi output file in the package directory
- **Severity:** nit. **CONFIRMED.**
- **Where:** `bindings/node/tmp/<scratch>/cov-binding.d.ts`: 9.5 KB of napi-generated types, dated 10 Dec 01:11. It probably came from a coverage build given a relative `--dts` path.
- **Failure:**
  - The file is untracked and not ignored: `git status` shows `?? bindings/node/tmp/`. The root `.gitignore` ignores only `bindings/ruby/tmp/`.
  - It is not in the tarball: the `files` allow-list keeps it out, and the pack gate reports `"stray": []`.
  - A `git add -A` would commit it, and its path is a build machine's tool scratch directory.
- **Fix:** delete it; add `bindings/node/tmp/` to `.gitignore`; use an absolute `--dts` path in the coverage command.
- **Killing test:** `git status --porcelain bindings/node` shows nothing under `tmp/`.

#### N3-5: the N2-14 path-remap deferral is not recorded
- **Severity:** nit. **CONFIRMED.**
- **Where:** `docs/releases/` is empty. The Stage 4 line in the project status notes (local, not in the repo) does not mention `--remap-path-prefix` or `trim-paths`.
- **Fix:** add both to the Stage 4 release checklist.
- **Killing test:** checklist review before the first publish.

### Release verdict (round 3)

**Not ready to release; one blocker.**

Every round 2 item is closed, accepted as won't-fix, or deferred by decision. Every new rule holds:
- conditional headers no longer give a 304/412 oracle;
- the core decides header stripping, including `_` spellings;
- store results are strict;
- generated bodies and `no-store` are correct;
- `sealText`/`openText` are exposed.

All 77 of my mutants are killed, and the suite, the static gates and the pack gate are green.

**Must close:**
- **N3-1:** `req.client` and Hono `env.outgoing.req` still send plaintext for an encrypted request. This is the same class as NC1 and N2-2, against an explicit Contract 02 rule. The fix is a few lines plus four tests.

**Should close in the same round:**
- N3-2: at least the README wording, plus wrapping `parser`/`_httpMessage`, or the socket-level guard that also covers N3-1.
- N3-3: a coordinator edit to the contract and the Rust e2e server.

**May follow:** N3-4 and N3-5.

## Verification (round 4)

A focused check of the N3 fixes, plus the new Contract 02 §A rule "Text that is not valid UTF-8". Evidence is in `$SCRATCH/review-node/r4/`: scripts `e29`–`e32` and `tcp.mjs` (a raw client that keeps one connection open), the re-runs of `e21`, `e23` and `e25`–`e28` against a `dist/` built from the current source in `r4/build/`, and `mutants4.mjs`/`mutants4.out` on a fresh copy at `review-node/mut4/`.

### Baseline (round 4)

| Check | Result |
|---|---|
| `npx vitest run --coverage` (repo, run once) | 12 files, 329 tests, all pass. v8: statements 750/750, branches 384/384, functions 236/236, lines 627/627, all 100%. |
| Pack gate (`scripts/pack-gate.mjs`, on a scratch copy of the current source) | all 4 checks pass |
| Glue coverage | reported as 100%; **not re-measured** (no instrumented native rebuild) |
| Mutants (`r4/mutants4.mjs`, 26, socket-guard area) | **21 killed.** 5 survive, and each is equivalent within a single exchange: |
| | (a) release on `finish` only, or on `close` only: `close` always follows `finish`, and an aborted socket is destroyed anyway; |
| | (b) the Hono `incoming.socket` guard, or the `outgoing.socket` guard, removed on its own: it is the same socket, deduplicated, and removing both is killed; |
| | (c) the Hono release order reversed: the releases touch different objects. |
| | No test exercises a write after the release or a pipelined exchange, so no mutant can reach N4-1 or N4-3. |

### N3 status

| ID | Status | Evidence |
|---|---|---|
| N3-1 `req.client`, `env.outgoing.req` | **Closed** | `e25`: all four routes give a plaintext 500 `invalid encrypted request`, with no secret on the wire. `e28`: `env.outgoing.req.headers` and `rawHeaders` are clean. |
| N3-2 back-references | **Closed** within the exchange | `e26`: `socket.parser.socket` (all three adapters), `socket._httpMessage.socket` and Hono `socket._httpMessage.end` all give 500 with no plaintext. The README now states the boundary (README:57). |
| N3-3 contract body | **Closed** (coordinator) | `docs/contracts/02-bindings.md:35` now says `REJECTION_BODY`. The e2e server change is left to the final e2e pass. |
| N3-4 stray file | **Closed** | `bindings/node/tmp/` is gone; `bindings/node/.gitignore:8` ignores `/tmp/` |
| N3-5 path remap | open (Stage 4) | not in scope here |

Re-run unchanged: `e21`/`e21b` (500, no plaintext, no 103) and `e23` (encrypted upgrade 500).

### The coordinator's four questions

1. **Unpatched `_write`, `_writev`, `cork`, `uncork`, `destroySoon`.** This is inside the stated boundary.
   - Node documents `_write` and `_writev` as implementation hooks that "must not be called by application code directly", so calling them is a deliberate use of internals, like `net.Socket.prototype.write.call` or a write to the file descriptor. The README boundary already excludes that kind of call. Naming `_write`/`_writev`/`_handle` there would make it explicit.
   - `cork`, `uncork` and `destroySoon` carry no data.
   - Every public way to push bytes into the socket goes through the patched instance `write`/`end`: `pipe`, `stream.pipeline`, `Writable.toWeb(socket)`, and a hand-made `ServerResponse` on the socket.
   - A stray `cork()` with no `uncork()` can stall the sealed response, but it cannot leak anything.
2. **`end()` without data.** This opens no plaintext path.
   - `Writable.end()` without a chunk only flushes what is already buffered. Data reaches that buffer only through the patched `write`/`end(data)` or the private hooks.
   - `e31`: `req.socket.end()` and `req.socket.end(cb)` put no bytes on the wire. The sealed response is then lost (the client sees a closed connection), and the process does not crash.
3. **Release.** It is reliable for sequential use, but not for pipelining (N4-3).
   - `e31`: keep-alive after a refused write works on Fastify (500 then 200) and on Hono, including after a handler that throws (500, 500, 200).
   - After a route that throws, Express answers the next request on the same socket.
   - A client abort and a server timeout (`e31b`) both leave the socket with no own `write`/`end`.
   - Express after a refusal: the app's own later `res.send` throws. That crashes the process when it comes from a callback, and drops the connection otherwise (N4-2).
4. **Late writes after the release.** Yes, they leak plaintext: N4-1.

Also checked (`e33`): `Readable.pipe(req.socket)`, `stream.pipeline(..., req.socket)` and `Writable.toWeb(req.socket)` are refused (500, no plaintext). `req.socket._write(...)` leaks, as the boundary says it may.

### Findings (round 4), most severe first

#### N4-1: writes after the guard is released go out as plaintext (regression from round 3)
- **Severity:** important. **CONFIRMED** (`r4/e29-late-writes.mjs`). Running the same script against the round 3 build (`r4/r3cmp/`) shows no plaintext in any case, so this is a regression.
- **Where:**
  - `ts/src/raw.ts:191-193`: the socket guard is released on the response's `finish`/`close`.
  - `ts/src/fetch.ts:142-150`: the Hono guards are released as soon as the handler returns, *before* the response body is read and before the sealed response is sent.
- **Failure:** raw wire on one keep-alive connection, encrypted GET:
  - Express, `res.send("ok"); setTimeout(() => req.socket.write(...), 50)`: `SECRET-express-late` in plaintext after the sealed 200.
  - Express, a heartbeat on `req.socket` (the NC1 pattern): the first write is refused and gives the 500. Every later beat is plaintext on the wire (`SECRET-express-beat-1..3`). The refusal releases the guard, so only the first write is stopped.
  - Fastify, `reply.send(); setTimeout(() => request.raw.socket.write(...))`: plaintext.
  - Hono, `setTimeout(() => c.env.incoming.socket.write(...))` after `return c.text()`: plaintext.
  - Hono, inside `stream(c, ...)`:
    - `c.env.outgoing.socket.write(...)` puts plaintext on the wire *before* the sealed response;
    - `c.env.outgoing.write(...)` sends a complete plaintext `200` (`SECRET-hono-stream-outgoing`), and `@hono/node-server` then logs `ERR_HTTP_HEADERS_SENT`.
  - These are the public channels Contract 02 names ("Raw sockets and outgoing streams cannot be written"). README:57 opens with "Raw writes cannot bypass the encryption" and then says the guard is removed at `finish`, which documents the gap but does not meet the rule.
- **Fix:** keep both layers.
  - Give the application refusing views that never expire for the documented channels, as round 3 did: `req.socket`, `req.connection`, `req.client`, `res.socket`, `res.connection`, and a guarded `env` copy for Hono.
  - Patch the real socket instance only during the exchange, to catch internal aliases.
  - On Hono, release only after the response body has been read, so `stream()` callbacks stay covered.
  - The views are per object and cost nothing on keep-alive: the next request gets new `req`/`res` objects.
  - After a refusal, also close the connection (`res.shouldKeepAlive = false`). An app that was refused then cannot keep writing on a live socket.
- **Killing test:** the `e29` cases on one kept-alive connection (`r4/tcp.mjs`). The wire contains no `SECRET-`, and the next request on the same connection still gets its sealed answer.

#### N4-2: after a refusal, the app's own later `res.send` crashes the process (Express)
- **Severity:** important. **CONFIRMED** (`r4/crash-after-refusal.mjs`). It is pre-existing: the round 3 build (`r4/r3cmp/`) crashes the same way. I missed it in rounds 2 and 3.
- **Where:** `ts/src/raw.ts:218-225`. After `refuse` has sent the 500, `patch()` re-installs `write`/`end`/`writeHead`, but not the header setters. The comment says later writes "cannot reach the wire or fail".
- **Failure:**
  - Route: `req.socket.write(...)`, which is refused with a plaintext 500 as intended, then `setTimeout(() => res.json({ ok: true }), 20)`.
  - `res.json` → `res.set` → `setHeader` throws `ERR_HTTP_HEADERS_SENT`. Outside a promise that Express handles, this is an uncaught exception: the process exits with code 1.
  - The same happens after any refused write (`pipe`/`pipeline`/`Writable.toWeb` into the socket, `e33`) once the app answers from a callback.
  - Inside an `async` handler, Express catches the throw; it then destroys the connection (`e30`, `e31`), so a keep-alive client loses it.
  - Contract 02 "Sealing failures" says the process never crashes. A refusal is the same kind of event: the middleware, not the app, sent the response.
- **Fix:** once `sent` is true, make `setHeader`, `removeHeader`, `appendHeader` and `setHeaders` no-ops on the instance (`res` is per request, so they need no restore). Express's `send`/`json` then runs to the patched `end` and returns.
- **Killing test:** this route on a live server. The process survives, the wire holds the 500 and no plaintext, and a second request on the same connection is answered.

#### N4-3: pipelined requests: the second exchange is unguarded (Express), and the connection hangs (Hono)
- **Severity:** minor. It needs HTTP/1.1 pipelining from the client, and Express also needs the app to write to the socket. **CONFIRMED** (`r4/e30-pipelining.mjs`, `r4/e30b-stale-patch.mjs`).
- **Where:**
  - `ts/src/raw.ts:191` guards `res.socket`, which Node leaves `null` for a pipelined response until the earlier one finishes.
  - `ts/src/raw.ts:26-38`: `patchInstance` saves and restores descriptors without nesting. `ts/src/fetch.ts:63-89` patches the same socket once per exchange.
- **Failure:**
  - **Express, two encrypted GETs in one TCP write:**
    - When #2 writes to `req.socket` after #1 has finished, `SECRET-pipelined-2` goes out in plaintext.
    - When #2 writes while #1 is pending, the write is charged to #1: #1 gets the 500 and `socket_write` is logged, and #1's own `res.send` then throws.
  - **Hono, a fast request pipelined before a slow one:**
    - Only the first response is sent. The second and a third request on the same connection are never answered.
    - The cause is the restore order. #1's release deletes both patches, then #2's release puts #1's stale refusing `write`/`end` back as own properties (`ownWrite=true` after both handlers returned).
    - From then on, Node's own writes on that socket are silently dropped.
    - A slow request pipelined before a fast one works.
- **Fix:**
  - Have one guard per socket, keyed in a `WeakMap`: install it once, count the active exchanges, and remove it when the last one ends.
  - Guard from `req.socket`, which is always set, not `res.socket`.
  - When a write is refused and more than one encrypted exchange is active on the socket, fail all of them and close the connection.
- **Killing test:** the `e30` shapes. There is no plaintext, every pipelined request is answered, and the socket has no own `write` once the last exchange ends.

#### N4-4: lone surrogates are silently replaced with U+FFFD in plaintext, AAD and context; text inputs fail with the wrong code
- **Severity:** minor (contract rule; data integrity). **CONFIRMED** (`r4/e32-surrogates.mjs`).
- **Where:**
  - `ts/src/internal.ts:39`: `toBuffer` uses `Buffer.from(value, "utf8")`.
  - `ts/src/internal.ts:45-51`: `partToBuffer` goes through the same `toBuffer`.
  - The `String` arguments of the napi glue (key text, keyring text, armor), which V8 converts to UTF-8 with replacement.
- **Failure:**
  - **Silently changed:** `keyring.encryptText("a\ud800b")`, `keyring.encrypt(...)`, `publicKey.sealText(...)` and `publicKey.seal(...)` are accepted and decrypt to `"a�b"`. The DB text columns go through `encryptText`, so they are affected too.
  - **AAD and context collide:**
    - A ciphertext bound to the AAD part `"\ud800"` opens under `"\udfff"`.
    - Context `"ctx\ud800"` opens under `"ctx\udbff"`.
    - Both would also match the valid character U+FFFD.
  - **Wrong code, but no echo:** `Keyring.fromText`, `new Keyring([...])`, `addText`, `SecretKey.fromText`, `PublicKey.fromText`, `fromEnv`, `decryptText`, `openText`, `decryptJson` and `addWrappedDataKey` all reject a lone surrogate with `invalid_format: malformed bytes or text`. The rule asks for `invalid_argument`.
    - No message, stack, `inspect` output or JSON form of the error contains the input, a U+FFFD, or the key text. That part of the rule holds.
  - **`encryptJson({ s: "a\ud800b" })`:** accepted and exact. `JSON.stringify` escapes the surrogate as `\ud800`, so nothing is replaced. The rule, read literally, says JSON helpers raise `invalid_argument`. A strict JSON reader in another binding (for example `serde_json`) rejects that escape. Whether to reject it is for the coordinator to decide, for all bindings at once.
- **Fix:**
  - In `toBuffer` and `partToBuffer`, and before every string handed to the glue as text, reject `!value.isWellFormed()` with `XWingHPKEError("invalid_argument", "text is not valid UTF-8")`, without echoing the input. `String.prototype.isWellFormed` exists on every supported Node version, since `engines` is `>=20`.
  - For JSON, check the serialised text the same way (`JSON.stringify` output with `\ud800` escapes is ASCII, so test the value's strings before serialising), if the coordinator confirms.
- **Killing test:** each API above with `"\ud800"` raises `invalid_argument`, and the message does not contain the input. The AAD pair `"\ud800"`/`"\udfff"` can no longer be used.

### Release verdict (round 4)

**Not ready to release.**

The N3 fixes work as designed inside the exchange:
- every alias from round 3 is refused;
- `env.outgoing.req` is clean;
- the stray file is gone;
- the contract line is fixed.

**Must close:**
- **N4-1:** a write after the guard is released goes out as plaintext. This is a regression from round 3. On Hono it happens before the sealed response is even sent, from inside `stream()` callbacks.
- **N4-2:** a refusal followed by the app's own `res.send` from a callback crashes the process. This is pre-existing, and I missed it in rounds 2 and 3.

**Should close in the same round:**
- N4-3: pipelining. It is fixed by the same per-socket rework as N4-1.
- N4-4: one `isWellFormed` check in `toBuffer`/`partToBuffer` and the text paths. For JSON, the coordinator decides for all bindings.

**Open:** N3-5, deferred to Stage 4.

## Verification (round 5)

A focused check of the N4 fixes and the new Contract 02 §A rules ("No host code inside native constructors", "Limits work across threads and fibers", and the JSON paragraph of "Text that is not valid UTF-8").

Evidence is in `$SCRATCH/review-node/r5/`:
- the round 4 scripts re-run against a `dist/` built from the current source (`r5/build/`, byte-identical to the repo's `ts/src`);
- new scripts `e34`–`e40`;
- `tcp.mjs`, whose `tcp2` also records whether and when the server closes the connection;
- `mutants5.mjs` and `mutants5.out`.

### Baseline (round 5)

| Check | Result |
|---|---|
| `npx vitest run --coverage` (repo, run once) | 14 files, 408 tests, all pass. v8: statements 809/809, branches 421/421, functions 252/252, lines 674/674, all 100%. |
| Pack gate (`scripts/pack-gate.mjs`, on the scratch copy of the current source) | all 4 checks pass |
| Glue coverage | reported as 100%; **not re-measured** (no instrumented native rebuild) |
| Repo untouched | `ts/src` equals the fixer's clean copy before and after. Mutations ran only on the scratch copy `review-node/mut5/`, which has been removed, as has the old `review-node/mut/`. |

### N4 status

| ID | Status | Evidence |
|---|---|---|
| N4-1 late writes | **Closed** | `e29`: no plaintext in any case. That covers Express and Fastify writes 50 ms after the response, the heartbeat after a refusal, Hono `setTimeout` writes, and Hono `stream()` callbacks writing to `env.outgoing` or its socket; the last two now give a plaintext 500. Every encrypted response carries `Connection: close`, and the server closes 2–60 ms after it. |
| N4-2 crash after refusal | **Closed** | `crash-after-refusal.mjs`: the process survives, with 500 and no plaintext. `e34`: after a refusal, `res.status().set().json()` plus `write`/`end` (Express) and `reply.code().header().send()` (Fastify) give 500 with the connection closed at 2 ms. |
| N4-3 pipelining | **Closed** for encrypted-only pipelines. A new hang: N5-1. | `e30`, `e34`: Express and Hono, encrypted+encrypted in either order. The first is answered, the connection then closes (the second is dropped, never answered in plaintext), and nothing leaks. |
| N4-4 text that is not UTF-8 | **Closed** | `e32`, `e37`: every key, keyring, armor, plaintext, AAD, context, `sealRequest` (method, target, body, content type), JSON (keys, nested strings, `toJSON` results) and DB codec input with a lone surrogate gives `invalid_argument`. No error form contains the input. Valid input, such as a `Date` in JSON, still works. |

Also re-run unchanged:
- `e25`, `e26`, `e28`: aliases and header views;
- `e21`: Hono `env` and 103;
- `e23`: encrypted upgrade refused;
- `e33`: `pipe`, `pipeline` and `toWeb` into the socket refused; `_write` outside the boundary.

### The coordinator's questions

1. **The `x-pqe-send` nonce: sound** (`e36`).
   - It is 16 random bytes per exchange (`fetch.ts:70`), and it is added only when a guarded `outgoing` exists, so Bun, Deno and Next never see it.
   - **Not visible:** it is not in `c.res`, not seen by Hono middleware after the handler, not in `outgoing.getHeaders()`/`getHeader()` after the send, not among `outgoing`'s own properties, and not on the wire.
   - **Racing:** `writeHead`/`end` from a microtask and from timers at 0–5 ms are refused, and the client gets the plaintext 500.
   - **Forging:** only code that wraps `withXWingHPKE` from outside can read the nonce, from the returned `Response`. With it, that code can send the response head early (a status and its own headers, which it could put on the `Response` anyway). It cannot send a single plaintext body byte, because `write`/`end` accept only the armed sealed bytes. It only breaks its own response.
2. **Late writes and timers: refused, with no leak and no crash** (`e29`, `crash-after-refusal.mjs`).
3. **Pipelining.**
   - Encrypted-only pipelines are fail-closed.
   - A plaintext request pipelined *ahead of* an encrypted one hangs on all three adapters (N5-1).
4. **Plaintext keep-alive: unchanged.** Three sequential plaintext requests on one connection are all answered, and the connection stays open, on Express, Fastify and Hono (`e34`).
5. **No-op paths after a refusal.**
   - Express and Fastify answer 500 and close at once.
   - Hono answers 500 after the handler returns. A refusal raised during the body read waits for that bounded read (latency, not a hang; `e39`).
   - The one hang that remains is N5-1.
6. **"No host code inside native constructors": holds** (`e37`).
   - `new Keyring([...])` gives a `TypeError` for objects with `toString`/`valueOf`/`Symbol.toPrimitive`, `String` objects and Proxies, and none of their methods runs. A Proxy's `getPrototypeOf` trap runs, but in the TypeScript `instanceof` check, before the native call.
   - `fromText`, `addText`, `SecretKey.fromText`, `PublicKey.fromText` and `fromEnv` with such an object give `invalid_argument` from napi ("Failed to convert JavaScript value `Object {}`"), without coercion.
   - An array-index getter runs once, in `items.map`, before the native call.
7. **"Limits work across threads and fibers": holds** (`e38`, limit 64 KiB, 640 KiB body). Express with chunks from a worker thread, from `setImmediate` and from an async generator piped in, Fastify with a stream fed by a worker, and Hono with a `ReadableStream` fed by a worker all answer 500 with 205 bytes on the wire, and log `response_too_large`. The limit is a counter checked before appending, or a thrown `BodyTooLarge` that is caught in the same async function.
8. **`fromEnv` with a surrogate giving `invalid_format`: acceptable.**
   - A JS lone surrogate cannot reach the environment: Node stores it as the valid character U+FFFD when the variable is set, so the binding receives well-formed text that is a malformed key.
   - Invalid bytes that a parent process really puts in the environment (raw `0xFF`, or the CESU bytes `ED A0 80`) reach the core as invalid UTF-8 and raise `invalid_argument`.
   - Nothing is echoed, and nothing is accepted silently.
9. **The fixer's 6 survivors.** Five are equivalent; C3 is not (see the mutation results and N5-3).

### Mutation results

`r5/mutants5.mjs` ran the fixer's 60 mutants (taken from its `mutate4.py`) and 7 of mine, each against the **full** suite on a scratch copy. Results are in `r5/mutants5.out`.

- **Fixer's list:** 52 killed and 6 survived. The survivors are exactly the fixer's six: S5, S6, C3, F10, W5, W17. W19 and W20 no longer match the current `http.ts`; the `open` call was rewritten, so the list is stale for those two.
- **Mine:** R1 (any nonce value accepted), R2 (refused socket write still written), R3 (socket `end` with data passes) and R5 (any bytes accepted once sending) are killed. R4, R6 and R7 survive; R7 is the same change as C3.

Are the survivors equivalent?

| Mutant | Equivalent? | Why |
|---|---|---|
| S5 `writeHead` not ignored after a refusal | **yes** | The 500 has already been sent. Only `res.statusCode` and the one-time log differ; its `setHeader` calls are still ignored. |
| S6 `write` after a refusal still buffered | **yes** | Nothing reaches the wire, and the buffer is still capped by `maxResponseBytes`. Only memory up to the cap and the log differ. |
| F10 empty body armed with `"x"` | **yes** | For a body-less response node-server writes no bytes, and an empty chunk matches any armed body. |
| W5 `fromEnv` name not checked | **yes** | A lone surrogate in the name becomes U+FFFD, so the variable is missing, which gives the same `invalid_argument`, with no echo. |
| W17 content type not checked | **yes** | The core rejects any non-ASCII content type with `invalid_argument` anyway (tested with `"text/\ufffd"`). |
| **C3** refusal/fail reply without `Connection: close` | **no** | A built mutant (`dist` edited on a copy) hangs: after a refusal, a plaintext request on the same keep-alive connection gets no answer and no close on Express and Fastify. The permanent guard refuses Node's own write. |
| **R6** Express guard taken from `res.socket` | **no** | A built mutant **leaks**: an exempt slow GET pipelined ahead of an encrypted GET whose handler writes `req.socket` gives `SECRET-pipelined-enc` on the wire (`r5/r6-check.mjs`). The real code does not leak (it hangs, N5-1). |
| **R4** the ignore path returns `undefined` | **no** | A built mutant **crashes**: after a refusal, the common chain `res.writeHead(200, {...}).end(...)` from a timer throws `TypeError` and the process exits 1 (`r5/r4-check.mjs`). The real code returns `res` and survives. |

So five of the fixer's six are equivalent; C3 is not. Together with R4 and R6 there are three test gaps (N5-3).

### Findings (round 5), most severe first

#### N5-1: a plaintext request pipelined ahead of an encrypted one hangs the connection
- **Severity:** minor. There is no plaintext and no crash. The connection is pinned with no response, though, past `keepAliveTimeout`, and Node's default `timeout 0` puts no limit on it. Anyone holding the public key (it is public), against any app with an exempt path or `requireEncryption: false`, can do this. It needs no more than an ordinary async plaintext route such as `express.static`. Node already allows slow-read connection holding, so this does not change the threat model much. **CONFIRMED** (`e34`; `e40`: an `express.static` exempt GET plus one encrypted GET, no answer for 12 s).
- **Where:** `ts/src/raw.ts:61-89`. The per-socket guard is installed when the *encrypted* request is parsed, while the earlier plaintext response still owns the socket. Node's own write of that plaintext response is refused: `write` returns false, its callback never runs, and the response never finishes. The encrypted exchange's 500 is queued behind it and never flushed. Express, Fastify and Hono all behave the same.
- **Fix:** fail closed by closing. When a refused write is not the guarded exchange's own data and no exchange can answer (its response is not the socket's current one, or it was already sent), destroy the socket. Simpler still: when an encrypted request arrives while another response is in flight on the socket (`req.socket._httpMessage` is not this `res`, or `res.socket === null`), destroy the socket after the earlier response, or at once.
- **Killing test:** the `e34` "PLAIN slow + enc fast (pipelined)" shape per adapter. The server answers the plaintext request or closes the connection within a bound, and there is never plaintext from the encrypted exchange.

#### N5-2: under `@hono/node-server`, a handler that throws or a response stream that errors hangs the client
- **Severity:** minor. This is a regression from round 4, where the released guards let node-server's own 500 through. Contract 02 "Sealing failures" asks for a plaintext 500 with `REJECTION_BODY` whenever the response cannot be sealed. **CONFIRMED** (`e34`, `e35`).
- **Where:** `ts/src/fetch.ts:147-156`. An exception from `handler(...)`, or any `readResponse` error other than `BodyTooLarge`, is re-thrown. node-server then writes its own 500 with `outgoing.writeHead`, which the permanent `guardResponse` refuses, because it carries no nonce.
- **Failure:**
  - a bare handler that throws: no response, no close, for at least 1.5 s;
  - a Hono app proxying an upstream stream that errors (`c.body(stream)`): no response for 6 s, until the client gave up;
  - a Hono app whose route throws is fine (Hono's `onError` turns it into a sealed 500).
  - The server socket is freed when the client leaves.
- **Fix:** catch both in `withXWingHPKE`. Log the code (`handler_error`, `response_read_error`) and return `opened.fail(...)` armed, as for a refusal.
- **Killing test:** the `e35` `/proxy` route and a bare handler that throws. Each gets a plaintext 500 with `REJECTION_BODY` and `Connection: close`.

#### N5-3: three mutants that change behaviour survive the suite (test gaps)
- **Severity:** minor. The current code behaves correctly in all three cases; only the regression net is missing. **CONFIRMED** (each one built and run, see "Mutation results").
- **Gaps:**
  - **C3:** no test sends a second request on the same connection after a refusal or failure. Without `Connection: close` it hangs.
  - **R6:** no test pipelines a plaintext request ahead of an encrypted one. With the guard taken from `res.socket`, plaintext leaks.
  - **R4:** no test chains `res.writeHead(...).end(...)` after a refusal. When the ignore path returns `undefined`, the process crashes.
- **Killing tests:**
  - A refusal, then a plaintext request on the same socket: the server answers or closes, and never hangs.
  - The N5-1 pipelining test with the encrypted handler writing `req.socket`: no `SECRET-` on the wire.
  - A refusal followed by `setTimeout(() => res.writeHead(200).end("x"))`: the process survives.

### Release verdict (round 5)

**No blocker. On confidentiality and stability, the Node binding is ready to release.**

Every N4 item is closed:
- no plaintext reaches the wire in any case I could construct (late writes, timers, aliases, streams, nonce races and forging, encrypted pipelines, limits from workers);
- nothing crashes;
- the new §A rules hold.

The three round 5 findings are all minor: two liveness hangs and the test gaps. **Close them before publishing,** N5-2 first: it breaks the contract's "Sealing failures → 500" rule and is a regression from this round. N5-1 and N5-3 share one pipelining test. They do not need another full review round. A targeted check that the new killing tests exist and fail on C3, R4 and R6 is enough.

N3-5 (path remap) stays on the Stage 4 checklist.

Trade-off to note: every encrypted response now closes its connection (README:61 states this). Clients that talk to Node directly over TLS pay a new handshake for each encrypted request.

## Final check (round 5)

Checked against the current source, rebuilt in a scratch copy. Scripts `e34`–`e43`, `r4-check`, `r6-check` and `mutants5` (full suite per mutant).

- **N5-1: closed.** The pipelined cases (plaintext slow request, then encrypted) now close in 261–314 ms instead of hanging, on Express, Fastify and Hono (`e34`, `e40`, `r6-check`). No plaintext reaches the wire. The plaintext response in front is lost with the connection, which is the intended trade.
- **N5-2: closed.** A bare handler throw and a Hono `/proxy` stream error both get the plaintext 500 and a close (`e34`, `e35`). No server-side socket is left open.
- **N5-3: closed.** C3, R4 and R6 are killed (R7 is killed with C3). S5, S6, F10, W5 and W17 still survive, and remain equivalent. `r4-check`: 500, and the process survives.
- **250 ms destroy.** These are not cut off:
  - an 8 MiB sealed body to a client that does not read for 1.5 s, on Express, Fastify and Hono;
  - an 8 MiB plaintext keep-alive response;
  - plaintext keep-alive connections, which stay open;
  - a refusal 500 to a client paused for 1.5 s, which arrives whole and is then closed with FIN (`e41`, `e43`, `e34`).
- **One JSON profile.**
  - `jsonTooDeep` is exact on valid JSON: 3000 fuzzed documents of depth 500–520 with brackets, quotes, `\`, `\\"`, U+2028 and astral characters in keys and strings gave no mismatch.
  - Escaped quotes, `\\"`, `"` and brackets in keys or strings do not hide depth.
  - Invalid JSON that does under-count (leading `]`, an unterminated string) is refused by `JSON.parse` with the same `invalid_format`.
  - 512 round-trips. 513 is refused: `invalid_format` on read, `invalid_argument` on write. 100000 levels on write give `invalid_argument`. Duplicate keys: last wins. The DB JSON column uses the same helpers (`e42`).

### N5-4 (minor): a refused stray write truncates an in-flight sealed response

- **Where:** `ts/src/raw.ts:84-88`. The comment at `raw.ts:67-68` ("dropped without effect") no longer matches the code.
- **Failure:**
  - The app writes to `req.socket` 100 ms after sending an 8 MiB sealed response to a slow client. That write is refused, which is correct, but it arms the 250 ms destroy while the sealed body is still in the socket buffer.
  - The client receives 2.6 of 8 MiB and gets `decryption_failed`. Seen on Express and Hono (`e41`).
  - The failure is closed: no plaintext reaches the wire, and it needs an app that already breaks the rule. Without the timer, the response would have arrived whole.
- **Fix:** destroy only once the socket has nothing left to send (`socket.writableLength === 0`), and re-check every 250 ms until then. The N5-1 case keeps its close, because the refused write left nothing buffered.
- **Killing test:** an 8 MiB sealed response, a raw socket write 100 ms later, and a client paused for 1.5 s. The client must receive the whole body and decrypt it.
- **Status:** CONFIRMED.

**Nit.** `keyring.ts:148` maps every `RangeError` from `JSON.stringify` to "nested too deeply". This includes a string that is too long and a `RangeError` thrown by the app's own `toJSON`. The code (`invalid_argument`) is right; only the message can mislead. Found by reading the code.

**Suite:** 14 files, 424 tests passed. Statements 850/850, branches 447/447, functions 255/255, lines 705/705 (100%).

**Verdict:** ready to release. N5-1 to N5-3 are closed and nothing blocks. N5-4 is a minor robustness fix that can go in this release or the next.
