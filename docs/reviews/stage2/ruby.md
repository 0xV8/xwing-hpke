# Stage 2 review — Ruby binding (`bindings/ruby`)

Independent review of `bindings/ruby/**` (vendor excluded), against:
- Contract 00 §8, §10–§12;
- Contract 01 Amendment A (A1–A12);
- Contract 02 §A (including "Cross-binding rules fixed during Stage 2" and "Rules from the Stage 2 reviews") and §D;
- Contract 05 and Contract 06.

This file is the fixer's work order and the re-reviewer's checklist. Every finding has a stable ID. Each finding is closed only when its fix is in **and** the named test exists and fails if the fix is reverted (mutation check).

## Baseline at review time (2026-12-09)

| Gate | Result |
|---|---|
| Test suite (run directly against the built `.so`) | 138 runs, 0 failures; SimpleCov 100% lines (418/418), 100% branches (112/112) |
| `bundle exec rubocop` | clean |
| `cargo clippy -p xwing-hpke-ruby -- -D warnings` | clean |
| `gem build xwing-hpke.gemspec` | builds |
| Glue coverage (instrumented `target/ruby-cov` build, measured by the reviewer) | **lines 100% (391/391), regions 91.17% (785/861)**, 72/72 functions executed |

**Evidence scripts.** Scratch scripts, run with `bundle exec ruby -Ilib <script>` from `bindings/ruby`. They are not tracked; their names are cited as evidence below:

| Script | Covers |
|---|---|
| `deadlock.rb`, `control.rb`, `control2.rb` | R2 |
| `rack_exp.rb` | R3, R4, R7, R9, R14 |
| `client_exp.rb` | R3, R16 |
| `override_exp.rb` | R6 |
| `sendfile_exp.rb` | R9 |
| `ar_exp.rb` | R5, R11 |
| `ar_dirty.rb` | R10, R18 |
| `misc_exp.rb` | R12, R13, RN-items |
| `cov/` | instrumented glue-coverage run, R17 |

---

## Findings

Severity scale: `critical` › `important` › `minor` › `nit`. Every **critical** and **important** finding blocks release.

### R1 — critical — the source gem cannot be compiled outside the repo (CONFIRMED)

- **Where:**
  - `bindings/ruby/ext/xwing_hpke/Cargo.toml:3-6,13-15`;
  - `bindings/ruby/xwing-hpke.gemspec:15`.
- **Failure:**
  - The gem ships a manifest that inherits everything from the workspace (`version/edition/rust-version/license-file.workspace = true`, `xwing-hpke.workspace = true`, `magnus.workspace`, `rb-sys.workspace`).
  - It ships no core crate and no `Cargo.lock`.
  - Reproduced by extracting the built gem and running `cargo metadata --manifest-path ext/xwing_hpke/Cargo.toml`. It fails with `error inheriting 'edition' from workspace root manifest's 'workspace.package.edition' ... failed to find a workspace root`.
  - So `gem install <gem>`, as required by Contract 06 §1, cannot work.
- **Required fix** (Contract 02, "Source distributions build outside the repo"):
  - At gem-build time, generate a standalone ext manifest with concrete `version`/`edition`/`rust-version`, explicit `magnus`/`rb-sys` versions and an empty `[workspace]` table.
  - Vendor the core from `cargo package -p xwing-hpke` output, reference it by path, and ship `Cargo.lock`.
  - Make the documented gate command produce `LICENSE` itself (see RN6).
- **Test that must kill it:** a gate that runs `gem build` and then `gem install --install-dir <tmp outside the repo> <gem>`. With `GEM_HOME`/`GEM_PATH` pointing at the temp dir, it then runs `require "xwing_hpke"`, `"xwing-hpke/rack"`, `"xwing-hpke/http"` and `"xwing-hpke/active_record"`, plus one seal/open round trip.

### R2 — important — deadlock: Ruby code runs while a Keyring lock is held (CONFIRMED)

- **Where:**
  - `bindings/ruby/ext/xwing_hpke/src/lib.rs:18-29`: `fail` calls into Ruby (`XWingHPKE.build_error`).
  - It is called while a guard is still alive at `lib.rs:183-194` (`add_*`), `197-207` (`add_wrapped_data_key_text`, write guard held across four `ok(...)?`), `225-275` (`encrypt`/`seal`/`decrypt`/`*_text`) and `368-371` (`open_request`).
- **Failure:**
  - In `ok(ruby, rb_self.read().decrypt(..))` the temporary guard lives until the end of the statement, so Ruby code runs under the lock.
  - Ruby can switch threads there. The next thread then blocks on the `RwLock` (Rust's lock prefers writers) while holding the GVL. Neither thread can proceed.
- **Evidence (`deadlock.rb`):**
  - Thread A loops a failing `ring.decrypt("garbage")`; thread B loops `ring.add_data_key(DataKey.generate)`.
  - The process hangs within 0.5 s: every thread is in `futex_do_wait` at 0% CPU. SIGTERM is ignored and only SIGKILL ends it.
  - The controls finish cleanly in 10 s: `control.rb` (no error path) and `control2.rb` (no writer).
  - In production, `open_request` holds `ring.read()` while it maps errors from tampered requests. Any key add or rotation at runtime, or a duplicate `add` under the write lock while requests are served, hangs a Puma worker.
- **Required fix** (Contract 02 rule "Locks and host callbacks"):
  - Never call `fail`/`ok` while a guard is alive. Bind the core result first: `let r = rb_self.read().decrypt(..); let out = ok(ruby, r)?;`.
  - In `add_wrapped_data_key_text` (or its A2 replacement), compute the error, drop the guard, then convert.
  - In `open_request`, use `let r = { let g = ring.read(); http::open_request(&g, ...) };`.
  - Audit every `read()`/`write()` call site.
- **Test that must kill it:** a two-thread regression test with a hard timeout (e.g. `Thread#join(10)` returning nil → fail). One thread raises under the read lock (decrypt garbage, and `open_request` with a tampered `Q`). The other adds keys, and a third case also raises under the write lock (duplicate `add`) while a reader runs.

### R3 — important — validator headers are not stripped from responses to encrypted requests (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke/rack.rb:15` (`OUTER_HEADERS` lists only content-type/content-length/transfer-encoding), `rack.rb:151` (unwrapped responses pass all headers through), `rack.rb:160-161`.
- **Failure (`rack_exp.rb` §1, §2, §10; `client_exp.rb`):**
  - **ETag:** with `Rack::ETag` inside the middleware (the Rails default stack when the middleware is inserted at the top), the outer response carries `ETag: W/"<sha256(plaintext)[0,32]>"`. Hashing the guess `{"approved":false}` reproduced the outer ETag exactly, so a passive observer can confirm guesses.
  - **HEAD:** a HEAD response carries the same plaintext ETag.
  - **Content-Encoding:** with `Rack::Deflater` inside, `content-encoding: gzip` is left on the ciphertext. The Ruby client then raises `Zlib::DataError: incorrect header check` (live Puma).
- **Required fix** (Contract 02 "Response wrapping"):
  - For **every** response to an encrypted request, wrapped or not, remove `STRIPPED_RESPONSE_HEADERS` (A10) and set `Cache-Control: no-store`.
  - Wrapped responses get `Content-Type: application/vnd.xwing-hpke` and the ciphertext length.
- **Test that must kill it:** a Rack app wrapped in `Rack::ETag` and `Rack::Deflater` behind the middleware. Assert:
  - no `etag`, `content-md5`, `last-modified`, `content-encoding`, `digest`, `repr-digest` or `content-digest` on the outer response, for GET, HEAD and 304;
  - `cache-control: no-store` is present;
  - the client can decrypt the response.

### R4 — important — replay-store failures do not fail closed with 503 (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke/rack.rb:122-127`. Only `XWingHPKEError` is rescued.
- **Failure (`rack_exp.rb` §5):**
  - A store raising `IOError` (for example Redis down) escapes the middleware as an unhandled exception: the server returns 500 and the middleware logs nothing.
  - A store raising `XWingHPKEError` with code `invalid_argument` returns 400.
- **Required fix** (Contract 02 "Replay-store failures"):
  - Any host exception from `check_and_store` → 503 plus a log line (class/code only).
  - `rng_failure` → 500.
  - The request is never treated as fresh.
- **Test that must kill it:** custom stores raising `IOError`, `RuntimeError` and `XWingHPKEError("invalid_argument")` each give 503 and a log line, and the app is not called. A store raising `rng_failure` gives 500.

### R5 — important — ActiveRecord `inspect` shows decrypted plaintext (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke/active_record.rb:131-139`. `pq_encrypts` does not register filtered attributes.
- **Failure (`ar_exp.rb`):**
  - `Patient.find(id).inspect` → `#<Patient id: 1, name: "a", ssn: "123-45-6789", scan: "BIN", history: {"x" => 1}>`.
  - `Patient.filter_attributes == []`, and `attribute_for_inspect(:ssn)` → `"\"LOGGED-SSN-222\""`.
- **Required fix** (Contract 02 "ORM"): in `pq_encrypts`, `self.filter_attributes += names.map(&:to_s)`.
- **Test that must kill it:** `refute_includes record.inspect, "<plaintext>"` and `assert_includes record.inspect, "[FILTERED]"` for text, binary and JSON attributes, including `full_inspect`/`pretty_inspect` and `attribute_for_inspect`.

### R6 — important — method-override headers bypass the method binding (CONFIRMED; whether it bites depends on middleware order)

- **Where:** `bindings/ruby/lib/xwing_hpke/rack.rb:139-148`. `rewrite` keeps unauthenticated headers.
- **Failure (`override_exp.rb`):**
  - Set-up: `Rack::MethodOverride` sits inside the middleware (it is in Rails' default stack and enabled in Sinatra classic apps).
  - An active attacker adds `X-HTTP-Method-Override: DELETE` to an in-flight encrypted `POST /accounts/7`.
  - The app ran the DELETE route, and the client decrypted `"DELETE handler: ACCOUNT 7 DELETED"`.
- **Required fix** (Contract 02 "Method override"): for every encrypted request, delete each `METHOD_OVERRIDE_HEADERS` entry (A10: `x-http-method-override`, `x-http-method`, `x-method-override`) from `env` (as `HTTP_*` keys) before calling the app.
- **Test that must kill it:** `Rack::MethodOverride` plus a two-route app (POST/DELETE) behind the middleware. An encrypted POST carrying each override header must reach the POST handler. Also assert the `HTTP_*` keys are absent from the env the app saw.

### R7 — important — exempt paths use raw prefix matching, and encrypted requests to exempt paths are not decrypted (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke/rack.rb:75`, `rack.rb:83-85`.
- **Failure (`rack_exp.rb` §3, §3b, §4):**
  - **Prefix matching:** with `exempt_paths: ["/health"]`, plaintext requests pass for `/healthcare/records`, `/health-admin` and `/health/../admin`.
  - **Dot-segments:** with Sinatra (whose `Rack::Protection::PathTraversal` collapses `..`) and exempt `/public/`, a plaintext `POST /public/../admin/transfer` ran the admin route (200), while a direct `POST /admin/transfer` got 400.
  - **Pass-through:** an encrypted request to an exempt path reaches the app as ciphertext (the app saw `ct=application/vnd.xwing-hpke`), and the reply goes back in plaintext. That breaks Contract 00 §8 "encrypted iff its request was encrypted". A header-form GET to a path exempted by accident therefore puts the plaintext on the wire; the client's downgrade check rejects it, but only after it has crossed the network.
- **Required fix** (Contract 02 "Exempt paths"):
  - Decide exemption only with `is_exempt_path` (A9), on the path part of the raw target.
  - Exemption only *allows plaintext*: an encrypted request to an exempt path is still decrypted and its response still encrypted.
  - The well-known path is answered by the middleware itself (see S2).
- **Test that must kill it:**
  - `/healthcare`, `/health-admin`, `/health/../x`, `/health/%2e%2e/x`, `/health%2fx` and `/health\x` are not exempt.
  - `/health` and `/health/x` are exempt, and an entry ending in `/` covers its subtree.
  - An encrypted request to `/health` is decrypted (the app sees plaintext and the inner content type) and its response is encrypted.
  - Sinatra traversal: a plaintext request to `/public/../admin/transfer` gets 400 and the admin route does not run.

### R8 — important — no Ruby README (CONFIRMED)

- **Where:** `bindings/ruby/` has no `README.md`, and the gemspec ships none.
- **Failure:** Contract 02 requires one README per binding. Without it, users have no guidance on the middleware ordering that R3, R6 and R9 depend on.
- **Required fix:** add `bindings/ruby/README.md`, shipped in the gem, covering:
  - quickstart;
  - where the middleware sits in Rails and Sinatra relative to `Rack::ETag`/`ConditionalGet`, `Rack::Deflater`, `Rack::MethodOverride`, `Rack::Sendfile` and static-file layers;
  - that `MemoryReplayStore` is per process (Puma cluster mode needs a shared store);
  - the PostgreSQL `bytea` limitation;
  - dialect scope (ActiveRecord works with any dialect in text and JSON modes);
  - the target-binding behaviour (raw `REQUEST_URI`, with a `SCRIPT_NAME`+`PATH_INFO` fallback);
  - the encrypt-only update behaviour (R10);
  - the source-available licence.
- **Test that must kill it:** a gem-content check (in the R1 gate) asserting that `README.md` and `LICENSE` are in the gem. The re-reviewer checks that each required topic is covered.

### R9 — important — two ways a protected path can still send plaintext: hijack and sendfile (CONFIRMED mechanism; real deployments plausible)

- **Where:** `bindings/ruby/lib/xwing_hpke/rack.rb:101-110`, `rack.rb:139-162`.
- **Failure:**
  - **Hijack (`rack_exp.rb` §8):** on an encrypted request the app's full hijack (`env["rack.hijack"].call`) wrote `"PLAINTEXT SECRET written to socket"` straight to the socket.
  - **Sendfile (`sendfile_exp.rb`):** with `Rack::Sendfile` (`X-Accel-Redirect`) inside, the response kept `x-accel-redirect: /protected/report.pdf` with an empty sealed body, so a fronting nginx would serve the file in plaintext.
- **Required fix** (Contract 02 "No plaintext bypass"). For encrypted requests:
  - delete `rack.hijack?` and `rack.hijack` from `env`;
  - replace any response carrying a `SENDFILE_HEADERS` entry (A10) with a logged 500;
  - also refuse a response that sets the `rack.hijack` response header (partial hijack).
  - File bodies (`to_path`) and streaming bodies are buffered and sealed (already done for `each`/`call` bodies).
- **Test that must kill it:**
  - An app that hijacks if `rack.hijack?` is set: the hijack proc is never called and the response is sealed.
  - `Rack::Sendfile` with `X-Accel-Redirect` behind the middleware: the response is 500 with no `x-accel-redirect` header and a log line.
  - A partial-hijack response header gives 500.

### R10 — minor — an encrypt-only keyring cannot update encrypted attributes (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke/active_record.rb:77-96`. The cause is ActiveModel's `changed_from_assignment?`, which decrypts `original_value` before the type is consulted.
- **Failure (`ar_dirty.rb`):** with a public-key-only ring, both `Patient.create!(ssn: "p1").update!(ssn: "p2")` and `Patient.find(id).update!(ssn: "p3")` raise `UnknownKeyError`. Inserts work.
- **Required fix** (Contract 02 "ORM": encrypt-only must insert **and update**):
  - Make updates work without decrypting. One approach: for a ring with no secret key, keep the original value as an opaque ciphertext marker and have the type's `changed?`/`changed_in_place?` report "changed" for any assignment.
  - If ActiveRecord truly makes that impossible, say so in the README and raise `invalid_argument` with a clear message, not `UnknownKeyError`.
- **Test that must kill it:** with an encrypt-only ring, `create!` then `update!` on the same object, and `find` then `update!(ssn:)`. Assert the row's ciphertext changed and decrypts, with a full ring, to the new value. Or, if the README route is taken, assert the specific `invalid_argument`.

### R11 — minor — bulk writes are refused with a misleading "cannot be queried by value" error (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke/active_record.rb:122-127`. `QueryGuard#type_for_attribute` returns the query variant, and ActiveRecord also uses that to serialize bulk writes.
- **Failure (`ar_exp.rb`):** `insert_all`, `upsert_all`, `insert!`, `update_all` and `update_counters` raise `InvalidArgumentError: Patient.ssn is encrypted and cannot be queried by value`.
- **What does work (no action):**
  - `update_columns`/`update_column` write ciphertext on AR 8.1.
  - `where`, `find_by`, `exists?`, `where.not`, Arel `eq/matches/in`, ranges, `in_order_of` and the uniqueness validator raise as intended.
  - `pluck`/`pick` decrypt.
  - Only raw SQL and subqueries (`where(ssn: Other.select(:ssn))`) compare silently.
- **Required fix:** either serialize bulk writes with the real (encrypting) type, or raise a distinct `invalid_argument` ("bulk writes to encrypted attributes are not supported") and document it.
- **Test that must kill it:** `insert_all`/`upsert_all`/`update_all` either store ciphertext that decrypts back, or raise the documented message. They must never store plaintext.

### R12 — minor — `XWingHPKE.inspect(input)` replaces `Module#inspect` (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke.rb:27`.
- **Failure (`misc_exp.rb`):** `p XWingHPKE`, `[XWingHPKE].inspect` and `PP.pp(XWingHPKE)` raise `ArgumentError: wrong number of arguments (given 0, expected 1)`. This breaks IRB, debuggers and error reporters.
- **Required fix:** make the argument optional and fall back to `super()` when no argument is given.
- **Test that must kill it:** `assert_equal "XWingHPKE", XWingHPKE.inspect` and `XWingHPKE.inspect(bytes).kind == "M"`.

### R13 — minor — encoding handling transcodes inputs and puts input bytes in error messages (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke/args.rb:12`.
- **Failure (`misc_exp.rb`):**
  - `SecretKey.from_bytes(bytes.force_encoding("US-ASCII"))` raises `Encoding::InvalidByteSequenceError: "\x83" on US-ASCII`, and 0x83 was the first seed byte.
  - An EUC-JP-tagged plaintext leaks two plaintext bytes in the message.
  - Latin-1 and Shift_JIS strings are transcoded, so the bytes encrypted differ from the caller's bytes.
- **Required fix** (Contract 02 "Encodings (Ruby)"): take every String as its raw bytes (`value.b`, or pass straight to the native side). Never transcode, and never put input bytes in a message.
- **Test that must kill it:**
  - A Shift_JIS/Latin-1 plaintext round-trips byte-for-byte.
  - An invalid US-ASCII/EUC-JP-tagged secret key or plaintext gives either success (raw bytes) or an error whose message contains none of the input bytes.

### R14 — minor — Rack 3 array header values are mangled (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke/rack.rb:153`.
- **Failure (`rack_exp.rb` §6):** `{"content-type" => ["text/plain"]}`, which the Rack 3 spec allows, is sealed with the inner content type `["text/plain"]`.
- **Required fix:** normalize with `Array(value).join(", ")` (or take the single value) before sealing.
- **Test that must kill it:** an app returning an array content type; the client receives inner type `text/plain`.

### R15 — minor — middleware options are not validated at construction (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke/rack.rb:56-69`.
- **Failure (`misc_exp.rb`):**
  - A negative `window_seconds` raises `RangeError` on every request (500).
  - `exempt_paths: "/x"` raises `NoMethodError` per request.
  - A non-Keyring `keyring` gives a `TypeError` at request time.
- **Required fix** (Contract 02 "Options"): validate in `initialize`. A bad value raises `InvalidArgumentError` or `TypeError` at construction.
- **Test that must kill it:** one test per bad option asserting construction raises. Valid edge values (window 0, `max_body_bytes` 1) still construct.

### R16 — minor — HTTP::Client media-type check and path handling

- **Where:** `bindings/ruby/lib/xwing_hpke/http.rb:125`, `http.rb:102`, `http.rb:84-89`.
- **Failure:**
  - **Media type:** the client requires an exact, case-insensitive match. Python and Node ignore parameters, so `application/vnd.xwing-hpke; charset=binary` breaks only Ruby: a 2xx fails closed, and a ≥400 reply returns the ciphertext as a plaintext body.
  - **Path:** a path without a leading `/` produces an invalid target (`client.get("big")` → Puma 400, `client_exp.rb`).
  - **Options:** the client accepts only `open_timeout`/`read_timeout`, so host options such as TLS verification, CA file and proxy cannot be forwarded (Contract 02: clients forward the remaining host options unchanged).
- **Required fix:**
  - Use `is_media_type` (A12).
  - Require or normalize a leading `/`.
  - Accept and forward `Net::HTTP.start` options (`**http_options`).
  - Keep the rule that redirects are never followed and a 3xx is decrypted and returned (already true).
- **Test that must kill it:**
  - A live server replying `application/vnd.xwing-hpke; charset=binary` is decrypted.
  - `get("x")` raises `InvalidArgumentError` (or is normalized).
  - The TLS/proxy option reaches `Net::HTTP` (for example via `verify_mode`).
  - An encrypted 302 is returned decrypted and not followed.
  - Downgrade-refusal mutants are killed: a plaintext 200 raises `invalid_format`; a plaintext 204/304/HEAD/≥400 is accepted.

### R17 — minor — test quality

- **Where:** `test/test_surface.rb:107-128`, `test/test_active_record.rb:147-173`, `test/test_core.rb:145-164`, `test/test_vectors.rb:55`, `test/test_http.rb:85`.
- **Failure:**
  1. **Glue error arms.** Glue regions are at 91.17% (76 `?` error arms never taken). Four are reachable and untested:
     - `lib.rs:199`, `lib.rs:204`, `lib.rs:205`: a wrapped-key token that is malformed, whose secret key is missing, or that fails to unwrap;
     - `lib.rs:394`: native `decode_header` failure. The existing test fails earlier, in `Args.text`, and no Rack test sends a malformed-base64 `PQE-Request`.

     `#[rustfmt::skip]` (`lib.rs:140,231,418`) is **not** what hides them. All 72 functions run, and under LLVM's line rule those arms are covered whether the code is on one line or several; line-only coverage hides them. Contract 05 asks for the region percentage to be recorded.
  2. **Dirty tracking.** `test_unchanged_row_is_not_rewritten` and `refute found.changed?` never read the attribute, so `changed_in_place?` is never consulted. They pass even if it always returns true.
  3. **Surface test.** `test_every_export_is_exercised` asserts `assert true, name`, which proves nothing. `exports` skips module functions (`HTTP.encode_header`/`decode_header`, `XWingHPKE::Rack::Middleware`, `pq_encrypts`, `Configuration`, `HTTP::Response#json`).
  4. **Threads.** The 8-thread tests cannot detect R2 (no error path together with a writer).
  5. **Keyring vectors.** The `load_keyring` vectors only exercise the core's `Keyring.from_text`. Ruby's `Keyring.new(text)`/`add_text` (re-implemented in Ruby) is unchecked and diverges: with a non-breaking space between tokens, `from_text` works and `Keyring.new` raises `invalid_format`. This is fixed by A2.
  6. **Mutation-killing tests.** None exist for: validator stripping, method-override stripping, exempt-path matching, fail-closed replay errors, hijack/sendfile, and the downgrade refusals listed in R16.
- **Required fix:**
  - Add tests for the four reachable arms (a Rack test with `PQE-Request: !!!!`, and `add_text` with a malformed / unknown-key / undecryptable `pqe1wk:` token).
  - Record the region percentage in the status/report.
  - Read the attribute, then assert `refute changed?` and an unchanged ciphertext after `save`.
  - Make the surface test enumerate module functions and adapters, and assert each lambda's result.
  - Run the `load_keyring` vectors through `Keyring.new(text)` too.
  - Add the mutation-killing tests listed under R2–R7, R9 and R16.
- **Test that must kill it:** the re-reviewer mutates each behaviour (TTL `2w+1`, target binding, validator stripping, exempt matching, downgrade refusal, override stripping, fail-closed replay) and each mutant must fail at least one test.

### R18 — minor — dirty tracking decrypts much more than it reads (CONFIRMED)

- **Where:** `bindings/ruby/lib/xwing_hpke/active_record.rb:90-96`. The cause is ActiveModel's memoized `value_for_database`, which calls `changed_in_place?`.
- **Failure (`ar_dirty.rb`):**
  - Reading 3 encrypted columns and then `update!(name:)` → 9 `decrypt_text` calls.
  - `create!` → 3 encrypts plus 3 decrypts of the values it just wrote.
  - A save after one read → 5 decrypts.
  - Each decrypt of a sealed (`M`) value is an X-Wing decapsulation.
- **Required fix:** compare in-place changes against a cached plaintext for the last serialized ciphertext (a cache of ciphertext → plaintext held in the attribute) instead of decrypting.
- **Test that must kill it:** count keyring calls (prepend a counter) for `create!`, then read-and-save. Assert at most one decrypt per encrypted attribute that is actually read, and zero decrypts on `create!`.

### Nits

| ID | Where | Issue | Fix | Test |
|---|---|---|---|---|
| RN1 | `lib.rs:61,91,177` (`from_text(s: String)`), `lib.rs:97-99` (`to_text().to_string()`), `lib.rs:94-96`/`32-35` (`from_bytes` via the plain `Vec` from `bytes()`) | Secret key text and bytes are copied into Rust buffers that are not zeroized. | Take an `RString`, copy into `Zeroizing<Vec<u8>>`/`Zeroizing<String>`, and build the Ruby string straight from the core's `Zeroizing` buffer. | Code review; no runtime test is possible. |
| RN2 | `lib.rs` (every crypto call) | The GVL is held during all crypto, so HPKE operations serialize every Ruby thread. | Optionally release the GVL around pure-Rust work. Copy inputs first and never call Ruby under a lock (see R2). | A throughput test is optional. |
| RN3 | `rack.rb:14,151` | A 205 response gets a ciphertext body, though 205 must have none. Fixed by A11 (`wraps_response`). | Use `wraps_response`. | An app returning 205 gives an unwrapped response with no body. |
| RN4 | `xwing_hpke.rb:142-150`, `lib.rs:195-207` | The keyring token grammar is duplicated in Ruby and the glue, and differs from the core on Unicode whitespace. Replaced by A2. | Delete the duplicates and call `Keyring::add_text`. | The `Keyring.new(text)` vector test from R17. |
| RN5 | `xwing-hpke.gemspec:5`, `lib/xwing_hpke/version.rb:4` | The version is duplicated. | Have the gemspec read `XWingHPKE::VERSION`. | none |
| RN6 | `Rakefile:9-14,27`, `xwing-hpke.gemspec:15` | Only `rake build` generates `LICENSE`. The documented gate `gem build xwing-hpke.gemspec` silently leaves it out on a clean checkout (`Dir` glob). | The gemspec copies the root `LICENSE`, or raises if it is missing (Contract 02 "documented gate command must produce the LICENSE itself"). | The R1 gate asserts `LICENSE` is in the gem from a clean checkout. |
| RN7 | `rack.rb:150-162` | Encrypted responses carry no `Cache-Control: no-store`. This is now a normative rule; it is fixed together with R3. | See R3. | See R3. |
| RN8 | all bindings (contract scope) | The Host/authority is not bound into the request AAD, so a MITM can retarget a request across virtual hosts that share a key. | Record it in the threat model, or bind it in a later version. | none |

---

## What Amendment A replaces in the Ruby binding

| Item | Ruby code it replaces (delete it and call the core) |
|---|---|
| A1 `Keyring::open` | `lib/xwing_hpke.rb:176-181`: the Ruby kind-M check via `XWingHPKE.inspect` before `decrypt`. Add a native `Keyring#open` in `lib.rs`. |
| A2 `Keyring::add_text` | `lib/xwing_hpke.rb:13-14` (`WRAPPED_PREFIX`, `SECRET_PREFIX`) and `lib/xwing_hpke.rb:142-150` (Ruby tokenizer, ordering). `lib.rs:195-207` `add_wrapped_data_key_text` (inspect, secret-key lookup, `unwrap_text`). `Keyring.new(text)` and `Keyring#add(String)` route through it. A2 is atomic, unlike the current partial-add behaviour. The `WRAPPED_PREFIX` dispatch in `DataKey.unwrap` (`xwing_hpke.rb:85-92`) and in `Keyring#add_wrapped_data_key` (`xwing_hpke.rb:153-161`) is the remaining prefix logic in Ruby. Move it native (try `unwrap_text`, falling back to bytes on `invalid_format`, inside the glue), or ask for a core helper. |
| A3 `PublicKey::seal_text` / `SecretKey::open_text` | No Ruby code replaced. Expose them if §A adds them to the common surface. |
| A4 `ErrorCode::http_status` | `lib/xwing_hpke/rack.rb:180` (the `{"replay_store_full" => 503, "rng_failure" => 500}.fetch(..., 400)` table). Expose it natively, for example as `XWingHPKEError#http_status` or `XWingHPKE.http_status(code)`. |
| A5 `http::replay_ttl_secs` | `lib/xwing_hpke/http.rb:67` (`(window * 2) + 1`). |
| A6 generic `encode_aad` | `lib.rs:400-408`: the `refs: Vec<&[u8]>` adapter goes; pass `owned` directly. |
| A7 `REJECTION_BODY`, `WELL_KNOWN_PATH` | `lib/xwing_hpke/rack.rb:12` (`PUBLIC_KEYS_PATH`), `rack.rb:181` (`"invalid encrypted request"` literal, and the 500 body `"internal error"`, which must become `REJECTION_BODY`). Expose both as constants from `lib.rs` `init`. |
| A8 `http::public_keys_document` | `lib/xwing_hpke/rack.rb:190-195` (`JSON.generate` of the key list). Serve the core's bytes unchanged. |
| A9 `http::is_exempt_path` | `lib/xwing_hpke/rack.rb:83-85` (`exempt?`, raw `start_with?`). Call it with the path part of the raw target. |
| A10 `STRIPPED_RESPONSE_HEADERS`, `METHOD_OVERRIDE_HEADERS`, `SENDFILE_HEADERS` | `lib/xwing_hpke/rack.rb:15` (`OUTER_HEADERS`), plus new stripping in `rewrite` (`rack.rb:139-148`) and new checks in `seal` (`rack.rb:150-162`). See R3, R6 and R9. |
| A11 `http::wraps_response` | `lib/xwing_hpke/rack.rb:14` (`BODYLESS_STATUSES`) and `rack.rb:151` (the `status < 200 \|\| 204/304 \|\| HEAD` condition). |
| A12 `is_media_type` / `is_encrypted_request` | `lib/xwing_hpke/rack.rb:87-93` (`encrypted?`: `split(";").first.strip.casecmp?`, and the `PQE-Request` non-empty check). `lib/xwing_hpke/http.rb:125` (client `casecmp?(MEDIA_TYPE)`, see R16). |

---

## "Rules from the Stage 2 reviews" that Ruby still breaks and no finding above covers

| # | Rule | Current Ruby behaviour | Required change | Test that must kill it |
|---|---|---|---|---|
| S1 | **Sealing failures**: plaintext `500` with body `REJECTION_BODY`, error code logged, never crash | `rack.rb:155-159` returns 500 with body `"internal error"`. Errors that are not `XWingHPKEError` escape the middleware instead of giving 500 + `REJECTION_BODY`: a status outside `u16` (`RangeError`), or a non-String content type (`TypeError` from `Args.text`). | Rescue every error around building and sealing the response. Return a plaintext 500 with `REJECTION_BODY` and log the code/class only. The app's plaintext is never sent. | An app returning a CR/LF content type, status 70000, and an Integer content type each give 500 with body `"invalid encrypted request"` and a log line. |
| S2 | **Well-known path**: when `serve_public_keys` is on, GET **and HEAD** are answered with `public_keys_document`, other methods → 405 | `rack.rb:74` answers only GET. HEAD and POST fall through to the app as an exempt path (`test_rack.rb:186` asserts the POST reaches the app with 200). | Answer GET/HEAD (HEAD without a body) and return 405 for other methods. When the option is off, treat the path as ordinary (already true). | HEAD → 200 with no body; POST → 405 and the app is not called. Invert the assertion at `test_rack.rb:186`. |
| S3 | **Strict DB inputs**: text mode accepts only strings and binary mode only bytes; anything else → `invalid_argument`; never coerce | `active_record.rb:61-65,100-102` coerces with `to_str`/`to_s`. `test_active_record.rb:89-92` even asserts `ssn: 123` → `"123"` and `notes: :sym` → `"sym"`. | `cast`/`serialize` raise `InvalidArgumentError` for non-String values in text and binary mode, NULL still passes, and JSON mode keeps any JSON value. Interpreting "bytes" in Ruby: any String, taken raw (see R13). | Assigning `123`/`:sym` to a text attribute, or `123` to a binary attribute, raises `InvalidArgumentError`. Replace the test at `test_active_record.rb:89-92`. |
| S4 | **Response wrapping**: strip `STRIPPED_RESPONSE_HEADERS` and set `Cache-Control: no-store` on *unwrapped* responses to encrypted requests too | HEAD/204/304/1xx responses to encrypted requests pass every app header through (`rack.rb:151`). | Covered by the R3 fix: apply the stripping before the `wraps_response` branch. | Part of the R3 test (HEAD and 304 cases). |
| S5 | **Dialect scope** sentence in the README | No README. | Part of R8. | Part of R8. |
| S6 | **Source distributions**: gate installs the built artifact outside the repo and requires every adapter; the gate command produces `LICENSE` | Neither exists. | Part of R1 and RN6. | Part of R1. |

All other rules in that section are covered by the findings:
- exempt paths → R7;
- method override → R6;
- response wrapping and validator stripping → R3 and S4;
- no plaintext bypass → R9;
- client redirects → R16; Ruby already complies: it never follows redirects and decrypts an encrypted 3xx;
- target binding → Ruby complies (raw `REQUEST_URI`, with a `SCRIPT_NAME`+`PATH_INFO`+query fallback); the README limitation is part of R8;
- tests must kill mutants → R17;
- replay-store failures → R4;
- locks and host callbacks → R2;
- options → R15;
- ORM → R5 and R10;
- encodings → R13;
- README → R8.

---

## Verified sound (no action)

- **`unsafe { RString::as_slice }` (`lib.rs:32-35`):**
  - the slice is copied immediately, and no Ruby code or Ruby allocation runs while it is borrowed;
  - the GVL is held, and the argument is referenced from the stack, so GC cannot move or free it;
  - in `encode_aad`, `try_convert` (which may call `to_str`) runs before each borrow.
- **Panics and poisoning:** magnus 0.9.4 wraps every `function!`/`method!` in `catch_unwind` (raising `fatal`), and the glue has no path that panics. Ignoring poisoning with `PoisonError::into_inner` is acceptable.
- **Error mapping:** all 11 codes map to the documented classes. Messages are `"<code>: <description>"` and carry no secrets. The `rng_failure` mapping is exercised at the Ruby level only, which is acceptable.
- **Core reachability:** every core feature the contract needs is reachable from Ruby.
- **`max_body_bytes`:** a declared `Content-Length` is checked before reading. A streamed body is read with at most `max_body_bytes + 1` bytes (measured: 1001 requested for a limit of 1000).
- **Request rewriting:** `rack.input` (binary `StringIO`), `CONTENT_LENGTH` and `CONTENT_TYPE` are replaced, and `HTTP_PQE_REQUEST` and `HTTP_TRANSFER_ENCODING` are removed.
- **Encrypted-request detection** matches the Stage 2 definition (to be replaced by A12).
- **Target binding:** `REQUEST_URI` is used when it starts with `/`, otherwise `SCRIPT_NAME + PATH_INFO + ?query`. No way to abuse a mismatch was found: routing and binding derive from the same request line.
- **Replay check:** TTL is `2w+1` and the store is called only after authentication (both tested).
- **Error statuses and app exceptions:** 400/413/503/500 mapping is correct for core errors, and app exceptions propagate (tested).
- **Inner content type:** validated by the core on both directions, so no header injection.
- **HTTP::Client:**
  - bodyless methods with a body → `invalid_argument`;
  - plaintext is accepted only for 204, 304, HEAD or ≥400;
  - Net::HTTP never follows redirects.
- **ActiveRecord AAD:** `[table_name, column, *aad_extra]` with context `xwing-hpke:db`. NULL passes through, and decryption failures raise.
- **Gem contents:**
  - licence `LicenseRef-xwing-hpke-1.0`;
  - "source-available" in summary and description;
  - ext sources (`Cargo.toml`, `extconf.rb`, `src/lib.rs`) included;
  - vendor, tests and the built `.so` excluded;
  - the bundled `LICENSE` is byte-identical to the root file.

## Release verdict

**Blocking:**
- R1 (critical);
- R2, R3, R4, R5, R6, R7, R8, R9 (important);
- S1, S2 and S3, because they break normative Contract 02 rules.

R10–R18 and the nits should be fixed in the same pass; for R10 the README route the contract allows is acceptable. R17's mutation-killing tests are required for the re-review to close R2–R7, R9 and R16.

---

## Re-review (round 2)

Re-review of the fixer's pass over R1–R18, S1–S6 and RN1–RN8, on 2026-12-10, against the grown contracts:
- Contract 01 Amendment A (A9 fail-closed rules);
- Contract 02 §A "Rules from the Stage 2 reviews", including the five rules added after the Node re-review: client downgrade via `wraps_response`, encrypt-only reads, `max_response_bytes`, keyring constructor order, header views, and no escape hatches.

### Gates (run by the reviewer)

| Gate | Result |
|---|---|
| Test suite, from `bindings/ruby` against the built `.so` | 207 runs, 1602 assertions, 0 failures; SimpleCov 100% lines (515/515), 100% branches (162/162) |
| `bundle exec rubocop` | 22 files, no offenses |
| `cargo clippy -p xwing-hpke-ruby -- -D warnings` | clean (`--offline --locked`, scratch target dir) |
| `scripts/gem_gate.sh` (with the documented `BINDGEN_EXTRA_CLANG_ARGS`/`LIBCLANG_PATH`) | OK in 68 s. Built from a clean state (LICENSE regenerated), standalone manifest, installed outside the repo, every adapter required from the installed gem, round trips pass. |
| Vendored core vs `cargo package -p xwing-hpke` | Byte-identical. `diff -r` of the gem's `ext/xwing_hpke_gem/vendor/xwing-hpke` against an independent `cargo package --allow-dirty --no-verify` into a scratch target finds no difference; the SHA-256 of the sorted file hashes is `4afd0401…651df7` for both. The staged `src/lib.rs` is identical to `ext/xwing_hpke/src/lib.rs`. |
| Root `Cargo.lock` change | Minimal: only `zeroize` is added to the `xwing-hpke-ruby` entry; one `zeroize` version in the lock. |
| Glue coverage (instrumented build of the staged crate, measured by the reviewer) | Lines 100% (501/501), functions 100% (107/107), regions 92.25% (1131/1226) for `src/lib.rs`. This matches the fixer's report and meets Contract 05, which gates on lines. |

**Evidence scripts (round 2).** Scratch scripts, not tracked, run with `bundle exec ruby -Ilib <script>` from `bindings/ruby`:

| Script | Covers |
|---|---|
| `deadlock.rb` (round 1, rerun), `lock_survivors.rb` | R2, R2-12 |
| `mutate.rb` | 54 Ruby mutants on a scratch copy of `lib/` (R2-11) |
| `lockmut_patch.rb` | 9 lock-hold mutants of the glue, switched by `PQE_MUTANT`, one debug build (R2, R2-12) |
| `rack_exp.rb`, `override_exp.rb`, `sendfile_exp.rb`, `client_exp.rb` (round 1, rerun) | R3, R4, R6, R7, R9, R14, R16 |
| `r2_rack.rb` | A9 cases, stripping, upgrades, escape hatches, sealing failures, response size, replay stores, well-known path, options |
| `r2_live.rb` | live Puma 7.2.4: `puma.socket`, early hints, client and 205 |
| `r2_core.rb` | constructor order, `XWingHPKE.inspect`, encodings, window bounds, logger |
| `ar_exp.rb`, `ar_dirty.rb`, `misc_exp.rb` (round 1, rerun) | R5, R10, R11, R12, R13, R18 |
| `r2_ar.rb`, `r2_marshal_control.rb`, `r2_placeholder.rb` | Marshal leak, encrypt-only reads and updates, stale-ciphertext checks, bind scrubbing |

### Status of the round-1 IDs

"Killed" means a mutant that reverts the fix makes a test fail. The Ruby mutants come from `mutate.rb`, the glue mutants from `lockmut_patch.rb`.

| ID | Status | Evidence |
|---|---|---|
| R1 | **Fixed** | `gem_gate.sh` passes. The gem has a concrete manifest, an empty `[workspace]`, the core vendored from `cargo package`, and `Cargo.lock`. It installs outside the repo and every adapter is required from `GEM_HOME`. The vendored core is byte-identical to `cargo package` output. Residual nits: R2-N2, R2-N3. |
| R2 | **Fixed** (test gaps in R2-12) | `deadlock.rb` finished its 10 s run (1.41 M failing decrypts, 80.7 k adds); the old build hung with no output. Every keyring access goes through `read_with`/`write_with`, and `ok`/`fail` run after the guard is gone. Lock-hold mutants killed by `test_locks.rb` (each child killed at 25 s): `decrypt`, `open`, `open_request`, `add_data_key`, `add_wrapped_data_key`, `add_text`. Survivors: see R2-12. |
| R3 | **Fixed** | ETag, Deflater, HEAD and 204/205/304 strip every `STRIPPED_RESPONSE_HEADERS` entry and set `Cache-Control: no-store`. A `Content-Encoding` other than identity (`gzip`, `["gzip"]`, `br, identity`) → 500; identity, ` Identity ` and empty pass. Killed: `no-validator-strip`, `no-strip-unwrapped`, `no-cache-control`, `allow-encoding`, `identity-any`. |
| R4 | **Fixed** for `StandardError` (residual R2-9) | `IOError` and `XWingHPKEError` stores → 503 `service unavailable` plus a log line naming the class; `rng_failure` → 500. Killed: `store-raise-fresh`, `store-pqe-fresh`, `store-rng-503`, `replay-ignored`, `ttl=w`, `ttl=2w`. |
| R5 | **Fixed** (new leak in R2-1) | `inspect`, `full_inspect` and `attribute_for_inspect` show `[FILTERED]`; `filter_attributes` lists the columns; the SQL log has no plaintext. Killed: `ar-inspect-plain`, `ar-no-filter-attributes`. |
| R6 | **Fixed** | `override_exp.rb`: the POST handler runs. All eight `STRIPPED_REQUEST_HEADERS`, plus `PQE-Request` and `Transfer-Encoding`, are gone from the app's env. Killed: `no-request-strip`, `request-strip-dash`, `request-strip-first-only`. |
| R7 | **Fixed** | Exemption is decided by the core's `is_exempt_path`. Never exempt: `/public/..#`, `#`, `?`, `%2e%2e`/`%2E%2E`, `%25`, `%2f`, `\`, `..;x`, a space, relative paths; entries `//public`, `public` and `""` match nothing. A trailing `/` on an entry is ignored and `/` is the root. Through the middleware with a raw `REQUEST_URI`: `/public/..%2fadmin`, `/public/%2e%2e/admin` and `/public/..#` → 400. An encrypted request to an exempt path is decrypted and its answer sealed. A non-UTF-8 entry → `invalid_argument` at construction. Killed: `exempt-prefix`, `exempt-before-encrypted`. |
| R8 | **Fixed** (two statements now inaccurate, R2-N5) | The README has every contract item: quickstart; stack placement for ETag, compression, method override, sendfile and static files; per-process replay store; PostgreSQL `bytea`; dialect scope; row swapping and `aad_extra`; the encrypt-only update path; redirects; the Host limitation; source-available licence. |
| R9 | **Fixed** for hijack and sendfile (new escape hatches in R2-3) | `rack.hijack?`, `rack.hijack`, `rack.upgrade?` and `rack.upgrade` are removed. A partial hijack → 500. All five `SENDFILE_HEADERS` → 500, including on 204 and HEAD. Killed: `no-hijack-strip`, `no-upgrade-strip`, `allow-partial-hijack`, `allow-sendfile`, `sendfile-first-only`, `allow-101`. |
| R10 | **Fixed** (read-path residue in R2-5) | An encrypt-only keyring inserts and updates. Verified correct: `update!(name:)` leaves every ciphertext byte-identical; `update!(ssn:)`, `update!(notes:)`, repeated saves, JSON, `update_columns`, and `partial_updates = false` (the original ciphertext is written back) all decrypt to the expected values with the full keyring. Killed: `ar-unreadable-returned`, `ar-unreadable-reencrypt`, `ar-unknown-key-in-place-false`. |
| R11 | **Fixed** | `insert_all`, `upsert_all`, `insert!`, `insert`, `upsert`, `update_all` and `update_counters` raise `invalid_argument` and never store plaintext. `update_columns`/`update_column` store ciphertext. Killed: `ar-no-query-guard`. |
| R12 | **Fixed** | `XWingHPKE.inspect` → `"XWingHPKE"`; `p`, `pp` and `[XWingHPKE].inspect` are normal; `XWingHPKE.inspect(token)` still describes input. |
| R13 | **Fixed** | `Args.str` passes raw bytes. UTF-16LE and Shift_JIS inputs round-trip byte for byte. Invalid UTF-8 where text is required → `invalid_format` with no input bytes in the message. Killed: `args-transcode`. |
| R14 | **Fixed** | A Rack 3 array `content-type` is sealed as `text/plain`. |
| R15 | **Fixed** (residue in R2-10) | Bad `keyring`, flags, counts, `exempt_paths` and `replay_store` raise at construction. Killed: `no-option-validation`. |
| R16 | **Fixed** (new downgrade rule broken, R2-7) | The path must start with `/`; the media type is checked by the core's `is_media_type`; `**http_options` go to `Net::HTTP.start`; an encrypted 302 is decrypted and returned and never followed. Killed: `client-path-no-slash`. |
| R17 | **Mostly fixed** (survivors in R2-11 and R2-12) | Of 54 Ruby mutants, 51 are killed. The vectors run through `Keyring.new`. The reachable glue arms listed in round 1 are now tested. |
| R18 | **Fixed** | `ar_dirty.rb`: read 3 columns then `update!(name:)` → 3 decrypts (was 9); read then 3 saves → 1 (was 5); `create!` → 0 decrypts. Killed: `ar-in-place-never`, `ar-in-place-decrypt-always`, `ar-snapshot-any-column`. |
| RN1 | **Fixed** | Text inputs are copied into `Zeroizing<String>`, invalid UTF-8 bytes are zeroized, and `SecretKey.from_bytes` uses `Zeroizing`. |
| RN2 | **Won't fix — accepted** | The README "Threading" section documents that crypto holds the GVL. |
| RN3 | **Fixed** | A 205 is unwrapped and has no body. |
| RN4 | **Fixed** | `Keyring#add_text` is native (A2, atomic). |
| RN5 | **Fixed** | The gemspec reads `lib/xwing_hpke/version.rb`. |
| RN6 | **Fixed** | The gemspec copies the root `LICENSE`; the gate deletes it first and checks the gem's copy is byte-identical. |
| RN7 | **Fixed** | Same evidence as R3. |
| RN8 | **Documented — accepted** | README, "Target binding". |
| S1 | **Fixed** | A CR/LF content type, a non-ASCII content type, an Integer content type, status 70000 and status `"abc"` each give a plaintext 500 with `invalid encrypted request` and a log line naming the class or code. Killed: `seal-fail-raises`, `judge-fail-raises`. |
| S2 | **Fixed** | GET → 200 with the core's document; HEAD → 200 with no body; POST/DELETE → 405 with `allow: GET, HEAD`. With the option off the path is ordinary (400 for plaintext). A ring of public keys only gives `{"keys":[],"primary":null}`. Killed: `well-known-any-method`, `well-known-always`. |
| S3 | **Fixed** | Killed: `ar-no-strict`. |
| S4 | **Fixed** | Same evidence as R3. |
| S5 | **Fixed** | README, "Dialect scope (v1)". |
| S6 | **Fixed** | Same evidence as R1. |

### Judgements requested by the coordinator

1. **503 body `service unavailable`.** Acceptable. Python (`_server.py:41`, `STORE_FULL`) and Node (`guard.ts:325`) send the same body, and Contract 00 §8 does not fix it. One cross-binding inconsistency remains, see R2-N1.
2. **`StatementInvalid#binds` scrubbed only in `_create_record`/`_update_record`.**
   - `update_columns` leaks, and `update_column` delegates to it (AR 8.1 `persistence.rb:586,620-646`). See R2-2.
   - Checked clean: `create!`, `update!`, `save(validate: false)`, `update_attribute`, `increment!`, `Patient.update`, `create_with…find_or_create_by!`, `touch`. `upsert` and `insert` are refused before any SQL.
   - Validations do not leak: the `RecordInvalid` message carries no value. `errors.details` holds the value in memory, but that is the app's own data, not error text.
3. **One message for bulk writes and queries.** Acceptable. AR serializes bulk writes through the same `type_for_attribute` variant, so the type cannot tell the two apart, and the message names both cases accurately. Optional wording: "cannot be used in queries or bulk writes".
4. **The encrypt-only update path.** It never writes a stale or wrong ciphertext in any scenario tried (R10 row). With the full keyring, in-place mutation, mutation after a save, a value shared across records, JSON in-place edits, binary in-place edits, and `update_column` followed by an in-place edit all store the right value.
   - Two defects come from the snapshot design: R2-1, a confidentiality leak, and R2-5, placeholder reads.
5. **`seal_text`/`open_text` not exposed.** Acceptable.
   - Contract 02 §A's common surface does not list them.
   - Python and Node do not expose them either.
   - `Keyring#seal`/`#open` plus `encrypt_text`/`decrypt_text` cover the documented uses.

### New findings

#### R2-1 — important — the dirty-tracking snapshot puts plaintext on ciphertext strings, so `Marshal` (Rails.cache) stores plaintext (CONFIRMED)

- **Where:** `lib/xwing_hpke/active_record.rb:144` (`remember(cipher, snapshot(value))`) and `:166-171` (`remember` sets `@xwing_hpke_snapshot = [aad, plaintext bytes]` on the ciphertext String, and on the caller's value object).
- **Failure (`r2_ar.rb`, `r2_marshal_control.rb`).** AR 8.1 with `ActiveRecord.marshalling_format_version = 7.1` (the default for apps on Rails 7.1+ defaults). That format exists to dump only database values (ciphertext).
  - `Marshal.dump(Patient.find(id))` contains the SSN plaintext, even when the attribute was never read: `attributes_for_database` decrypts and re-encrypts, and the new ciphertext carries the snapshot.
  - `Marshal.dump(created_record)` and `Marshal.dump(record.ssn_before_type_cast)` contain it too.
  - Control: with `remember` stubbed out, both dumps contain no plaintext and `Marshal.load` still round-trips.
  - Consequence: `Rails.cache.fetch(key) { Patient.find(id) }` writes the plaintext of encrypted columns into Redis/Memcached. The same applies to any Marshal-based channel (DRb, Marshal job payloads).
- **Required fix.** Keep snapshots out of the objects:
  - use an identity-keyed `ObjectSpace::WeakMap` (Ruby ≥ 3.2) from the ciphertext object to `[aad, snapshot]`;
  - never set instance variables on caller values or on ciphertexts.
- **Test that must kill it:** for a created record and for a found record (format 7.1 and 6.1), `Marshal.dump(...)` contains neither the plaintext nor its bytes. The `ssn_before_type_cast` dump contains no plaintext either. The R18 decrypt-count tests still pass.

#### R2-2 — important — `update_columns`/`update_column` failures keep the plaintext in `StatementInvalid#binds` (CONFIRMED)

- **Where:** `lib/xwing_hpke/active_record.rb:217-232` wraps only the instance `_create_record`/`_update_record`. AR 8.1 `update_columns` (`persistence.rb:620-646`) builds `write_cast_value` attributes and calls the class-level `_update_record`; `update_column` (`:586`) delegates to it.
- **Rule broken:** Contract 02 "No plaintext in ORM or driver errors". README:129-130 claims every failed INSERT/UPDATE has its binds cleared.
- **Failure (`r2_ar.rb`, "update_columns CHECK"):** `record.update_columns(ssn: "LEAK-4", visits: 500)` against a CHECK constraint → `ActiveRecord::CheckViolation` whose `binds` (3) hold `value_before_type_cast` `["LEAK-4", 500, 3]`. Error reporters that serialize the exception get the SSN.
- **Required fix:** also wrap `update_columns` (which covers `update_column`) in `without_binds`, or prepend class methods for `_update_record`/`_insert_record`.
- **Test that must kill it:** `update_columns(ssn: "LEAK", visits: 500)` and `update_column(:ssn, "LEAK")` against a constraint violation. No `LEAK` may appear in `message`, `sql`, `binds.inspect`, `binds.map(&:value_before_type_cast)` or `cause.message`.

#### R2-3 — important — escape hatches left in the Rack env: `puma.socket` and `rack.early_hints` (CONFIRMED on live Puma 7.2.4)

- **Where:** `lib/xwing_hpke/rack.rb:19` (`HIJACK_ENV_KEYS` = `rack.hijack?`, `rack.hijack`, `rack.upgrade?`, `rack.upgrade`). Puma sets `env["puma.socket"]` (the raw client socket) on every request (`puma/request.rb:69`), and sets `env["rack.early_hints"]` when `early_hints` is on (`:81-91`).
- **Rule broken:** Contract 02 "No escape hatches": raw sockets cannot be written, and interim 1xx responses with headers are suppressed.
- **Failure (`r2_live.rb`, raw socket capture of an encrypted GET):**
  - **`puma.socket`.** An app that writes to `env["puma.socket"]` puts `HTTP/1.1 200 OK … PLAINTEXT ACCOUNT BALANCE` on the wire, ahead of the sealed response.
  - **Early hints.** An app that calls `env["rack.early_hints"]` puts `HTTP/1.1 103 Early Hints\r\nlink: </patients/42/hiv-results.css>; rel=preload` on the wire in plaintext. Rails does this through `request.send_early_hints`, which the asset/preload helpers call when the server offers early hints.
  - `r2_rack.rb` shows the same at the Rack level: the app sees and uses both keys.
- **Required fix.** In `rewrite`, delete `puma.socket` and `rack.early_hints`. Also delete the other servers' raw-socket and out-of-band keys: `unicorn.socket`, Thin's `async.callback`/`async.close`, and `rack.protocol` (see R2-6). These were not installed here, so they are PLAUSIBLE.
- **Test that must kill it:** an encrypted request whose env carries `puma.socket` (a `StringIO`) and `rack.early_hints` (a recording lambda). The app sees neither key, the `StringIO` stays empty and the lambda is never called. Add a Puma test with `early_hints: true` asserting no `103` precedes the sealed response.

#### R2-4 — important — `max_response_bytes` is missing; any response is buffered and sealed whole (CONFIRMED)

- **Where:** `lib/xwing_hpke/rack.rb:61-63` (options) and `:242-254` (`buffer`).
- **Rule broken:** Contract 02 §A options table: `max_response_bytes` defaults to 16 MiB; a larger buffered body gets a plaintext 500 with `REJECTION_BODY`, and is logged.
- **Failure (`r2_rack.rb`):**
  - `max_response_bytes:` → `ArgumentError: unknown keyword`.
  - A 40 MiB streamed body is buffered and sealed: 200, 41,943,108 bytes. Memory use is bounded only by what the app returns.
- **Required fix:**
  - add the option (Integer, default `DEFAULT_MAX_BODY_BYTES`-sized 16 MiB, validated at construction);
  - stop buffering at limit + 1, close the body, refuse with 500 `REJECTION_BODY` and a log line;
  - document it in the README.
- **Test that must kill it:** with a limit of 10, Array, `each`-chunked and callable bodies of 11 bytes each → 500 `invalid encrypted request`, a log line, and the body closed; exactly 10 bytes is sealed. The test must kill a `>=` mutant and a "no limit" mutant.

#### R2-5 — important — encrypt-only keyring: several read paths return the `Unreadable` placeholder instead of raising (CONFIRMED)

- **Where:** `lib/xwing_hpke/active_record.rb:44-55` (`Unreadable`), and `:196-205`, which guard only `_read_attribute`/`read_attribute`.
- **Rules broken:** Contract 02 ORM: "Reads with a keyring that lacks the row's secret key always raise `unknown_key`"; and §A "A decryption failure raises; it never returns placeholder data".
- **Failure (`r2_ar.rb`, `r2_placeholder.rb`):** with a public-key-only ring:
  - `record.attributes["ssn"]`, `attribute_in_database(:ssn)`, `ssn_was`, `changes` and `Patient.select(:ssn).first.attributes` return the placeholder.
  - `record.attributes.to_json` emits `{"ssn":{"ciphertext":"pqe1m:…","error":{…}}}`.
  - `Export.create!(record.attributes.except("id"))` silently stores `"#<XWingHPKE::ActiveRecord::Unreadable:0x…>"` in another table.
  - Silent data corruption in the write-only producer pattern.
- **Required fix:** every public read surface raises the stored `UnknownKeyError`:
  - `attributes`;
  - `attribute_in_database`;
  - `attribute_was` and `*_was`;
  - `attribute_before_last_save`;
  - `changes`/`changed_attributes`;
  - and the placeholder's own `to_s`/`to_str`/`as_json`/`to_json`.

  The internal comparison that lets an update proceed (`Unreadable != new value`) must keep working.
- **Test that must kill it:** each API above raises `UnknownKeyError` with a producer ring. The encrypt-only insert and update tests still pass.

#### R2-6 — minor — upgrade requests reach the app (CONFIRMED; plaintext on Iodine/Agoo PLAUSIBLE)

- **Where:** `lib/xwing_hpke/rack.rb:77-86`, `:114-123`. A 101 is refused only after the app has run (`:203`).
- **Rule broken:** Contract 02 "No escape hatches": upgrades of any kind are refused before the app runs.
- **Failure (`r2_rack.rb`):**
  - An encrypted GET with `Upgrade: websocket`, `Connection: Upgrade` and `rack.protocol: ["websocket"]` runs the app (200).
  - `rack.protocol` stays in the env.
  - A response carrying a `rack.protocol` header is sealed and passed on with that header.
- **Impact:**
  - On Puma there is no plaintext path, because the hijack keys are gone.
  - On Iodine/Agoo, an app can still assign `env["rack.upgrade"]` during the call. The middleware deletes that key only before the call, and the server upgrades from it afterwards. This is PLAUSIBLE; Iodine was not installed.
- **Required fix:** for an encrypted request with any `HTTP_UPGRADE` or `rack.protocol`, refuse before calling the app (500 `REJECTION_BODY`, logged). Delete `rack.protocol`. Refuse a response that carries a `rack.protocol` header. After the call, refuse if the app set `rack.upgrade`.
- **Test that must kill it:** the app is never called for those requests.

#### R2-7 — minor — the client rejects a plaintext 205 (and 1xx) answer (CONFIRMED)

- **Where:** `lib/xwing_hpke/http.rb:167` hard-codes `[204, 304]`, HEAD and ≥ 400 instead of asking `wraps_response`.
- **Rule broken:** Contract 02 "Downgrade protection in clients": plaintext is accepted when `wraps_response(method, status)` is false or the status is ≥ 400.
- **Failure (`r2_live.rb`):** the Ruby client against the Ruby middleware, where the app answers 205. The middleware correctly sends an unwrapped 205 (A11), and the client raises `invalid_format: unencrypted response to an encrypted request`.
- **Required fix:** `unless !HTTP.wraps_response?(method, status) || status >= 400`.
- **Test that must kill it:** a plaintext 205 and 204/304/HEAD are accepted; a plaintext 200 or 302 raises. The existing downgrade mutants must stay killed.

#### R2-8 — minor — `Keyring.new` adds item by item instead of "joined text, in argument order, wrapped last" (CONFIRMED)

- **Where:** `lib/xwing_hpke.rb:113-117`.
- **Rule broken:** Contract 02 "Keyring constructor order".
- **Failure (`r2_core.rb`):** `Keyring.new([wk, sk])` and `Keyring.new([wk, sk.to_text])` raise `UnknownKeyError`, while `Keyring.from_text("#{wk} #{sk_text}")` succeeds.
- **What is fine:**
  - Primary order is right: `Keyring.new([pk2, sk])` makes `pk2` the primary.
  - The constructor is atomic in effect, since a raise discards the ring.
  - No secret text becomes a host string.
- **Required fix:** a native constructor that takes the array and turns key objects into their text inside Rust (`Zeroizing<String>`). It joins them in argument order, calls `Keyring::from_text`, then adds `DataKey` objects last; a non-key item → `TypeError`, with nothing built.
- **Test that must kill it:** `[wk, sk]` works. The primary is the first secret or public key in argument order. A `DataKey` object listed first still loads.

#### R2-9 — minor — replay-store fail-closed gaps (CONFIRMED)

- **Where:** `lib/xwing_hpke/http.rb:67-68`, `:76-84`.
- **Failure (`r2_rack.rb`):**
  - **(a) Non-`StandardError` exceptions escape.** A store that raises `NotImplementedError` (the usual abstract-method idiom; a `ScriptError`, not a `StandardError`) escapes the middleware: no 503, no log line. The app does not run, but the contract asks for 503 plus a log line for any host exception.
  - **(b) Truthiness, not `true`.** The result is tested for truthiness, so a store that returns `0` (for example a raw `SETNX` through `redis-client`) accepts the same request twice (`[200, 200]`).
- **Required fix:**
  - rescue `ScriptError` as well (but not `SignalException`/`SystemExit`/`NoMemoryError`);
  - treat only `true` as fresh and `false` as a replay;
  - any other return value → `replay_store_full` (503, logged).
- **Test that must kill it:** a `NotImplementedError` store → 503 plus a log line; stores returning `0`, `"OK"` or `nil` never let a request through twice.

#### R2-10 — minor — option validation gaps (CONFIRMED)

- **Where:** `lib/xwing_hpke/rack.rb:73`, `:102-105`.
- **Rule broken:** "Options are validated at construction; never fail per request".
- **Failure (`r2_rack.rb`, `r2_core.rb`):**
  - `logger: 5` is accepted, and every rejection then raises `NoMethodError`.
  - `window_seconds: 2**64` is accepted, and every encrypted request then raises `RangeError` from the native call, escaping the middleware.
- **Required fix:**
  - `logger` must respond to `warn`;
  - integer options must be ≤ `2**64 - 1`, or a documented cap.
- **Test that must kill it:** both raise at construction.

#### R2-11 — minor — mutants the suite does not kill (CONFIRMED with `mutate.rb`; each survivor rerun against all 207 tests)

1. **`target-ignore-request-uri`:** `target_of` always rebuilds `SCRIPT_NAME + PATH_INFO + ?query` and never uses `REQUEST_URI` (`rack.rb:144`). Target binding is on the contract's must-kill list.
2. **`body-unbounded-read`:** `rack.input.read` with no length (`rack.rb:131`).
3. **`body-off-by-one`:** `>=` instead of `>` at `max_body_bytes` (`rack.rb:132`).

**Required tests:**
- A request sealed for the raw target `/a%2Fb?x=1`, with `REQUEST_URI` `/a%2Fb?x=1` and `PATH_INFO` `/a/b`, is accepted. A request whose `PATH_INFO` and query match the sealed target but whose `REQUEST_URI` differs is rejected.
- A counting input asserts that at most `max_body_bytes + 1` bytes are requested.
- A body of exactly `max_body_bytes` is accepted.

#### R2-12 — minor — `test_locks.rb` misses three lock-hold mutants that really deadlock (CONFIRMED)

- **Where:** `test/test_locks.rb`. The glue itself is correct; this is a test gap.
- **Failure:** the `lockmut_patch.rb` mutants for `decrypt_text`, `add_secret_key` and `add_public_key` pass all four lock tests. The tests never make those calls fail while another thread contends. Yet each mutant deadlocks in `lock_survivors.rb`, killed by `timeout` after 15 s, while the unmutated build finishes in 3 s.
  - `decrypt_text("pqe1m:garbage")` racing `add_data_key`.
  - A duplicate `add_secret_key`/`add_public_key` racing `encrypt`.
- **Required tests:** add those three scenarios to `test_locks.rb`.

#### Nits

| ID | Where | Issue | Fix |
|---|---|---|---|
| R2-N1 | `rack.rb:265` | A 500 from `rng_failure` while opening a request has the body `invalid encrypted request`. Python and Node send `internal server error`. | Align the three bindings (or fix the body in Contract 02). |
| R2-N2 | `scripts/stage_gem.rb:76` | The glob `xwing-hpke-*.crate` also matches `xwing-hpke-cli-0.1.0.crate`, which is present in `target/package` now. `max_by mtime` vendors whichever is newest, so a concurrent `cargo package` of the CLI would vendor the wrong crate; the gate would then fail. | Use the exact `xwing-hpke-#{version}.crate` from `cargo metadata`. |
| R2-N3 | `scripts/stage_gem.rb:85-108` | The generated manifest has no `[profile.release]`, so the gem builds without the workspace's `lto = "thin"` and `codegen-units = 1`. | Copy the root release profile into the generated manifest. |
| R2-N4 | `active_record.rb:91-93` | `cast` keeps the caller's String (ActiveModel's String type copies it). With `s = "abc"; r.ssn = s; s << "def"; r.save!`, the record saves `abcdef`. | `dup` unfrozen Strings in `cast`. |
| R2-N5 | `README.md:129-130`, `:59-71` | "binds cleared" is false until R2-2 is fixed. The Rack section must document `max_response_bytes` and the upgrade, early-hints and `puma.socket` handling once R2-3, R2-4 and R2-6 land. | Update with the fixes. |

### Release verdict (round 2)

**Not releasable yet.** Every round-1 blocker (R1–R9, S1–S3) is fixed and checked by mutation. New blockers:
- R2-1, R2-2, R2-3, R2-4 and R2-5 (important). R2-1 and R2-2 put plaintext of encrypted columns outside the database. R2-3 sends plaintext on the wire. R2-4 leaves server memory unbounded. R2-5 returns, and can persist, placeholder data.
- R2-6, R2-7 and R2-8. They are minor in impact, but each breaks a normative Contract 02 rule added after the Node re-review. They block, as S1–S3 did in round 1.
- R2-11 item 1. Target binding is on the contract's must-kill list, and its `REQUEST_URI` mutant survives.

Not blocking, but fix in the same pass: R2-9, R2-10, R2-11 items 2–3, R2-12, and the nits. RN2 (GVL) is accepted as won't-fix, and RN8 (Host not bound) as documented.

Things that already comply with the new rules:
- **Header views.** Rack has one view, the `HTTP_*` env keys, and all of them are cleaned.
- **Hijack.** It is suppressed.
- **101.** It is refused.
- **Exempt paths.** They fail closed on every A9 case tried.

## Re-review (round 3)

Scope: the round-3 fixes for R2-1…R2-12 and R2-N1…N5, plus the Contract 02 §A rules added since round 2: "Keyring constructor order" to the end, the "guard the real objects" boundary, strict store results, reply bodies, no hidden plaintext copies, the release profile, and "Text that is not valid UTF-8". Also Contract 01 A10/A13 (`If-*` and `pqe-request` in `STRIPPED_REQUEST_HEADERS`, `is_stripped_request_header`). The experiments are in the reviewer's scratch directory; script names are given as evidence.

### Gates (run by the reviewer)

| Gate | Result |
|---|---|
| Full suite (repo) | 241 runs, 1974 assertions, 0 failures; lines 100% (555/555), branches 100% (184/184) |
| rubocop | 22 files, no offenses |
| clippy `-D warnings` (scratch target) | clean |
| Glue coverage (instrumented build of the staged crate, suite run in a scratch copy) | `lib.rs` 557/557 lines, 111/111 functions, 92.43% regions; matches the fixer's numbers |
| `gem_gate.sh` (scratch `GEM_GATE_TARGET`/`TMPDIR`) | OK |
| Vendored core vs an independent `cargo package -p xwing-hpke` | byte-identical; staged `src/lib.rs` identical to `ext/` |
| Staged manifest | carries `[profile.release]` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`), the same as the workspace |
| Ruby mutants, round 3 (`mutate3.rb`: 75 new mutants on store results, client downgrade, every escape key, upgrade refusal, header stripping, response bound, reply bodies, `Writes`, every `GUARDED` reader, cast/copy, snapshot lookup, `Unreadable`) | 74 killed. 1 survivor, `escape-protocol`, is equivalent: `rack.protocol` is refused before `rewrite` runs. |
| Round-2 mutant list rerun on round-3 code (`mutate_r2on3.rb`) | every applicable mutant killed, including the three R2-11 survivors |
| Lock-hold mutants (`lockmut_patch.rb` on the round-3 glue, one debug build) | all 9 killed by `test_locks.rb` (`decrypt_text`, `add_secret_key`, `add_public_key`, `decrypt`, `open`, `open_request`, `add_data_key`, `add_wrapped_data_key`, `add_text`); baseline passes in 13 s. `deadlock.rb`: 10 s run, no deadlock. |

### Status of the round-2 IDs

| ID | Status | Evidence |
|---|---|---|
| R2-1 | **Fixed** | `r2_ar.rb`, `r2_marshal_control.rb`: `Marshal` of created and loaded records (7.1 format) has no plaintext. The 6.1 format dumps only the ORM's own read or assigned values, which the README states. See R3-5 for the replacement table. |
| R2-2 | **Fixed** | `r2_ar.rb`: `create!`, `update!`, `update_columns`, `update_column`, `update_attribute`, `save(validate: false)`, `Model.update`, `find_or_create_by` all fail with `binds=0`. `increment!` keeps 2 binds, which are counters only. Mutants `writes-*` are killed. |
| R2-3 | **Fixed** | `r2_live.rb` (Puma): `puma.socket` is gone, so the app's raw write fails and no plaintext reaches the wire. `/hints` sends no `103`. |
| R2-4 | **Fixed for same-thread bodies** | `r3_rack.rb`: Array, Enumerator, `each` object, streaming callable (100 bytes passes, 101 is refused), `BodyProxy`, `Rack::Files` iterator and `Enumerator#next` bodies give a plaintext 500 with a log line, and the body is closed. Bodies written from another thread or fiber are not bounded: **R3-4**. |
| R2-5 | **Fixed** | `r2_ar.rb`, `r3_ar.rb`, `r3_readers.rb`: every public reader raises `UnknownKeyError`, and no placeholder escapes. Details are under "Answers" below. |
| R2-6 | **Fixed** | `r3_rack.rb`, `r3_live.rb`: `Upgrade` (even empty) and `rack.protocol` are refused with 500 before the app runs. An app-set `rack.upgrade` or a `rack.protocol` response header is refused. |
| R2-7 | **Fixed** | `r2_live.rb`: the client accepts a plaintext 204 and 205. |
| R2-8 | **Fixed (order)** | `r2_core.rb`: `[wk, sk]`, `[sk, wk]`, `[wk, sk.to_text]` and primary order equal `from_text` of the joined text. A DataKey is added last. A non-key item raises `TypeError` with nothing built. The new native constructor is memory-unsafe: **R3-3**. |
| R2-9 | **Fixed** | `r3_rack.rb`: `NotImplementedError` gives 503 plus a log line. Results `0`, `1`, `nil`, `"OK"`, `:ok` and `[]` give 503 plus a log line. `true` gives 200 and `false` gives 400 (replay). |
| R2-10 | **Fixed** | `logger: 5` raises `TypeError`, and `window_seconds: 2**64` raises `invalid_argument`, both at construction. |
| R2-11 | **Fixed** | `target-ignore-request-uri`, `body-unbounded-read` and `body-off-by-one` are killed. |
| R2-12 | **Fixed** | The three missed lock-hold mutants are killed (see the gates). |
| R2-N1 | **Resolved by the contract** | The reply-bodies rule makes a 500 carry `REJECTION_BODY`, which Ruby already sends. |
| R2-N2 | **Fixed, new defect in its test** | `stage_gem.rb:80` uses the exact crate name. The new test deletes a real artifact: **R3-6**. |
| R2-N3 | **Fixed** | See the gates. |
| R2-N4 | **Fixed** | `r3_ar.rb`: the caller's String is mutated after assignment and `abc` is still stored; `r.ssn.equal?(s)` is false. |
| R2-N5 | **Mostly fixed** | Two stale or missing README statements remain: **R3-7**. |

### Answers to the coordinator's questions

- **WeakMap snapshot: stale or wrong plaintext after GC reuse or identity changes?** No.
  - The table never returns plaintext to the application; it only feeds `changed_in_place?`.
  - On Ruby 4.0, `ObjectSpace::WeakMap` is keyed by identity, and an entry dies with its key during GC, so a recycled slot cannot hit an old entry. `GC.compact` updates the keys.
  - The lookup by value object (`recalled(new_value)`) can only produce a false "changed", which costs an extra write. It cannot miss a change:
    - an assignment is decided by `changed_from_assignment?`, which decrypts the original;
    - after a save, ActiveModel reads a fresh value object.
  - Evidence from `r3_fuzz.rb`: 6 seeds × 3000 random operations, about 6000 checks of "after `save!`, the DB equals the record and the record is clean", with 0 mismatches. The operations were:
    - assign, then mutate the caller's String;
    - in-place `<<`, `replace`, JSON insert and delete, binary append;
    - JSON Hash aliased across records;
    - `update_column`, reload;
    - `GC.start` (minor and major), `GC.compact`.
  - Under `GC.stress`, 49 checks gave 0 mismatches.
  - The earlier mismatches in `r3_ar.rb` were a harness error: the stale copy left by a reload.
  - But the WeakMap's *values* are weak too, so every GC drops every snapshot. See R3-5.
- **Class-level `_insert_record`/`_update_record` bind scrubbing.** It covers every write path tried (see R2-2), and `upsert`/`insert` raise `invalid_argument` before any SQL. Driver messages carry only ciphertext, because plaintext never reaches the driver.
- **`BasicObject` `Unreadable` guard.**
  - Raise `UnknownKeyError`:
    - `serializable_hash`, `as_json`, `to_json`, `slice`, `values_at`;
    - `pluck` (through the query variant), `ssn?`, `read_attribute_for_validation`, `becomes(Other).ssn`;
    - `attributes_in_database`, `changes`, `changes_to_save`, `changed_attributes`, `ssn_change`, `ssn_was`, `ssn_in_database`, `ssn_change_to_be_saved`;
    - after save: `ssn_previous_change`, `ssn_previously_was`, `ssn_before_last_save`, `saved_change_to_ssn`, `saved_changes`, `previous_changes`.
  - Return ciphertext: `read_attribute_before_type_cast`, `attributes_before_type_cast`, `ssn_before_type_cast` and `ssn_for_database`. They return the raw database value, the same as with a full keyring. This is acceptable.
  - Return `[FILTERED]`: `inspect` and `attribute_for_inspect`.
  - `ssn_changed?`, `ssn_previously_changed?(from:)` and `as_json(only: :name)` return booleans or unrelated values.
  - No public reader yields the placeholder.
- **`record.dup` raising `UnknownKeyError` with an encrypt-only keyring: acceptable.**
  - Cause: `ActiveModel::Dirty#initialize_dup` re-assigns every attribute from its value (`with_value_from_user(fetch_value)`). So `dup` reads the plaintext and raises at `dup` time, even for an attribute never read.
  - It fails closed, `clone` still works, and the contract says reads with a keyring that lacks the key raise.
  - The README should say so: R3-N3.
- **Env-key deletions.**
  - All ten `ESCAPE_ENV_KEYS` are removed, and each has a killing test apart from the equivalent `rack.protocol`.
  - `HTTP_TRANSFER_ENCODING` is removed.
  - Odd spellings (`HTTP_X-HTTP-METHOD-OVERRIDE`, `HTTP_x_http_method`, `HTTP_If_Modified_Since`, `HTTP_IF-NONE-MATCH`) are removed through `native_is_stripped_request_header`.
- **Native constructor order, strict store results, assignment-time copying.** Compliant (see the table above). For the constructor's safety, see R3-3.

### New rules

- **Conditional-header oracle (`r3_oracle.rb`).** The app is `Rack::ConditionalGet` + `Rack::ETag` inside the middleware.
  - Control without the middleware: the correct `If-None-Match` and `If-Modified-Since` give 304.
  - With the middleware, every encrypted GET/HEAD gives a sealed 200 for all of these:
    - `If-None-Match` set to the correct ETag, to `*`, or to a list that contains it;
    - `If-Modified-Since` equal to `Last-Modified`.
  - The ETag and `Last-Modified` never reach the wire, and the app never saw an `If-*` or `Range` key.
  - **Closed.**
- **Underscore spellings (`r3_live.rb`, Puma).**
  - Headers sent: `X_HTTP_METHOD_OVERRIDE`, `X_Method_Override`, `X_HTTP_Method`, `If_None_Match`, `If_Modified_Since`, `If_Match`, `Accept_Encoding`, `X_Original_URL`, `X_Rewrite_URL`, `If_Range`, `Range`, `PQE_Request`, and dash and underscore versions together.
  - The app saw only `HTTP_HOST` and `HTTP_CONNECTION`.
  - **Closed.**
- **Reply bodies (`r3_rack.rb`).**
  - Results:
    - plaintext request → 400 `invalid encrypted request`;
    - garbage envelope → 400 `invalid encrypted request`;
    - oversize body → 413 `invalid encrypted request`;
    - well-known POST → 405 `invalid encrypted request`;
    - refused seal → 500 `invalid encrypted request`;
    - store failure → 503 `service unavailable`.
  - Every one is `text/plain` with `Cache-Control: no-store`.
  - Mutants on the body, `no-store` and status are killed.
  - **Closed.**
- **Text that is not valid UTF-8.** Not compliant: R3-1 and R3-2.
  - `seal_text` with an invalid-UTF-8 plaintext round-trips the bytes. That is correct, because the plaintext is bytes.
  - `encrypt_text`/`decrypt_text` plaintexts and text columns keep their raw bytes. Also correct.

### New findings

#### R3-1 — important — JSON helpers and JSON columns put the plaintext into exception details, and raise the wrong error (CONFIRMED)

- **Where:**
  - `lib/xwing_hpke.rb:194-201` (`encrypt_json`, `decrypt_json`);
  - `lib/xwing_hpke/active_record.rb:166` (`encrypt`), `:177-183` (`parse`), `:186-188` (`snapshot`).
- **Rule broken:** "Text that is not valid UTF-8 … raises `invalid_argument` … The input never appears in the message, args, repr or any serialized form of the error". Also "Encodings (Ruby): … the bytes never appear in error messages".
- **Failure (`r3_utf8.rb`, json 3.2.0):**
  - **Write side.**
    - `encrypt_json({"k" => "SECRET\xFF..."})`, `Patient.create!(history: {...})` and `history = "…"` raise `JSON::GeneratorError`, not `XWingHPKE::InvalidArgumentError`.
    - The error keeps the whole plaintext in `#invalid_object`.
    - `detailed_message` and `full_message` print it (`Invalid object: "SECRET\xFF"`), and `Marshal.dump(error)` contains it.
    - `full_message` and `detailed_message` are what Ruby prints for an uncaught exception, and what error reporters commonly record. So a field of sensitive data reaches logs instead of being encrypted.
    - A BINARY-tagged string with high bytes gives the message `"\xFF" from ASCII-8BIT to UTF-8`, which echoes an input byte.
  - **Read side.**
    - `decrypt_json` and a JSON column holding non-JSON plaintext raise `JSON::ParserError`, whose **message** quotes the decrypted plaintext (`unexpected character: 'SECRET' at line 1 column 1`).
    - A JSON column holding non-UTF-8 JSON raises `JSON::GeneratorError` from `snapshot`, carrying the decrypted string.
    - `decrypt_json` of non-UTF-8 JSON *returns* an invalid UTF-8 String silently, where the rule requires `invalid_argument`.
- **Required fix:** route all four paths (the two helpers, the column `encrypt`/`snapshot`, and `parse`) through one pair of helpers:
  - **To JSON text:** rescue `JSON::GeneratorError` and `EncodingError`, then `raise build_error("invalid_argument", "invalid_argument: value is not valid UTF-8 JSON"), cause: nil`.
  - **From plaintext:** check `valid_encoding?` after `force_encoding(UTF_8)` and raise `invalid_argument` if it fails. Turn `JSON::ParserError` into an error with a fixed message and `cause: nil`.
  - `cause: nil` matters: without it the original error rides along as `#cause` and is printed by `full_message`.
- **Test that must kill it:**
  - For each path, the raised class and code are checked.
  - A marker in the input never appears in any of these: `message`, `inspect`, `detailed_message`, `full_message`, `Marshal.dump(e)`, and the same for `e.cause` when present.

#### R3-2 — minor (normative) — invalid UTF-8 in key, keyring and armor text raises `invalid_format`, not `invalid_argument` (CONFIRMED)

- **Where:** `ext/xwing_hpke/src/lib.rs:49-55` (`text()` maps every UTF-8 failure to `ErrorCode::InvalidFormat`).
- **Failure (`r3_utf8.rb`):** these raise `InvalidFormatError invalid_format`:
  - `Keyring.new(["\xff…"])`, `Keyring.from_text`, `Keyring#add_text`;
  - `SecretKey.from_text`, `PublicKey.from_text`;
  - `decrypt_text` and `SecretKey#open_text` with invalid-UTF-8 armor.
- **What is compliant:** the input is not echoed and nothing is replaced. Python already raises `InvalidArgumentError` for these cases (`bindings/python/src/convert.rs:20-33`), so the bindings diverge.
- **Required fix:** use `invalid_argument` where the contract lists text (key text, keyring text, armor). Keep `invalid_format`, and its 400, for wire input such as the `PQE-Request` header and the request target: a non-UTF-8 header from a client must not become a 500.
- **Test:** each listed API raises `InvalidArgumentError`, and `decode_header` with invalid bytes still maps to 400.

#### R3-3 — minor (memory safety) — `Keyring.new` keeps item `VALUE`s in a heap `Vec` while Ruby code runs (CONFIRMED crash)

- **Where:** `ext/xwing_hpke/src/lib.rs:266-290` (`from_items`).
  - `unsafe { items.as_slice() }.to_vec()` copies the `VALUE`s into a Rust heap buffer, which GC neither marks nor updates.
  - For an item that is not a key, `RString::try_convert` calls `to_str`, which is Ruby code. That code can run GC and compaction, or mutate the array.
  - The `SAFETY` comment covers only the borrow of the slice, not this later use.
- **Failure:**
  - `r3_items_compact.rb verify`: a `to_str` that only allocates and triggers a compacting GC (`GC.verify_compaction_references`) crashes Ruby with `[BUG] Segmentation fault` in `native_from_items`. The control without a `to_str` item passes 100/100.
  - `r3_items_gc.rb clear`: a `to_str` that clears the array and runs `GC.start` makes the remaining items read freed slots. Every ring comes out wrong (0/200).
- **Impact:** low likelihood, since it needs a `to_str` key wrapper plus a compacting GC during the call. But it is undefined behaviour in the native glue.
- **Required fix:**
  - Index the array live (`items.entry(i)` in the loop, or magnus's `RArray` iterator, as `encode_aad` and `is_exempt_path` already do).
  - Or accept only real Strings with `RString::from_value`, so that no Ruby code runs. That also stops a `to_str` exception from being swallowed into a `TypeError`.
- **Test:** the `to_str` + `GC.verify_compaction_references` item above must not crash and must give the same ring as the plain String.

#### R3-4 — minor (normative) — `max_response_bytes` is bypassed when the body is written from another thread or fiber (CONFIRMED)

- **Where:** `lib/xwing_hpke/rack.rb:36-39` (`StreamBuffer#write` uses `throw`) and `:277-286` (`buffer` uses `catch`).
- **Rule broken:** a response over `max_response_bytes` becomes a plaintext 500 with a log line.
- **Failure (`r3_rack.rb`, `r3_throw.rb`, limit 100):** `throw` cannot cross a thread or fiber boundary. A streaming body that writes inside `Thread.new { … }.join` or `Fiber.new { … }.resume`, the usual shape with Async/Falcon tasks, gets `UncaughtThrowError`, which is a `StandardError`. Then:
  - **Not rescued:** it escapes the middleware. The server's own 500 goes out, with no log line and no `no-store`.
  - **Rescued by the app** (a generic `rescue => e` around writes): the write is dropped, but the buffer keeps everything already appended and accepts later writes.
    - With a per-chunk rescue, a 3000-byte response is sealed and sent, with no log line.
    - With one rescue around the loop, 120 bytes are sent.
- **Required fix:**
  - Check the size *before* appending.
  - On overflow, set a flag, clear the buffer and raise a private exception class instead of `throw`. Exceptions cross `Thread#join` and `Fiber#resume`.
  - Ignore every later write.
  - In `buffer`, rescue that class and refuse whenever the flag is set, even if the app swallowed the exception.
- **Test:** thread, fiber and per-chunk-rescue writers each give a plaintext 500 with a log line, and the buffer never holds more than the limit.

#### R3-5 — minor (normative) — the dirty-tracking table is a second plaintext copy, and its weak values defeat its purpose (CONFIRMED)

- **Where:**
  - `lib/xwing_hpke/active_record.rb:42`, `:186-201` (`SNAPSHOTS`, `snapshot`, `remember`, `recalled`);
  - `README.md:157-159`.
- **Rule broken:** "A binding keeps no plaintext copy beyond the ORM's own attribute values."
  - `snapshot` stores `value.b`, a full copy of the plaintext bytes, or the JSON text.
  - The weak table no longer leaks into `Marshal`. That was R2-1, now fixed. But it is still a plaintext copy beyond the attribute values.
- **Second defect (`r3_ar.rb`):** `ObjectSpace::WeakMap` holds its *values* weakly as well, and the `[aad, snapshot]` array is referenced only by the map. So every GC, minor or major, drops every snapshot.
  - After a read and one `GC.start`, the snapshot is gone even though the value is still referenced.
  - Reading three encrypted columns, then GC, then `save!` costs 15 decrypts, against 3 without GC. The fallback in `changed_in_place?` decrypts again on each of the five dirty queries per save, and never re-remembers.
  - So README's "a value is decrypted at most once per read" is false in any app that allocates.
- **Required fix (removes both problems):**
  - Store a keyed digest (HMAC-SHA256 under a random per-process key) of the canonical form, not the plaintext.
  - Key it only by the ciphertext String. Ciphertexts are unique, so `ObjectSpace::WeakKeyMap` (strong values, keys compared by content) works. Remember it in `deserialize` under the raw ciphertext and in `encrypt` under the new one.
  - Drop the lookup by value object.
  - Update the README sentence.
- **Test:** keep the decrypt-count test, and add a `GC.start` between the read and the save. Assert that no String in the table equals the plaintext, for example by checking the class and length of what `remember` stores.

#### R3-6 — minor — `test_stage_gem.rb` deletes a real artifact in the shared target directory (CONFIRMED)

- **Where:** `test/test_stage_gem.rb:39-54`.
- **Failure:** the test writes a decoy `xwing-hpke-cli-<version>.crate` into `<target>/package/`, which is the repo's shared target directory. In `ensure` it does `rm_f`, whether or not a real file was there. It also runs `cargo package` from the unit suite.
  - Reproduced with `CARGO_TARGET_DIR` set to a scratch directory that held a real file: the file is gone after the test.
  - In the repo, `target/package/xwing-hpke-cli-0.1.0.crate` (present in round 2) is now missing; only the unpacked directory is left.
- **Required fix:** run the test against a temporary target directory (`CARGO_TARGET_DIR` set per test) or a stubbed `cargo`. Or move the decoy check into `gem_gate.sh`. Never delete a path the test did not create.

#### R3-7 — minor — README: the protection boundary is not stated, and the stack table is stale (CONFIRMED)

- **Where:** `README.md:85-90` and `:99`.
- **Failure:**
  - Contract 02 requires "The README states this boundary" (public framework APIs, and the env objects they hand out, are guarded; code that reaches into server internals is not). The "No escape hatches" paragraph does not say it.
  - Line 99 still says "A client's `If-None-Match` is authenticated, so a 304 works." That is false now: `If-*` headers are stripped, and a 304 never happens. The reason given is also wrong, because outer headers are not authenticated.
- **Required fix:** add the boundary sentence. Rewrite the `Rack::ETag`/`Rack::ConditionalGet` row: conditional headers are stripped from encrypted requests, so these layers never answer 304/412 to one; a 304 would confirm a guessed ETag.

#### Nits

| ID | Where | Issue | Fix |
|---|---|---|---|
| R3-N1 | `lib.rs:266-283` | `joined` (a `Zeroizing<String>`) grows by `push_str`. Each reallocation frees a buffer that still holds secret key text, unzeroized. | Compute the total length first and use `Zeroizing::new(String::with_capacity(n))`. |
| R3-N2 | `active_record.rb:252-254` | `define_method` in the prepended `Record` makes private ActiveModel readers public. `Patient.public_method_defined?(:attribute_change)` is true; for a plain model it is false. | Re-apply the original visibility (`private` for names that were private). |
| R3-N3 | `README.md:153-155` | The encrypt-only list does not mention that `dup` (and anything that copies values) raises `UnknownKeyError`. | Add one sentence. |
| R3-N4 | `rack.rb:17-18` | `rack.protocol` in `ESCAPE_ENV_KEYS` is unreachable (refused earlier by `upgrade?`), so its mutant is equivalent. | Optional: keep it as defence in depth and say so in a comment. |

Judgement, not a finding: a replay store raising `NoMemoryError`, `Interrupt` or `SystemStackError` propagates and does not become a 503. Rescuing `Exception` would swallow signals, so the current `StandardError, ScriptError` set is right.

### Release verdict (round 3)

**Not releasable yet.** Every round-2 blocker is fixed and checked by mutation, the new header and conditional-request rules hold, and the gates are green. Remaining blockers:
- **R3-1 (important).** Plaintext reaches exception details (`detailed_message`, `full_message`, `Marshal`) and error messages through the JSON helpers and JSON columns.
- **R3-2, R3-4 and R3-5 (minor, normative).** Each breaks a Contract 02 rule: the error code for invalid UTF-8, the response bound, and no hidden plaintext copies. They block, as R2-6..R2-8 did.
- **R3-3 (minor, memory safety).** Undefined behaviour in the native glue. The fix is a few lines.

Fix in the same pass, not blocking on their own: R3-6, R3-7 and the nits.

## Verification (round 4)

Scope: the R3 fixes only. Scratch copies used for mutation and coverage were deleted afterwards.

### Gates

| Gate | Result |
|---|---|
| Full suite (repo) | 260 runs, 2900 assertions, 0 failures; lines 100% (596/596), branches 100% (195/195) |
| rubocop, clippy `-D warnings` | clean (25 files) |
| Glue coverage (instrumented staged crate) | `lib.rs` 570/570 lines, 114/114 functions, 92.79% regions |
| `gem_gate.sh` | OK. Vendored core is byte-identical to an independent `cargo package`; staged `lib.rs` is identical; `[profile.release]` is present. |
| Ruby mutants | Round-3 list rerun, plus 27 new mutants on `JSONText`, the digest table and `StreamBuffer`: 89 killed. 3 survive (`j-depth-loose`, `j-symbol-any`, `j-encodingerror-unrescued`), all equivalent under json 3.2, which itself refuses depth > 100, binary non-ASCII and dummy encodings. 10 round-3 mutants target removed code. |
| Glue mutants (one env-switched debug build) | 4/4 killed: `text()` back to `invalid_format`, `wire_text()` to `invalid_argument`, `to_str` accepted again, parts reversed |

### Status of the R3 IDs

| ID | Status | Evidence |
|---|---|---|
| R3-1 | **Fixed** | `r3_utf8.rb`, `r4_json.rb`. Every write-side refusal raises `InvalidArgumentError`, every read-side refusal raises `InvalidFormatError`. All have `cause` nil, and the marker never appears in `message`, `inspect`, `detailed_message`, `full_message` or `Marshal`. |
| R3-2 | **Fixed** | Key, keyring and armor text raise `invalid_argument`; wire text still raises `invalid_format`. Message wording: R4-N1. |
| R3-3 | **Fixed** | Neither `to_str` nor `inspect` is called (a raising one is never reached), and a `String` subclass is accepted. 20 `GC.compact` loops and `GC.stress` with `verify_compaction_references` pass. The buffer is reserved at its final size. |
| R3-4 | **Fixed** | `r3_throw.rb`, `r3_rack.rb`: thread, fiber and per-chunk-rescue writers, and every other body shape, give a plaintext 500 with a log line. |
| R3-5 | **Fixed** | The table holds a 32-byte binary digest, not the plaintext. It survives `GC.start`, and read + GC + `save!` costs 3 decrypts (the reads only). New edge case: R4-2. |
| R3-6 | **Fixed** | The test uses a private `CARGO_TARGET_DIR` and asserts the decoy is left alone. |
| R3-7, R3-N1..N4 | **Fixed** | README boundary, conditional-header row, `dup` and digest sentences are in place. `attribute_change` is private again. `rack.protocol` has left the list, with a comment. |

### Answers

- **WeakKeyMap keyed by ciphertext content: correct.**
  - Shared entries are safe. Equal ciphertext content means the same plaintext under the same AAD, so one digest describes every row holding it, and each record compares its own value against it. In `r4_digest.rb`, two rows were given the same ciphertext and both edited in place; both edits were saved.
  - Lifetime is right. The entry lives while a live String with that content is a key, and re-inserting an equal key re-keys it: after the first key object dies, the entry is still found through the later one. It survives GC and holds nothing beyond a digest.
  - A change is missed in one case only: R4-2. Otherwise a missing entry falls back to a full decrypt and compare, `Unreadable` returns false (it cannot hold a change), and `UnknownKeyError` returns true.
  - `r4_fuzz2.rb` ran with two live instances per row, ciphertexts copied between rows behind their backs, reloads, `GC.start` and `GC.compact`. The oracle: after X saves, every attribute X changed must be in the DB. Result: 5 seeds, 2067 saves, 0 lost updates; under `GC.stress`, 20 saves, 0.
- **The old fuzz block in `r3_ar.rb` is wrong, not the code.**
  - It gives identical mismatches (28; first at steps 92, 149, 152 and 158) on the round-3 code, a plaintext WeakMap, and on the round-4 code, an HMAC WeakKeyMap.
  - Fixing only the harness gives 0 on the encrypted model (`r4_fuzzblock.rb`). The two harness errors:
    - a reload replaces `recs[i]`, but the stale local `rec` is then saved, and the expectation keeps changes the reload discarded (26 of the 28);
    - a Hash aliased across records is mutated through the other record (2 of the 28).
  - `update_column` is not involved; it does set the in-memory value.
  - A plain-ActiveRecord control with the fixed harness gives 0 once the after-assignment mutation of the caller's String is removed. With that mutation, plain AR stores the caller's later change because it casts lazily; the binding copies at assignment (R2-N4).
  - The corrected `r3_fuzz.rb`: 6 seeds, 5971 checks, 0 mismatches.
- **JSONText (`r4_json.rb`).**
  - Refused on write (`invalid_argument`, no echo): NaN and ±Infinity, array and hash cycles, depth 101, invalid UTF-8 in values, keys or top level, binary high-byte values, keys and symbol keys (also binary valid-UTF-8 bytes, which is defensible: they are bytes), and invalid strings nested deep. Colliding keys (`{a: 1, "a" => 2}`) are refused too, so Ruby never stores what it cannot read back.
  - Accepted and round-tripped: frozen strings, symbol keys and values, non-BMP text (`😀𝄞`), Latin-1 and UTF-16LE strings (written as UTF-8 JSON), ASCII-only binary, integer keys, `2**70`, `1e20`/`1e-5`/`-0.0`, scalars, top-level string and null, control characters, U+2028, depth 100, empty containers.
  - Refused on read (`invalid_format`, no echo): non-UTF-8, non-JSON, a lone `\ud800` escape, a `NaN` token, a BOM, a trailing comma. An escaped surrogate pair is accepted.
  - Not byte-identical across bindings: Ruby writes `1.0e+20`, Python `1e+20`, Node `100000000000000000000`. The contract does not require byte identity, and nothing depends on it.
  - Python and Node decode every item of Ruby's corpus (16/16 each). The reverse direction fails: R4-1.
- **`overflowed?` has to be public.** The middleware calls it on a different object. It is a read-only boolean about the app's own response buffer and cannot be reset. No finding.

### New findings

#### R4-1 — minor (normative) — Ruby cannot decode JSON that Python and Node encrypt (CONFIRMED)

- **Where:** `lib/xwing_hpke/json_text.rb:13` and `:31`. `JSON.parse(text)` uses json's defaults (`max_nesting` 100 and, in json ≥ 3.0, no duplicate keys); `MAX_DEPTH = 100` also applies on read.
- **Rule broken:** Contract 02 "Every binding must be able to decode what any other binding encrypts".
- **Failure (`r4/interop.py`, `r4/interop.cjs`, `r4/interop_rb.rb`):**
  - Python and Node encrypt values nested 101, 128 and 200 deep, and decode their own and each other's. Ruby's `decrypt_json` raises `invalid_format` for all of them.
  - Python's `{1: "a", "1": "b"}` is written as `{"1":"a","1":"b"}`. Python and Node decode it; Ruby refuses it.
  - Through ActiveRecord, such a JSON column written by another binding's adapter cannot be read.
- **Required fix:**
  - Ruby: parse with `max_nesting: false, allow_duplicate_key: true` (last key wins, as in Python and Node). Replace the read-side `MAX_DEPTH` with a bound that is at least what the other writers produce.
  - Better: pin one JSON depth limit in Contract 02, which every writer enforces and every reader accepts, and require writers to refuse keys that collide once stringified. That rule falls on Python.
- **Test:** `decrypt_json` of depth-200 and duplicate-key plaintexts made with `encrypt_text`.

#### R4-2 — minor — the digest does not include the column mode, so a text model and a JSON model on one column can lose an update (CONFIRMED)

- **Where:** `lib/xwing_hpke/active_record.rb:192-196`. The HMAC covers the AAD and either the raw bytes (text and binary modes) or canonical JSON (JSON mode). The mode is not in the input, and both models use the same AAD, `[table, column]`.
- **Failure (`r4_digest.rb`):** two model classes map one column, one with `pq_encrypts :body`, the other with `type: :json`.
  - The row holds `{"a": 1}`. Both models read it, so the shared entry ends up holding the JSON digest of `{"a":1}`.
  - The text model replaces its value in place with `{"a":1}` and saves. The change is not written, and the record reports clean.
- **Likelihood:** low; it needs two modes on one column, for example during a text→JSON migration or an STI subclass that redeclares the column. But it is silent data loss.
- **Required fix:** feed the mode, length-prefixed, into the HMAC.
- **Test:** the scenario above.

#### Nits

| ID | Where | Issue | Fix |
|---|---|---|---|
| R4-N1 | `lib.rs:49-55` | The UTF-8 refusal message is the generic `invalid_argument: invalid argument`. The contract asks the message to name the problem; Python says `text is not valid UTF-8`. | Use that message. |
| R4-N2 | `json_text.rb:28-36` | `decrypt_json` returns `Infinity` for `[1e400]`, which only a foreign writer can produce. A JSON column holding it then fails on read with `invalid_argument` (raised by the digest's re-encode), a misleading code. | Refuse non-finite numbers in `load` (`invalid_format`). |
| R4-N3 | test matrix | The minimum is now Ruby 3.3, whose default json (2.7) behaves differently: duplicate keys allowed, binary UTF-8 strings accepted. The suite only runs on Ruby 4.0 with json 3.2. The `clean?` guards cover the generator side. | Run the suite once on Ruby 3.3, or pin `json >= 3` in the gemspec. |

### Release verdict (round 4)

**Not releasable yet; one item blocks.** All R3 findings are fixed and verified by tests, mutants and gates. The blocker is R4-1, a normative interop break: Ruby must decode what Python and Node encrypt. The Ruby side is two parser options plus the read-side depth bound; a shared depth limit needs a contract decision. Fix R4-2 and the nits in the same pass; they do not block on their own. Once R4-1 is fixed and its test is in, nothing else blocks release.

## Final check (round 4)

A targeted check of the fixes for R4-1, R4-2 and the nits. New scratch scripts: `r5_stack.rb`, `r5_fiberdepth.rb`, `r5_iter.rb`, `r5_interop_fiber.rb`, `r5_json218.rb`.

| Item | Result |
|---|---|
| R4-1 | **Fixed on the main thread and in threads.** Ruby decodes the Python and Node values at depths 101, 128 and 200, and the duplicate-key document: 14/14 (`r4/interop_rb.rb`). `r4_json.rb`: depth 101 is written; duplicate keys read as last-wins; `1e400` and `NaN` read as `invalid_format`. No echo, and `cause` is nil. **Not met inside a Fiber; see R4-3.** |
| R4-2 | **Fixed.** In the two-mode scenario the DB now holds `{"a":1}`. Lost-update fuzz (`r4_fuzz2.rb`, seeds 1–2): 0 lost updates in 837 saves. |
| Nits | R4-N1 fixed (`fail_with` gives a specific message). R4-N2 fixed (`1e400` gives `invalid_format`). R4-N3: I did not rerun json 2.7.2 (not installed here). |
| Suite | 265 runs, 3065 assertions, 0 failures; lines 100% (602/602), branches 100% (195/195). |

#### R4-3 — minor, blocks (normative) — inside a Fiber, the depth profile is not met, and the overflow is reported as `invalid_format`

- **Where:** `lib/xwing_hpke/json_text.rb:54-72`. `clean?` and `members_clean?` recurse once per level. The overflow is turned into a refusal at `:29` and `:39`.
- **Failure:** a Fiber has a 128 KB VM stack by default (`RubyVM::DEFAULT_PARAMS[:fiber_vm_stack_size]`). Through `JSONText`, a fresh fiber handles arrays up to depth 339 and objects up to depth 207. Under 300 app frames, objects stop at depth 179.
  - A depth-512 value fails both ways: `encrypt_json` raises `invalid_argument`, and `decrypt_json` raises `invalid_format` ("decrypted value is not valid UTF-8 JSON").
  - That is a false corruption signal: the data is fine.
  - `JSON.parse` and `JSON.generate` alone handle depth-512 objects in the same fiber, even under 300 app frames, on both json 3.2.0 and 2.18.0. The binding's own walk is the only limit.
  - Contract 02 ("One JSON profile"): readers accept every document of depth 512 or less. Fibers are how Falcon and Async serve requests, and how Rails runs with fiber isolation.
- **Required fix:** walk with an explicit work stack. A scratch prototype (`r5_iter.rb`) accepts depth-512 objects in a fiber under 300 app frames, and refuses depth 513 and cycles. Then drop `SystemStackError` from both rescues (see R4-N4).
- **Test:** the depth-512 round trip, plus a `decrypt_json` of depth-512 objects, both inside `Fiber.new { … }.resume`.

#### R4-N4 — nit — the `SystemStackError` rescue in `dump` hides overflows in app code

- **What happens (`r5_stack.rb`):** an app object whose `to_json` recurses forever, or a Hash key whose `to_s` does, raises `invalid_argument: value is not valid UTF-8 JSON`. The cause is nil, and the backtrace starts in `json_text.rb`. A `RuntimeError` from the same `to_json` propagates unchanged.
- **Why it does not block:** it fails closed. Nothing is encrypted or written, and nothing is echoed. App recursion that merely passes through `dump` still ends as a plain `SystemStackError`. But the message points away from the bug.
- **`load` runs no app code** (no `create_additions`, and the walk sees only parsed core types). Its rescue only ever catches the binding's own overflow, which is R4-3.
- **Fix:** after the R4-3 fix, nothing in the binding needs this rescue. json bounds itself at `max_nesting: 512` and handles that depth on a fiber stack. Remove it from both methods.

### Release verdict (final check, round 4)

**Not releasable yet; one small item blocks: R4-3.** R4-1 holds on threads, but within fibers the gem's own recursive check refuses documents the contract says it must accept, and reports them as corrupt. The fix is an iterative walk plus a test that runs in a fiber. Fold R4-N4 into the same change. R4-2 and the round-4 nits are fixed, and the suite is green at 100%. Once R4-3 is fixed and its fiber test is in, nothing else blocks release.
