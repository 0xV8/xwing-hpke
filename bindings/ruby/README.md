# xwing-hpke for Ruby

Post-quantum hybrid encryption for Ruby: X-Wing (X25519 + ML-KEM-768) inside HPKE (RFC 9180),
with a Rack middleware, an HTTP client and an ActiveRecord adapter. All cryptography and every
byte format live in the Rust core (`crates/xwing-hpke`); this gem only moves bytes and applies the
core's policies. Ruby 3.3 or newer.

Licence: xwing-hpke License 1.0. The code is **source-available**: free use, modification only
with permission. See `LICENSE`.

## Install

```sh
gem install xwing-hpke        # compiles the native extension on install
```

Requirements for the build: a Rust toolchain (1.89 or newer) and libclang, which rb-sys uses to generate
the Ruby bindings. If the C compiler's headers are not found, set `BINDGEN_EXTRA_CLANG_ARGS` and
`LIBCLANG_PATH` (see [CONTRIBUTING](../../CONTRIBUTING.md#development-environment) for an example).

The gem ships a standalone crate (the core vendored from `cargo package`, a lockfile, concrete
manifest fields), so it builds outside the repository.

## Quickstart

```ruby
require "xwing_hpke"

sk   = XWingHPKE::SecretKey.generate
ring = XWingHPKE::Keyring.new([sk])                      # keys and/or "pqe1sk:...,pqe1pk:..." tokens
ring = XWingHPKE::Keyring.from_env                       # reads XWING_HPKE_KEYS

blob = ring.seal("hello", ["invoices", 7], "billing")     # kind M: opened with a secret key
ring.open(blob, ["invoices", 7], "billing")               # => "hello"
text = ring.encrypt_json({ "ok" => true })                # armored "pqe1m:..." text
ring.decrypt_json(text)                                   # => {"ok"=>true}
```

JSON helpers follow one profile in every binding. Integers outside ±(2^53 − 1) are not portable across bindings, because JavaScript reads them as doubles, so store them as strings.

`Keyring.new` behaves like `Keyring.from_text` on the items' text joined in argument order: the first
secret or public key is the primary one, wrapped data-key tokens are processed last, `DataKey`
objects are added after everything else, and the call is atomic (the text is joined inside the
native extension, so secret text never becomes a Ruby String). `PublicKey#seal_text` and
`SecretKey#open_text` are the `pqe1m:` armor of `seal` and `open`.

Strings are taken as their raw bytes whatever their encoding; nothing is transcoded and input bytes
never appear in an error message. Errors are `XWingHPKE::XWingHPKEError` subclasses with a stable
`#code` and an `#http_status`.

### HTTP client

```ruby
client = XWingHPKE::HTTP::Client.new("https://api.example.com", public_key: pk,
                                      verify_mode: OpenSSL::SSL::VERIFY_PEER)  # extra options go to Net::HTTP.start
res = client.post("/v1/items", JSON.generate(a: 1), content_type: "application/json")
res.status; res.json
```

Paths must start with `/`. A plaintext reply is accepted only for 204, 304, HEAD or an error
status; anything else raises `invalid_format` (downgrade protection). Redirects are never followed:
`Location` is not authenticated, so a 3xx is decrypted and returned.

### Rack, Rails and Sinatra

```ruby
use XWingHPKE::Rack::Middleware, keyring: ring,
    exempt_paths: ["/healthz"], serve_public_keys: true
```

Options are validated when the middleware is built. `exempt_paths` match on path-segment
boundaries (`/health` covers `/health` and `/health/x`, never `/healthcare`); a path with
dot-segments, encoded slashes or a backslash is never exempt. An exemption only *allows
plaintext*: an encrypted request to an exempt path is still decrypted and answered encrypted.

For an encrypted request the app sees the decrypted body and the inner `Content-Type`. The
middleware removes the headers that could change what the app does after authentication
(`X-HTTP-Method-Override` and friends, `Accept-Encoding`, `Range`/`If-Range`, the `If-*`
conditionals, `X-Original-URL`, `PQE-Request`, ...; the Rust core owns the list and every `HTTP_*`
key of the env is checked against it), and on the way out strips `ETag`, `Last-Modified`,
`Content-Encoding`, digests and ranges (on every response, wrapped or not) and sets
`Cache-Control: no-store`. Responses are buffered and sealed, except HEAD, 1xx, 204, 205 and 304.
A response that cannot be sealed, or whose buffered body is larger than `max_response_bytes`
(default 16 MiB, so the memory anyone holding the public key can make the server use is bounded),
becomes a plaintext 500 with the body `invalid encrypted request`, and the reason is logged (code
or class only). Every plaintext reply of the middleware carries `Cache-Control: no-store`; its body is
`invalid encrypted request` for every status except 503 (`service unavailable`). A response with an `X-Sendfile`/`X-Accel-Redirect`
header, a partial hijack, a 101, or a `Content-Encoding` other than `identity` is refused the same
way: it would otherwise reach the client unencrypted or describe the wrong bytes.

**No escape hatches.** An encrypted request that asks for an upgrade (`Upgrade` header,
`rack.protocol`) is refused with a 500 before the app runs. The env keys that would let the app
write around the middleware are removed: `rack.hijack`, `rack.upgrade`,
`rack.early_hints` (no `103` with headers goes out), `puma.socket`, `unicorn.socket` and Thin's
`async.callback`/`async.close`. A response that carries `rack.protocol` or that set `rack.upgrade`
is refused. **Boundary:** the public framework APIs and the objects they hand out are covered. A
deliberate call into private server internals, such as writing to the raw socket or file descriptor
the server holds, cannot be stopped from inside the process and is not covered.

#### Where the middleware sits in the stack

Put it **outermost** (before every layer below). Layers inside it see plaintext and are made
harmless; layers outside it only ever see ciphertext.

| Layer | Place it | Why |
|---|---|---|
| `Rack::ETag`, `Rack::ConditionalGet` | inside | They hash the plaintext. The middleware strips `ETag` and friends from the reply, so nothing about the plaintext reaches the wire. Conditional request headers (`If-None-Match`, `If-Modified-Since`, `If-Match`, `If-Unmodified-Since`, `If-Range`) are stripped from encrypted requests, so these layers never answer 304 or 412 to one: a 304 would confirm a guessed ETag. |
| `Rack::Deflater` | inside, or leave it out | `Accept-Encoding` is removed from encrypted requests, so it does not compress; a response that still carries `Content-Encoding` is refused. Outside the middleware it would compress ciphertext, which is pointless. |
| `Rack::MethodOverride` | inside | Override *headers* are stripped from encrypted requests; a `_method` form field is part of the authenticated body. Outside the middleware an attacker-added override header changes the method before the target check and the request is rejected. |
| `Rack::Sendfile` | disable, or outside | Inside, an `X-Sendfile`/`X-Accel-Redirect` response would make the front server send the file in plaintext, so it is refused with a 500. Serve files through a normal body (`to_path` bodies are buffered and sealed). |
| Static files (`Rack::Static`, `ActionDispatch::Static`) | outside, and list their prefix in `exempt_paths` | They are public by design and answer plaintext. |
| Rails | `config.middleware.insert_before 0, XWingHPKE::Rack::Middleware, keyring: ...` | Outermost. |
| Sinatra | the first `use` line | Sinatra's own `Rack::Protection` and method override are inside the app, so inside the middleware. |

#### Replay store

`MemoryReplayStore` is **per process**. A multi-process server (Puma in cluster mode, Unicorn,
Passenger) needs a shared store, or a replay is accepted once per worker. Pass any object with
`check_and_store(request_id, ttl_seconds, now) -> true | false` (for example Redis `SET NX EX`);
it is called only after the request authenticates. A store that raises anything fails closed: the
request gets a 503 and a log line, it is never treated as fresh (`rng_failure` gives 500).

#### Target binding

Requests are bound to the target the client sent. The middleware uses the raw `REQUEST_URI`
(path plus query) and falls back to `SCRIPT_NAME` + `PATH_INFO` + `?QUERY_STRING` when the server
does not provide one. A server or proxy that rewrites the URI before Rack makes binding fail; turn
`bind_target` off only if you cannot avoid that. The `Host` is not bound (v1), so a man in the
middle could retarget a request between virtual hosts that share one key.

#### Public keys

`serve_public_keys: true` answers GET and HEAD at `/.well-known/xwing-hpke-keys` with the core's
document (only keys whose secret half is in the ring) and returns 405 for other methods.

### ActiveRecord

```ruby
XWingHPKE.configure { |c| c.keyring = ring }             # default: XWING_HPKE_KEYS

class Patient < ApplicationRecord
  pq_encrypts :ssn, :notes                                # armored text in a text column
  pq_encrypts :scan, type: :binary                        # raw bytes in a binary column
  pq_encrypts :history, type: :json, aad_extra: ["v2"]    # JSON, stored as encrypted text
end
```

- The AAD is `[table, column, *aad_extra]`, so a value copied to another column or table fails to
  decrypt. It does **not** bind a row: ciphertexts can be swapped between rows of the same column,
  and `aad_extra` (static parts) does not prevent that.
- Text and binary attributes accept only Strings (binary: raw bytes); anything else raises
  `InvalidArgumentError` on assignment. NULL passes through. A decryption failure raises.
- Encrypted attributes are added to `filter_attributes`; `inspect`, `pretty_inspect` and
  `attribute_for_inspect` show `[FILTERED]` and never decrypt. A failed INSERT or UPDATE, including
  `update_columns` and `update_column`, has its `binds` cleared, so the exception never carries
  the plaintext.
- Querying by value (`where`, `find_by`, `exists?`, uniqueness validators) raises
  `InvalidArgumentError`. Raw SQL and subqueries are not checked. Bulk writes (`insert_all`,
  `upsert_all`, `update_all`, `update_counters`) are **not supported** and raise the same error;
  they never store plaintext. `update_columns` and `update_column` work.
- **Encrypt-only keyrings** (public keys only, the write-only producer) can insert **and update**.
  Every way of reading an encrypted attribute raises `UnknownKeyError` (`ssn`, `[]`, `attributes`,
  `*_was`, `changes`, `as_json`, `to_json`, `pluck`); assigning a new value over it works, and an
  update that does not assign it leaves its ciphertext untouched. Anything that copies the values
  raises too: `dup` of a record with an encrypted attribute raises `UnknownKeyError` with an
  encrypt-only keyring.
- Dirty tracking keeps no plaintext. It remembers a keyed digest (HMAC-SHA256 under a random
  per-process key that is never stored) of each value read or written, in a process-local
  `ObjectSpace::WeakKeyMap` keyed by the ciphertext's content, never on the model or the value, so a
  value is decrypted at most once per read, garbage collection included. A ciphertext the table does
  not know (for example one whose String was freed) is decrypted again when needed.
- **Loaded records hold decrypted values.** Do not put them in `Rails.cache`, a job payload or any
  other store you do not trust: `Marshal` and the JSON helpers serialize the ORM's own attribute
  values. With `ActiveRecord.marshalling_format_version = 7.1` (the default of new apps), `Marshal`
  dumps the ciphertext only; the 6.1 format also dumps the values of attributes that were read or
  assigned. Assigned Strings are copied, so changing your String afterwards does not change the
  record.
- **Dialect scope (v1).** ActiveRecord works with any dialect, in text and JSON modes. Binary mode
  is verified on SQLite only; on **PostgreSQL** the `bytea` value is decoded by the driver and ORM,
  which this gem does not control. Use text mode there.

## Threading

`Keyring` is safe to share across threads. No Rust lock is held while Ruby code runs (error
construction, callbacks). Crypto holds the GVL, so it serialises Ruby threads.

## Development

```sh
export CARGO_BUILD_JOBS=4
bundle exec rake test && bundle exec rubocop    # compiles the extension first
scripts/gem_gate.sh                             # builds the gem, installs it outside the repo, requires every adapter
```
