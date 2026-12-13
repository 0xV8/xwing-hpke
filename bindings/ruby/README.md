# xwing-hpke for Ruby

Post-quantum encryption for Ruby. xwing-hpke uses X-Wing, which combines X25519 with ML-KEM-768 (formerly Kyber), inside HPKE (RFC 9180). This gem gives Ruby an encryption API, a Rack middleware (for Rails and Sinatra), a `Net::HTTP` client and an ActiveRecord adapter. The encryption is hybrid, so it stays secure if either the X25519 half or the ML-KEM-768 half holds. It also protects data recorded today against future quantum computers ("harvest now, decrypt later").

All cryptography and every byte format live in one Rust core, and this gem only moves bytes and applies the core's policies. Ruby 3.3 or newer.

This package is part of xwing-hpke. The source code, the full documentation and the issue tracker are on GitHub at https://github.com/0xV8/xwing-hpke, and this README is also at https://github.com/0xV8/xwing-hpke/blob/main/bindings/ruby/README.md. Report security problems privately through https://github.com/0xV8/xwing-hpke/security/advisories/new, not in a public issue.

## Features

- Encrypt text, bytes and JSON to a public key, with optional associated data (AAD) and a context string.
- Keyrings with key rotation: the first key (or the first data key, if the keyring holds one) encrypts, older keys still decrypt.
- Encrypt-only keyrings (public keys only) for write-only producers.
- A Rack middleware that encrypts HTTP requests and responses end to end, with replay protection. It works with Rails, Sinatra and any Rack app.
- A `Net::HTTP` client that talks to that middleware.
- An ActiveRecord adapter (`pq_encrypts`) for encrypted columns.
- The same bytes as the Python, Node.js and Rust packages.

## Install

Install the gem from RubyGems. It compiles the native extension on install:

```sh
gem install xwing-hpke
```

With Bundler, add the gem to your Gemfile and run `bundle install`:

<!-- check: syntax -->
```ruby
gem "xwing-hpke"
```

Requirements:

- Ruby 3.3 or newer.
- No prebuilt native binary is published. The gem ships source and compiles on install, so you need a Rust toolchain (1.89 or newer) and libclang, which rb-sys uses to generate the Ruby bindings.
- If the C compiler's headers are not found, set `BINDGEN_EXTRA_CLANG_ARGS` and `LIBCLANG_PATH`. [CONTRIBUTING](https://github.com/0xV8/xwing-hpke/blob/main/CONTRIBUTING.md#development-environment) describes the development environment.
- The gem ships a standalone crate (the core vendored from `cargo package`, a lockfile and concrete manifest fields), so it builds outside the repository.

To build from source instead, build and install the gem from a clone of the repository:

```sh
cd bindings/ruby
gem build xwing-hpke.gemspec --output xwing-hpke.gem
gem install --no-document xwing-hpke.gem        # compiles the native extension
```

Load it with either name:

<!-- check: syntax -->
```ruby
require "xwing_hpke"   # or: require "xwing-hpke"  (the same file, for Bundler.require)
```

## Quickstart

<!-- check: run -->
```ruby
require "xwing_hpke"

# Generate a key at run time and build a keyring. The first secret key is the primary key.
sk = XWingHPKE::SecretKey.generate
ring = XWingHPKE::Keyring.new([sk])

# Encrypt and decrypt text. The AAD (second argument) must match when you decrypt.
text = ring.encrypt_text("hello", ["invoices", 7])
raise "text round trip failed" unless ring.decrypt_text(text, ["invoices", 7]) == "hello"

# Encrypt and decrypt JSON. The result is armored text that starts with "pqe1".
token = ring.encrypt_json({ "ok" => true, "items" => [1, 2, 3] })
raise "json round trip failed" unless ring.decrypt_json(token) == { "ok" => true, "items" => [1, 2, 3] }
raise "unexpected armor" unless token.start_with?("pqe1")

# Seal to a public key. Only a secret key can open it.
blob = sk.public_key.seal("for your eyes only", ["invoices", 7], "billing")
raise "seal round trip failed" unless ring.open(blob, ["invoices", 7], "billing") == "for your eyes only"

# Wrong AAD fails, with a stable error code.
begin
  ring.decrypt_text(text, ["invoices", 8])
  raise "wrong AAD was accepted"
rescue XWingHPKE::DecryptionError => e
  raise "unexpected code" unless e.code == "decryption_failed"
end
puts "ok: #{text[0, 12]}..."
```

`seal` and `open` work with a public key and a secret key (an "M" object). `PublicKey#seal_text` and `SecretKey#open_text` are the `pqe1m:` armor of the same operation. `Keyring#encrypt` and `Keyring#decrypt` are the binary forms of `encrypt_text` and `decrypt_text`.

Notes on inputs:

- Strings are taken as their raw bytes whatever their encoding. Nothing is transcoded, and input bytes never appear in an error message.
- Text that is not valid UTF-8 raises `InvalidArgumentError` where text is required (key text, keyring text, JSON helpers, armor).
- The JSON helpers follow one profile in every binding. Integers outside ±(2^53 − 1) are not portable across bindings, because JavaScript reads them as doubles, so store them as strings.

## Keys and rotation

Save keys as text and load them from the `XWING_HPKE_KEYS` environment variable. Secret keys are `pqe1sk:...` tokens and public keys are `pqe1pk:...` tokens, separated by commas or whitespace.

<!-- check: run -->
```ruby
require "xwing_hpke"

# 1. Save keys as text (do this once; store the text in a secret manager, never in git).
old_sk = XWingHPKE::SecretKey.generate
secret_text = old_sk.to_text      # "pqe1sk:..."  keep private
public_text = old_sk.public_key.to_text # "pqe1pk:..."  safe to share

# 2. Load keys from the environment. Here we set it in-process; in production your
#    deployment sets XWING_HPKE_KEYS.
ENV["XWING_HPKE_KEYS"] = secret_text
ring = XWingHPKE::Keyring.from_env
old_message = ring.encrypt_text("written before rotation")

# 3. Rotate: the new key goes first (it encrypts, as long as the keyring holds no data key); the old key stays to decrypt.
new_sk = XWingHPKE::SecretKey.generate
ENV["XWING_HPKE_KEYS"] = [new_sk.to_text, secret_text].join(",")
rotated = XWingHPKE::Keyring.from_env
raise "old data unreadable" unless rotated.decrypt_text(old_message) == "written before rotation"
raise "new key is not primary" unless rotated.primary_public_key.id == new_sk.public_key.id

# 4. Encrypt-only keyring: public keys only. It can write but never read.
producer = XWingHPKE::Keyring.new([XWingHPKE::PublicKey.from_text(public_text)])
sealed = producer.encrypt_text("write-only")
raise "reader failed" unless ring.decrypt_text(sealed) == "write-only"
begin
  producer.decrypt_text(sealed)
  raise "encrypt-only keyring decrypted"
rescue XWingHPKE::UnknownKeyError => e
  raise "unexpected code" unless e.code == "unknown_key"
end

# 5. Seal to a public key and open with the secret key.
blob = XWingHPKE::PublicKey.from_text(public_text).seal("note", ["id", 1])
raise "open failed" unless XWingHPKE::SecretKey.from_text(secret_text).open(blob, ["id", 1]) == "note"
puts "ok"
```

- **Where to keep secret keys:** in the environment or a secret manager. Never in source control, and never in logs. Inspecting a key object shows only its id.
- **Rotation:** put the new key first and keep the old keys for decryption. The first secret or public key is the primary one, and it encrypts new data (or the first data key does, if the keyring holds one; see Data keys below).
- **Keyring construction:** `Keyring.new` behaves like `Keyring.from_text` on the items' text joined in argument order. The first secret or public key is the primary one, wrapped data-key tokens (`pqe1wk:`) are processed last, and `DataKey` objects are added after everything else. The call is atomic, and the text is joined inside the native extension, so secret text never becomes a Ruby String. `Keyring#add`, `#add_text` and `#add_wrapped_data_key` add keys later.
- **Encrypt-only keyrings** hold public keys only. They can encrypt but never decrypt: reading raises `UnknownKeyError`.

- **Threading:** `Keyring` is safe to share across threads. No Rust lock is held while Ruby code runs (error construction, callbacks). Crypto holds the GVL, so it serialises Ruby threads.

### Data keys (smaller ciphertexts)

A `DataKey` is a symmetric 256-bit key. Messages it encrypts are far smaller than public-key messages: 90 characters of armored text for a 1-byte value, against 1552. Wrap the data key to a public key (`pqe1wk:` text) and store it; a process that holds the secret key unwraps it.

<!-- check: run -->
```ruby
require "xwing_hpke"

sk = XWingHPKE::SecretKey.generate
dk = XWingHPKE::DataKey.generate
wrapped = dk.wrap_text(sk.public_key)        # "pqe1wk:...", safe to store next to the data

ring = XWingHPKE::Keyring.new([sk, dk])      # the keyring now encrypts with the data key
small = ring.encrypt_text("x")
large = XWingHPKE::Keyring.new([sk]).encrypt_text("x")
raise "data key did not shrink the message" unless small.bytesize < large.bytesize / 10
puts "data key: #{small.bytesize} bytes, public key: #{large.bytesize} bytes"

# Later, recover the data key from the wrapped text with the secret key.
again = XWingHPKE::DataKey.unwrap(wrapped, sk)
raise "unwrap failed" unless again.id == dk.id && again.decrypt(dk.encrypt("x")) == "x"
```

The trade-off: anyone who holds the data key can decrypt. An encrypt-only keyring must not hold a data key, or it could read.

A keyring that holds a data key encrypts with its first data key, not with the primary public key, and rotating the secret key alone does not change that. Whoever holds the old secret key can unwrap the stored `pqe1wk:` token, so new data would stay readable to them. To rotate, wrap a new data key to the new public key and put its `pqe1wk:` token before the old one; keep the old token so old data stays readable. Back up every `pqe1wk:` token: without it, the data it encrypted cannot be read.

<!-- check: run -->
```ruby
require "xwing_hpke"

def ring_for(sk, *wrapped_tokens)
  XWingHPKE::Keyring.from_text([sk.to_text, *wrapped_tokens].join(","))
end

old_sk = XWingHPKE::SecretKey.generate
old_token = XWingHPKE::DataKey.generate.wrap_text(old_sk.public_key)
old_data = ring_for(old_sk, old_token).encrypt_text("written before rotation")

# Rotate: a new secret key, and a new data key wrapped to the new public key, listed first.
new_sk = XWingHPKE::SecretKey.generate
new_token = XWingHPKE::DataKey.generate.wrap_text(new_sk.public_key)
rotated = XWingHPKE::Keyring.from_text([new_sk.to_text, old_sk.to_text, new_token, old_token].join(","))
new_data = rotated.encrypt_text("written after rotation")

# Old data stays readable, and the new key opens new data.
raise "old data unreadable" unless rotated.decrypt_text(old_data) == "written before rotation"
raise "new data unreadable" unless ring_for(new_sk, new_token).decrypt_text(new_data) == "written after rotation"

# The old secret key and the old data key cannot open new data.
begin
  ring_for(old_sk, old_token).decrypt_text(new_data)
  raise "old keys opened new data"
rescue XWingHPKE::UnknownKeyError => e
  raise "unexpected code" unless e.code == "unknown_key"
end
puts "ok"
```

## HTTP

### Server: Rack, Rails and Sinatra

Install what the server examples need:

```sh
gem install xwing-hpke puma        # puma is only needed to run the examples below
```

Load the middleware with `require "xwing_hpke/rack"`. `require "xwing_hpke"` does not load it. Add it to any Rack app:

<!-- check: syntax -->
```ruby
# config.ru (plain Rack, or Sinatra with the same `use` line first in the app)
require "xwing_hpke"
require "xwing_hpke/rack"

use XWingHPKE::Rack::Middleware, keyring: ring,
    exempt_paths: ["/healthz"], serve_public_keys: true
run app
```

<!-- check: syntax -->
```ruby
# Rails: config/application.rb, after Bundler.require. Insert it first, so it is the outermost layer.
require "xwing_hpke/rack"

config.middleware.insert_before 0, XWingHPKE::Rack::Middleware,
                                keyring: XWingHPKE::Keyring.from_env,
                                exempt_paths: ["/healthz"]
```

Rails uses the same Rack middleware. The 0.1.0 end-to-end run covers Sinatra and plain Rack on Puma, not a Rails app.

The app sees the decrypted body and the inner `Content-Type`. By default a request that is not encrypted is refused with a 400 (`require_encryption: true`), except on exempt paths.

### Client

<!-- check: syntax -->
```ruby
client = XWingHPKE::HTTP::Client.new("https://api.example.com", public_key: pk,
                                     verify_mode: OpenSSL::SSL::VERIFY_PEER)  # extra options go to Net::HTTP.start
res = client.post("/v1/items", JSON.generate(a: 1), content_type: "application/json")
res.status; res.json
```

`get`, `delete`, `head` and `options` take a path; `post`, `put` and `patch` also take a body and `content_type:`. All accept `headers:`. The response has `status`, `headers`, `content_type`, `body`, `encrypted?` and `json`. Paths must start with `/`. Other options go to `Net::HTTP.start` (TLS verification, CA file, proxy, timeouts); the defaults are 10 s to open and 30 s to read.

A plaintext reply is accepted only for responses that are never wrapped (HEAD, 1xx, 204, 205 and 304) or that have status 400 or above. Anything else raises `invalid_format` (downgrade protection). Redirects are never followed: `Location` is not authenticated, so a 3xx is decrypted and returned, and its `Location` header is untrusted. Do not follow it without checking it.

### Full round trip

This program starts a Puma server in a thread on a free local port, calls it with the client and shuts it down. It needs the `puma` gem.

<!-- check: run -->
```ruby
require "json"
require "puma"
require "puma/server"
require "xwing_hpke"
require "xwing_hpke/rack"

sk = XWingHPKE::SecretKey.generate
ring = XWingHPKE::Keyring.new([sk])

app = lambda do |env|
  body = env["rack.input"].read
  [200, { "content-type" => "application/json" },
   [JSON.generate("echo" => JSON.parse(body), "path" => env["PATH_INFO"])]]
end
stack = XWingHPKE::Rack::Middleware.new(app, keyring: ring, serve_public_keys: true)

server = Puma::Server.new(stack, nil, { log_writer: Puma::LogWriter.strings })
server.add_tcp_listener("127.0.0.1", 0)
server.run
begin
  port = server.connected_ports.first
  client = XWingHPKE::HTTP::Client.new("http://127.0.0.1:#{port}", public_key: sk.public_key)
  res = client.post("/v1/items", JSON.generate("a" => 1), content_type: "application/json")
  raise "response was not encrypted" unless res.encrypted?
  raise "unexpected reply" unless res.status == 200 && res.json == { "echo" => { "a" => 1 }, "path" => "/v1/items" }
  puts "ok: #{res.status}"
ensure
  server.stop(true)
end
```

### Public-key endpoint

With `serve_public_keys: true` the middleware answers GET and HEAD at `/.well-known/xwing-hpke-keys` with the core's JSON document (only keys whose secret half is in the ring) and returns 405 for other methods. When the option is off, that path is an ordinary path.

The document is unsigned JSON. Fetch it over HTTPS, or ship the server's `pqe1pk:` text with the client. If an active attacker can swap the key, they can read and change every request.

### Middleware options

Options are validated when the middleware is built; a bad option raises a `TypeError` or `InvalidArgumentError`, never per request.

| Option | Default | Meaning |
|---|---|---|
| `keyring:` | required | An `XWingHPKE::Keyring` holding the secret keys. |
| `require_encryption:` | `true` | Refuse plaintext requests (400) except on exempt paths. |
| `exempt_paths:` | `[]` | Path prefixes that may be plaintext. |
| `window_seconds:` | `300` | Accepted clock skew for a request, in seconds. |
| `replay_store:` | `MemoryReplayStore.new` | Replay protection (capacity 100000 ids). |
| `bind_target:` | `true` | Bind each request to its path and query. The client always binds, so a server with this off rejects this client. |
| `max_body_bytes:` | 16 MiB | Largest request body. A larger one gets a plaintext 413. |
| `max_response_bytes:` | 16 MiB | Largest buffered response. |
| `serve_public_keys:` | `false` | Serve the public-key endpoint. |
| `logger:` | `Logger.new($stderr)` | Anything that responds to `warn`. Only error codes or classes are logged, never keys, plaintext or request ids. |

`exempt_paths` match on path-segment boundaries (`/health` covers `/health` and `/health/x`, never `/healthcare`). A path with dot-segments, encoded slashes or a backslash is never exempt. An exemption only allows plaintext: an encrypted request to an exempt path is still decrypted and answered encrypted.

### What the middleware does to requests and responses

- For an encrypted request it removes the headers that could change what the app does after authentication (`X-HTTP-Method-Override` and friends, `Accept-Encoding`, `Range` and `If-Range`, the `If-*` conditionals, `X-Original-URL`, `PQE-Request` and others). The Rust core owns the list, and every `HTTP_*` key of the env is checked against it.
- On the way out it strips `ETag`, `Last-Modified`, `Content-Encoding`, digests and ranges (on every response, wrapped or not) and sets `Cache-Control: no-store`.
- Responses are buffered and sealed, except HEAD, 1xx, 204, 205 and 304.
- A response that cannot be sealed, or whose buffered body is larger than `max_response_bytes` (so the memory anyone holding the public key can make the server use is bounded), becomes a plaintext 500 with the body `invalid encrypted request`. The reason is logged (code or class only).
- Every plaintext reply of the middleware carries `Cache-Control: no-store`. Its body is `invalid encrypted request` for every status except 503 (`service unavailable`).
- A response with an `X-Sendfile` or `X-Accel-Redirect` header, a partial hijack, a 101, or a `Content-Encoding` other than `identity` is refused the same way. Otherwise it would reach the client unencrypted or describe the wrong bytes.

**No escape hatches.** An encrypted request that asks for an upgrade (`Upgrade` header, `rack.protocol`) is refused with a 500 before the app runs. The env keys that would let the app write around the middleware are removed: `rack.hijack`, `rack.upgrade`, `rack.early_hints` (no `103` with headers goes out), `puma.socket`, `unicorn.socket` and Thin's `async.callback` and `async.close`. A response that carries `rack.protocol` or that set `rack.upgrade` is refused.

### Where the middleware sits in the stack

Put it outermost (before every layer below). Layers inside it see plaintext and are made harmless; layers outside it only ever see ciphertext.

| Layer | Place it | Why |
|---|---|---|
| `Rack::ETag`, `Rack::ConditionalGet` | inside | They hash the plaintext. The middleware strips `ETag` and friends from the reply, so nothing about the plaintext reaches the wire. Conditional request headers (`If-None-Match`, `If-Modified-Since`, `If-Match`, `If-Unmodified-Since`, `If-Range`) are stripped from encrypted requests, so these layers never answer 304 or 412 to one: a 304 would confirm a guessed ETag. |
| `Rack::Deflater` | inside, or leave it out | `Accept-Encoding` is removed from encrypted requests, so it does not compress; a response that still carries `Content-Encoding` is refused. Outside the middleware it would compress ciphertext, which is pointless. |
| `Rack::MethodOverride` | inside | Override headers are stripped from encrypted requests; a `_method` form field is part of the authenticated body. Outside the middleware an attacker-added override header changes the method before the target check and the request is rejected. |
| `Rack::Sendfile` | disable, or outside | Inside, an `X-Sendfile` or `X-Accel-Redirect` response would make the front server send the file in plaintext, so it is refused with a 500. Serve files through a normal body (`to_path` bodies are buffered and sealed). |
| Static files (`Rack::Static`, `ActionDispatch::Static`) | outside, and list their prefix in `exempt_paths` | They are public by design and answer plaintext. |
| Rails | `config.middleware.insert_before 0, XWingHPKE::Rack::Middleware, keyring: ...` | Outermost. |
| Sinatra | the first `use` line | Sinatra's own `Rack::Protection` and method override are inside the app, so inside the middleware. |

**Protection boundary.** The public framework APIs and the objects they hand out are covered. A deliberate call into private server internals, such as writing to the raw socket or file descriptor the server holds, cannot be stopped from inside the process and is not covered.

**Unhandled exceptions.** An exception that leaves the app propagates out of the middleware, and the server then answers in plaintext. A plain Rack app on Puma in development can return a 500 page that contains request data. Rescue errors inside the app, so the middleware seals the reply, and run with `RACK_ENV=production`. With the default development and production settings, Rails and Sinatra rescue inside the app, so they are not affected. If you set Sinatra `raise_errors` (on in the test environment) or Rails `config.action_dispatch.show_exceptions = :none`, exceptions propagate, and the same rule applies: rescue inside the app.

### Replay store

`MemoryReplayStore` is per process. A multi-process server (Puma in cluster mode, Unicorn, Passenger) needs a shared store, or a replay is accepted once per worker. Pass any object with `check_and_store(request_id, ttl_seconds, now) -> true | false` (for example Redis `SET NX EX`). It is called only after the request authenticates, and it must return a real boolean: `true` for a fresh id, `false` for a replay. A store that raises anything, or returns anything else, fails closed: the request gets a 503 and a log line, and it is never treated as fresh (`rng_failure` gives 500).

### Target binding

Requests are bound to the target the client sent. The middleware uses the raw `REQUEST_URI` (path plus query) and falls back to `SCRIPT_NAME` + `PATH_INFO` + `?QUERY_STRING` when the server does not provide one. A server or proxy that rewrites the URI before Rack makes binding fail; turn `bind_target` off only if you cannot avoid that. The client cannot turn binding off, so a server that has it off rejects requests from `XWingHPKE::HTTP::Client`. With binding off, an on-path attacker can replay a captured request to another path or query, once, within the window. The `Host` is not bound (v1), so a man in the middle could retarget a request between virtual hosts that share one key.

## ActiveRecord

Install what the example needs:

```sh
gem install xwing-hpke activerecord sqlite3
```

`pq_encrypts` is only available after `require "xwing_hpke/active_record"`; `require "xwing_hpke"` does not load it. Add that line and declare encrypted attributes with `pq_encrypts`. The keyring comes from `XWING_HPKE_KEYS` unless you set `XWingHPKE.configure { |c| c.keyring = ring }`.

<!-- check: run -->
```ruby
require "active_record"
require "xwing_hpke"
require "xwing_hpke/active_record"

ring = XWingHPKE::Keyring.new([XWingHPKE::SecretKey.generate])
XWingHPKE.configure { |c| c.keyring = ring }

ActiveRecord::Base.establish_connection(adapter: "sqlite3", database: ":memory:")
ActiveRecord::Schema.verbose = false
ActiveRecord::Schema.define do
  create_table(:patients) do |t|
    t.string :name
    t.text :ssn
    t.binary :scan
    t.text :history
  end
end

class Patient < ActiveRecord::Base
  pq_encrypts :ssn                                       # armored text in a text column
  pq_encrypts :scan, type: :binary                       # raw bytes in a binary column
  pq_encrypts :history, type: :json, aad_extra: ["v2"]   # JSON, stored as encrypted text
end

patient = Patient.create!(name: "Ada", ssn: "123-45-6789", scan: "\x00\x01raw".b, history: { "visits" => 2 })
raw = ActiveRecord::Base.connection.select_value("SELECT ssn FROM patients WHERE id = #{patient.id}")
raise "ssn stored in plaintext" if raw.include?("123-45-6789")
raise "not armored" unless raw.start_with?("pqe1")

found = Patient.find(patient.id)
raise "ssn mismatch" unless found.ssn == "123-45-6789"
raise "scan mismatch" unless found.scan == "\x00\x01raw".b
raise "history mismatch" unless found.history == { "visits" => 2 }
raise "inspect leaks" if found.inspect.include?("123-45-6789")

begin
  Patient.where(ssn: "123-45-6789").to_a
  raise "query by value was accepted"
rescue XWingHPKE::InvalidArgumentError
  # querying by value is refused
end
puts "ok"
```

`pq_encrypts(*names, type: :text, aad_extra: [])` takes the type `:text` (default), `:binary` or `:json`.

What to know:

- **What the AAD binds.** The AAD is `[table, column, *aad_extra]`, so a value copied to another column or table fails to decrypt. It does not bind a row: ciphertexts can be swapped between rows of the same column, and `aad_extra` (static parts) does not prevent that.
- **Input types.** Text and binary attributes accept only Strings (binary: raw bytes). Anything else raises `InvalidArgumentError` on assignment. NULL passes through. A decryption failure raises.
- **Logs and errors.** Encrypted attributes are added to `filter_attributes`. `inspect`, `pretty_inspect` and `attribute_for_inspect` show `[FILTERED]` and never decrypt. A failed INSERT or UPDATE, including `update_columns` and `update_column`, has its `binds` cleared, so the exception never carries the plaintext.
- **Querying is refused.** Querying by value (`where`, `find_by`, `exists?`, uniqueness validators) raises `InvalidArgumentError`. Raw SQL and subqueries are not checked.
- **Bulk writes.** `insert_all`, `upsert_all`, `update_all` and `update_counters` are not supported and raise the same error. They never store plaintext. `update_columns` and `update_column` work.
- **Encrypt-only keyrings** (public keys only, the write-only producer) can insert and update. Every way of reading an encrypted attribute raises `UnknownKeyError` (`ssn`, `[]`, `attributes`, `*_was`, `changes`, `as_json`, `to_json`, `pluck`). Assigning a new value over it works, and an update that does not assign it leaves its ciphertext untouched. Anything that copies the values raises too: `dup` of a record with an encrypted attribute raises `UnknownKeyError` with an encrypt-only keyring.
- **Dirty tracking keeps no plaintext.** It remembers a keyed digest (HMAC-SHA256 under a random per-process key that is never stored) of each value read or written. The digests live in a process-local `ObjectSpace::WeakKeyMap` keyed by the ciphertext's content, never on the model or the value, so a value is decrypted at most once per read, garbage collection included. A ciphertext the table does not know (for example one whose String was freed) is decrypted again when needed.
- **Loaded records hold decrypted values.** Do not put them in `Rails.cache`, a job payload or any other store you do not trust: `Marshal` and the JSON helpers serialize the ORM's own attribute values. With `ActiveRecord.marshalling_format_version = 7.1` (the default of new apps), `Marshal` dumps the ciphertext only. The 6.1 format also dumps the values of attributes that were read or assigned. Assigned Strings are copied, so changing your String afterwards does not change the record.
- **Dialect scope (v1).** ActiveRecord works with any dialect, in text and JSON modes. Binary mode is verified on SQLite only. On PostgreSQL the `bytea` value is decoded by the driver and ORM, which this gem does not control, so use text mode there.

## Errors

Every error is a subclass of `XWingHPKE::XWingHPKEError` (also `XWingHPKE::Error`). Each has a stable `#code`, the same in every language, and an `#http_status` that a server answers with when opening a request fails: 503 for `replay_store_full`, 500 for `rng_failure`, and 400 for the rest.

| Class | Codes | What it means for you |
|---|---|---|
| `InvalidFormatError` | `invalid_format`, `unsupported_version`, `unsupported_suite` | The input is not a valid xwing-hpke object, or comes from a version or suite this build does not support. |
| `InvalidKeyError` | `invalid_key` | A key is malformed. |
| `UnknownKeyError` | `unknown_key` | No key in the keyring matches. For example, you read with an encrypt-only keyring or a rotated-out key. |
| `DecryptionError` | `decryption_failed` | The data, key, AAD or context is wrong or the data was changed. The cause is deliberately not distinguished. |
| `ReplayError` | `request_expired`, `replay_detected`, `replay_store_full` | The request is too old or was seen before, or the replay store is full or failed (a custom store that raises, or returns a non-boolean, is reported as `replay_store_full`, status 503). |
| `InvalidArgumentError` | `invalid_argument` | You passed a bad value, such as a non-String, invalid UTF-8, or a bad option. |
| `RandomnessError` | `rng_failure` | The system random source failed. Retry or fail the request. |

Error messages never contain plaintext or keys.

## Security notes

- **What is protected and what is not.** The [architecture and threat model](https://github.com/0xV8/xwing-hpke/blob/main/docs/architecture/overview.md#threat-model) lists what xwing-hpke protects. The limits in this README apply: the middleware's protection boundary, the unbound `Host`, per-process replay stores, and the row-swapping and query limits of the ActiveRecord adapter.
- **Loaded records hold plaintext in memory.** Do not cache or serialize them to a store you do not trust (see the ActiveRecord section).
- **Not audited.** The cryptographic primitives are formally verified (libcrux ML-KEM, X25519 and ChaCha20-Poly1305 through `hpke-rs`) and the core also uses RustCrypto crates. xwing-hpke itself has not been independently audited.
- **The sender is not authenticated.** Anyone with the public key can encrypt to it. Combine it with your application's authentication.
- **Bodyless statuses can be forged.** Only the method, the target and the body are authenticated. An attacker on the path can replace any exchange with an unauthenticated 204, 205 or 304, or with an error status. Do not treat those as proof that a request succeeded.
- **Denial of service.** Anyone holding the public key can make valid requests and fill the in-memory replay store. Put rate limiting in front of the server.
- **Report a vulnerability** privately at https://github.com/0xV8/xwing-hpke/security/advisories/new.

## Other languages

Every binding is byte-compatible, because all of them run the same Rust core and pass the shared test vectors. See the [Python package](https://github.com/0xV8/xwing-hpke/blob/main/bindings/python/README.md), the [Node.js package](https://github.com/0xV8/xwing-hpke/blob/main/bindings/node/README.md) and the [Rust crate](https://github.com/0xV8/xwing-hpke/tree/main/crates/xwing-hpke).

## License

xwing-hpke is source-available under the [xwing-hpke License 1.1](https://github.com/0xV8/xwing-hpke/blob/main/LICENSE).

- Free for everyone, including commercial use. You can install it, use it, bundle it into your applications and redistribute unmodified copies.
- Modification needs permission. Modifying the library or distributing a modified version requires prior written permission from the copyright holder (Vipin).
- Contributions are welcome under section 5 of the license. Forking and changing the code to send a pull request is allowed; other modification and distributing modified versions still need permission. See [CONTRIBUTING.md](https://github.com/0xV8/xwing-hpke/blob/main/CONTRIBUTING.md).

Copyright (c) 2026 Vipin.

## Development

```sh
export CARGO_BUILD_JOBS=4
bundle exec rake test && bundle exec rubocop    # compiles the extension first
scripts/gem_gate.sh                             # builds the gem, installs it outside the repo, requires every adapter
```

See [CONTRIBUTING](https://github.com/0xV8/xwing-hpke/blob/main/CONTRIBUTING.md).
