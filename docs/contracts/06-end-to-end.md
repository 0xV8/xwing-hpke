# Contract 06 — End-to-end verification with installed packages

**Goal:** prove that each published artifact works the way a user would actually use it. Each one is installed from its built package, not from a dev or editable build, and runs in real programs on real framework servers over real sockets with real databases. Every platform must interoperate with every other, and Rust must work on its own as a library and CLI.

All of this lives in `e2e/` at the repo root. It is tracked, except `e2e/.artifacts/`, which holds per-run build outputs, keys, databases and logs. Keys are generated fresh on every run and never committed.

## 1. Install exactly like a user

| Platform | Artifact | Install |
|---|---|---|
| Rust library | `cargo package -p xwing-hpke`, unpacked `.crate` | E2E Rust programs depend on the **unpacked package directory**: exactly the files crates.io would serve. They form a separate cargo workspace (`e2e/rust/`), not a member of the repo workspace. |
| Rust CLI | `cargo package -p xwing-hpke-cli` | `cargo install --path <unpacked> --root e2e/.artifacts/bin` |
| Python | `bindings/python/scripts/build-release.sh` wheel | Fresh venv `e2e/.artifacts/py`, `pip install <wheel>[sqlalchemy,django,httpx]` plus frameworks from PyPI |
| Node | `npm pack` tarball (after `npm run build:native`) | Fresh project `e2e/node/`, `npm install <tarball>` plus frameworks from npm |
| Ruby | `gem build` | `gem install --install-dir e2e/.artifacts/gems <gem>` (compiles the native extension the way users get it) plus frameworks via `GEM_HOME` |

`CARGO_TARGET_DIR` points at the repo `target/` for every Rust build, so concurrent builds serialize on cargo's lock (the RAM limit). `CARGO_BUILD_JOBS=4`.

## 2. Programs (each a small, real, runnable app with a README line on how to run it)

| Platform | HTTP servers | HTTP client | Database program | Plain-API program |
|---|---|---|---|---|
| Rust | axum server using `xwing_hpke::http` directly (no adapter crate exists in v1) | reqwest client using `xwing_hpke::http` | rusqlite app using `Keyring` (data key, AAD `[table, column]`) | key generation, seal/open, rotation; CLI `keygen`/`data-key`/`seal`/`open`/`inspect` |
| Python | FastAPI on uvicorn · Flask on gunicorn · Django on gunicorn (WSGI middleware) | httpx with `XWingHPKETransport` | SQLAlchemy app · Django ORM app | seal/open, keyring from env, JSON helpers |
| Node | Express · Fastify · Hono on `@hono/node-server` | `createFetch` | TypeORM app (sql.js) · Drizzle app | seal/open, keyring, `require` and `import` |
| Ruby | Sinatra on Puma · plain Rack app on Puma | `XWingHPKE::HTTP::Client` | ActiveRecord app (sqlite3) | seal/open, keyring |

All servers load the same keyring from `XWING_HPKE_KEYS`, and all clients the same public key. The database programs share one SQLite file and a table `people(id INTEGER PRIMARY KEY, name TEXT, ssn TEXT, profile TEXT)`. `ssn` is encrypted text; `profile` is encrypted JSON. All of them use AAD `[people, <column>]`.

### 2.1 Harness protocol (every program implements exactly this, so the harness stays uniform)

**Servers**
- Listen on `127.0.0.1:$PORT` and read the keyring from `XWING_HPKE_KEYS`.
- `SERVE_PUBLIC_KEYS=1` enables `/.well-known/xwing-hpke-keys`.
- Settings: window 300 s, `bind_target` on, `require_encryption` on, `max_body_bytes` = 1 MiB.
- Routes:
  - `GET /healthz`: exempt; plaintext `200 ok`. This is the readiness probe.
  - `POST /echo` (JSON) → `200 {"echo": <request JSON>, "server": "<impl>", "len": <request body bytes>}`.
  - `GET /echo?name=…&n=…` → `200 {"query": {"name": …, "n": …}, "server": "<impl>"}`.
- `<impl>` is a stable name, for example `rust-axum`, `py-fastapi` or `node-express`.

**Clients**
- Invocation: `<client> --base-url URL --scenario H1…H7 [--public-key-file F]`. H6 ignores the file and discovers the key from the well-known endpoint instead.
- Output: one JSON line `{"client": "<impl>", "scenario": "H?", "ok": true|false, "detail": "…"}`. Exit 0 if and only if `ok`.
- Scenario behaviour:
  - H3: flip one byte of the sealed request (in the body, or in the decoded `PQE-Request` header value for GET) and expect 400 with the body `invalid encrypted request`.
  - H4: send the identical sealed H1 request twice and expect 200, then 400.
  - H5: send a plaintext JSON POST and expect 400.
  - H7: the base URL points at the harness's tamper proxy, which flips one byte of the response body. Expect the client library to raise its decryption error.

**Database programs**
- Usage:
  - `<prog> --db FILE write --rows N --tag <impl>` inserts `name="<impl>-<i>"`, `ssn="<impl>-ssn-<i>"`, `profile={"impl": "<impl>", "i": i}`.
  - `<prog> --db FILE read` prints a JSON array of every row, decrypted, sorted by id.
- Keys come from `XWING_HPKE_KEYS`.
- Schema: `CREATE TABLE IF NOT EXISTS people(id INTEGER PRIMARY KEY, name TEXT, ssn TEXT, profile TEXT)`. ORMs map to it explicitly.

**Plain-API programs**
- `<prog> seal --public-key-file F --in X --out Y [--aad A] [--context C]`, writing text armor.
- `<prog> open --in Y --out Z [--aad A] [--context C]`, with keys from `XWING_HPKE_KEYS`.
- Both are byte-compatible with the CLI `seal --text` and `open`.

**Fixed output conventions** (set by the Rust reference programs; every language must match them):
- `GET /echo` query values are strings: `{"name": "x", "n": "7"}`.
- `len` is the plaintext request body length in bytes.
- The well-known document is exactly the bytes of `http::public_keys_document` (Contract 01 A8). Clients parse it as JSON and never depend on member order.
- DB `read` prints a JSON array of objects with exactly the keys `id`, `name`, `ssn` and `profile`, where `profile` is a JSON object. On failure it prints nothing to stdout and exits non-zero. The harness compares values only and ignores `id`.
- Registration: each language adds `e2e/registry/<lang>.sh` (see `e2e/README.md`); the harness logic never changes.

The harness itself uses only bash, curl and Python's standard library (sqlite3, json, http.server for the tamper proxy) or a Rust helper binary. It never imports xwing-hpke.

## 3. Scenarios (every client × every server, 4 × 9 = 36 pairs)

| # | Scenario | Expected |
|---|---|---|
| H1 | POST JSON → server echoes it with a server-computed field | client decrypts, values match |
| H2 | GET with query (header form) | encrypted response matches |
| H3 | Ciphertext tampered (one byte) | 400, body `invalid encrypted request` |
| H4 | Exact replay of an H1 request | 400 |
| H5 | Plaintext request to a protected route | 400 |
| H6 | `/.well-known/xwing-hpke-keys` (enabled on every server) | client builds its public key from it and H1 succeeds |
| H7 | Response tampered on the way back (via a tiny proxy in the harness) | client raises the decryption error |

| # | Scenario | Expected |
|---|---|---|
| D1 | Each of the 7 DB programs writes rows; every other one reads all rows | values identical |
| D2 | Rotation: a new keyring with a new primary key and data key writes; older rows remain readable by every program | — |
| D3 | Raw SQL copies the `ssn` ciphertext into `profile` and the `profile` ciphertext into `ssn` (both encrypted columns; `name` is plaintext), then each program reads | decryption error, nothing printed on stdout, never garbage |
| C1 | CLI seals a file → Python, Node, Ruby and Rust programs open it, and each of them seals → CLI opens | — |

## 4. Harness and evidence

- `e2e/run.sh` is a single entry point. It:
  1. builds and installs the artifacts (§1);
  2. generates keys with the installed CLI;
  3. starts every server on a free localhost port and waits for readiness;
  4. runs every scenario;
  5. stops all servers;
  6. writes `e2e/.artifacts/report.md`: a pass/fail matrix (rows = clients, columns = servers, cells = H1–H7), plus D1–D3 and C1 results and the versions of every framework used.
- Exit 0 only if every cell passes. Server logs are kept under `e2e/.artifacts/logs/` and must contain no key material or plaintext. The harness greps them for the secret key text and the test plaintexts.
- Re-runnable: a second `e2e/run.sh` passes without manual cleanup.

## 5. Acceptance

The orchestrator re-runs `e2e/run.sh` independently and checks the report and logs. Every cell must pass; any failure is a defect in the library, not in the harness, until proven otherwise.

## Amendment: JSON profile scenario

**J1.** For every ordered pair of platforms (writer → reader):
1. The writer encrypts, with its JSON helper, a value nested exactly 512 deep that contains non-BMP text.
2. The writer also encrypts, with its text helper, the document `{"k":"first","k":"last"}`.
3. The reader's JSON helper must return the identical value for the first, and `{"k":"last"}` for the second.
4. A 513-deep document, encrypted as text, must be refused by every reader with `invalid_format`.

This scenario runs in `e2e/run.sh` and appears in the report.
