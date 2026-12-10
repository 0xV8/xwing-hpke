# Stage 2 review — Python binding (`bindings/python`)

Independent review of `bindings/python/**` (`.venv`, caches and build output excluded), against:
- Contract 00 §8 and §10–§12;
- Contract 01 Amendment A (A1–A12);
- Contract 02 §A (both "Cross-binding rules fixed during Stage 2" and "Rules from the Stage 2 reviews") and §B;
- Contract 05 (Python row, binding glue coverage);
- `docs/architecture/overview.md` (threat model, Licensing).

This file is the fixer's work order and the re-reviewer's checklist. Every finding has a stable ID. A finding is closed only when two things are true: its fix is in, and the named test exists and fails if the fix is reverted (mutation check).

## Baseline at review time (2026-12-09)

| Gate | Result |
|---|---|
| `pytest --cov=xwing_hpke --cov-branch --cov-fail-under=100` | 324 passed, **1 failed** (`test_django.py:65`, a flaky assertion, see P23). Coverage 100%: 799 statements, 120 branches. |
| `ruff check`, `ruff format --check` | clean |
| `mypy --strict python/xwing_hpke` | clean (14 files) |
| `scripts/check-attribution.sh` | OK |
| Coverage config | no `omit`, no `pragma: no cover` |
| Shared vectors | all 45 run (`test_vectors.py`), plus 2 extra keyring checks |
| Wheel `target/wheels/xwing_hpke-0.1.0-cp311-abi3-manylinux_2_34_x86_64.whl` | Python files byte-identical to the source; `LICENSE` identical to the root. Installs and imports every adapter outside the repo on CPython 3.12, 3.13 and 3.14. 3.11 is not installed on this machine, so the abi3 floor itself is unverified. |
| `maturin sdist` → install outside the repo | builds (68 s) and imports every adapter (see P22 for structure) |
| Glue coverage (instrumented) | **not re-measured.** The project status notes (local, not in the repo) claim 669/669 lines. Note that 100% glue line coverage did not catch the two deadlocks P1 and P2. |
| clippy, `maturin build --release` | not re-run (resource limits; the existing wheel was inspected instead) |

**Evidence scripts.** These are untracked scratch scripts in `$SCRATCH/review-python/`. Run them with `bindings/python/.venv/bin/python <script>`. A reboot may clear the scratchpad; the script names are cited below as evidence.

| Script | Covers |
|---|---|
| `exp_deadlock.py`, `exp_deadlock2.py` | P1 |
| `exp_deadlock3.py` | P2 |
| `exp_asgi.py`, `exp_m5.py` | P3, P4, P5, P7, P8, P11, P25; plus the positive pathsend/zerocopysend result |
| `exp_wsgi.py` | P4 (Flask `X-Sendfile`), P12 |
| `exp_sa.py` | P6, P13; encrypt-only update (SQLAlchemy) |
| `exp_dj.py` | encrypt-only update and `repr` (Django) |
| `exp_keys.py`, `exp_atomic.py` | P16, P18; repr, pickle and copy checks |
| `exp_misc.py` | app-exception propagation; flake rate for P23 |
| `mutate.py` | mutation run, P24. Each mutant is applied to a scratch copy of the package that shadows the installed one via `PYTHONPATH`. |
| `import_all.py`, `sdist/`, `sdist-install.log`, `venv3.12`, `venv3.13`, `venv3.14`, `venv-sdist` | P21, P22, wheel and sdist installs |

---

## Findings

Severity scale: `critical` › `important` › `minor` › `nit`. Every **important** finding blocks release. See the verdict at the end.

### P1 — important — Deadlock: a Python replay-store callback runs while the keyring read lock is held — CONFIRMED
- **Where**
  - `src/http.rs:173-184`: `py.detach(|| open_request_checked(&keyring.read(), chosen, …))` keeps the read guard alive across the store call.
  - `src/http.rs:59-71`: `PyStore::check_and_store` re-enters Python with `Python::attach`.
  - `src/keyring.rs:114-143`: every `keyring_add_*` takes `ring.write()` while holding the GIL.
- **Failure.** Thread A serves a request with a Python replay store (for example Redis). It holds the read lock and waits for the GIL. Thread B rotates keys with `Keyring.add_public_key`. It holds the GIL and waits for the write lock. The whole interpreter wedges.
- **Evidence.**
  - `exp_deadlock2.py`, with 4 server threads and 1 thread adding 400 keys: after 15 s, faulthandler shows the rotator in `keyring.py:54 add_public_key`, one server in `http.py:121 open_request`, and three servers waiting in `seal_request`.
  - In the first run (`exp_deadlock.py`), even the main watchdog thread could not run; only `timeout 60` ended the process.
- **Fix**
  - Drop the read guard before calling the store. Call core `http::open_request` (steps 1–4) inside `detach` with a scoped `keyring.read()`.
  - Then do the replay check outside any Rust lock, using the TTL from `http::replay_ttl_secs` (A5). For a Python store, call `check_and_store` with the GIL and no lock. For `MemoryReplayStore`, call it detached.
  - This also removes the `PyStore` placeholder-error trick.
  - Also take every write lock inside `py.detach`, so that no thread ever blocks on a Rust lock while it holds the GIL.
- **Test that must kill it.** The two-thread regression test with a timeout that the rules require: N threads call `open_request` with a Python store while one thread runs `add_public_key` in a loop. Join with a timeout and fail on expiry, using `faulthandler.dump_traceback_later` in a subprocess.

### P2 — important — Deadlock: error construction runs under the write lock (and under the opener/sealer mutex) — CONFIRMED
- **Where**
  - `src/keyring.rs:114-143`: `ring.write().add_x(…).map_err(to_py)`. The guard is a temporary that lives to the end of the statement, so `to_py` imports `xwing_hpke.errors` and runs `error_from_code` while the write lock is held.
  - `src/keyring.rs:145-157`: `keyring_primary_public_key` and `keyring_public_keys` block on `read()` while holding the GIL.
  - The same pattern appears in `src/http.rs:14-19` (`take()` calls `to_py` inside the `MutexGuard` expression).
- **Failure.** Thread A adds a duplicate key, and the error object is built under the write lock. The GIL switches to thread B, which calls `ring.public_keys` and blocks on the lock while holding the GIL. Thread A can never finish building the error.
- **Evidence.** `exp_deadlock3.py` with `sys.setswitchinterval(1e-6)`: after 15 s, the writer is in `errors.py:73 error_from_code` under `add_public_key`, and the reader is in `keyring.py:74 public_keys`.
- **Fix**
  - Bind the core result first (`let r = { ring.write().add_x(..) }; r.map_err(to_py)`).
  - Take locks inside `py.detach`, and never call `to_py` or other Python code inside a guard's scope.
  - Apply the same change to `take()`.
- **Test that must kill it.** A two-thread test with a timeout: one thread raises `invalid_argument` under the write lock in a loop, while another reads `public_keys` in a loop. Use a small switch interval.

### P3 — important — Exempt paths: raw prefix match on the decoded path, and an exempt path skips decryption — CONFIRMED
- **Where**
  - `_server.py:95-96` (`path.startswith(prefix)`).
  - `_server.py:100-103`: `classify` returns PASS for an exempt path before it looks at whether the request is encrypted.
  - The decoded path is passed in at `asgi.py:142,159` (`scope["path"]`) and `wsgi.py:99` (`SCRIPT_NAME + PATH_INFO`).
  - The coordinator's reference `_server.py:84-85` is this code; it is now at lines 95-96.
- **Failure and evidence** (`exp_asgi.py` M1/M2)
  - With exempt `/health`, a plaintext `POST /healthcare` reaches the app (200).
  - `is_exempt` returns True for `/public/../admin`, `/publicity` and `/public%2F..%2Fadmin`.
  - An encrypted POST to an exempt path reaches the app as ciphertext (`Content-Type: application/vnd.xwing-hpke`), and the response goes back as plaintext.
- **Test pins the defect.** `test_http_acceptance.py:98` uses `exempt_paths=["/ope"]` to exempt `/open`. The correct segment-boundary rule (mutant M3) is *killed* by this test.
- **Fix**
  - Call core `http::is_exempt_path` (A9) on the raw path part: ASGI `raw_path`, WSGI `RAW_URI`/`REQUEST_URI` before `?`.
  - Decide "encrypted?" first. Exemption only allows plaintext; an encrypted request on an exempt path is decrypted and its response sealed.
  - The websocket refusal (`asgi.py:148-150`) uses the same helper.
- **Tests that must kill it**
  - `/health` does not exempt `/healthcare`.
  - Dot segments, `%2e`, `%2f`, `%5c` and `\` are never exempt.
  - An encrypted request to an exempt path is decrypted and its response sealed, for both ASGI and WSGI.
  - Replace the `"/ope"` case.

### P4 — important — Sendfile headers let the front server serve plaintext for an encrypted request — CONFIRMED
- **Where.** `asgi.py:98-104` and `wsgi.py:169-172` keep every app header except the validators.
- **Evidence**
  - `exp_asgi.py` M4: an encrypted GET gets back `200` with the body sealed, but with `X-Accel-Redirect: /internal/secret.pdf` and `X-Sendfile: /srv/secret.pdf` intact. nginx, Apache or lighttpd would then send the file in plaintext.
  - `exp_wsgi.py` W2: with Flask `send_file` and `USE_X_SENDFILE=True`, an encrypted GET returns an `X-Sendfile` header.
- **Fix.** If a response to an encrypted request carries any of `SENDFILE_HEADERS` (A10), replace it with a plaintext 500 using `REJECTION_BODY` and log it.
- **Plausibly related.** The decrypted WSGI environ still passes server socket handles (`gunicorn.socket`, `werkzeug.socket`) to the app. These are the WSGI equivalent of `rack.hijack`; drop them for encrypted requests.
- **Test.** For each of `x-sendfile`, `x-accel-redirect` and `x-lighttpd-send-file`, on ASGI and WSGI: the response is a 500 and the header is absent.

### P5 — important — Method-override headers reach the app on encrypted requests — CONFIRMED
- **Where.** `asgi.py:208-219` (`_decrypted_scope`) and `wsgi.py:132-140` (`_decrypted_environ`).
- **Evidence.** `exp_asgi.py` M3: the app sees `x-http-method-override: DELETE` and `x-method-override: PUT` on an encrypted POST.
- **Impact.** The method is bound into the AAD, but these headers are not. An app or extension that honours them executes a method the client never sealed.
- **Fix.** Delete `METHOD_OVERRIDE_HEADERS` (A10) from the decrypted request. For WSGI that means `HTTP_X_HTTP_METHOD_OVERRIDE`, `HTTP_X_HTTP_METHOD` and `HTTP_X_METHOD_OVERRIDE`.
- **Test.** For each header, on ASGI and WSGI: the header is absent in what the app sees. This is a required mutant-killing behaviour.

### P6 — important — SQLAlchemy puts the plaintext of encrypted columns into exception text — CONFIRMED
- **Where.** `sqlalchemy.py:67-94` (the bind processors). When any bind processing in a row fails, SQLAlchemy raises `StatementError` with the *original* parameters in its message.
- **Evidence.** `exp_sa.py` D2: `str(exc)` ends with `[parameters: [{'photo': 'not bytes', 'ssn': '987-65-4321', 'id': 2}]]`.
- **Triggers.** A wrong type, `XWING_HPKE_KEYS` unset, or a bad keyring callable. These are routine misconfigurations, and the resulting exceptions go to logs and Sentry. This violates Contract 05 rule 8.
- **Fix**
  - Register a `handle_error` listener on `sqlalchemy.engine.Engine` at import. When the original exception is an `XWingHPKEError`, or the statement binds an encrypted type, re-raise without the parameters.
  - Document `create_engine(..., hide_parameters=True)` in the README.
- **Test.** A bind failure (wrong type, and missing keyring): `str(exc)` and `repr(exc)` contain no plaintext of any encrypted column.

### P7 — important — Response headers: incomplete strip set, no `Cache-Control: no-store`, unwrapped responses unstripped, 205 wrapped — CONFIRMED
- **Where**
  - `_server.py:29-40`: `UNWRAPPED_STATUSES = (204, 304)` and a strip list that lacks `digest`, `repr-digest` and `content-digest`.
  - `asgi.py:88-91` and `wsgi.py:161-163`: unwrapped responses pass all app headers through unchanged.
- **Evidence** (`exp_asgi.py` M6/M7)
  - An encrypted HEAD on a `FileResponse` returns the plaintext's `etag`, `last-modified`, `content-length: 24` and `content-type`. An app that sets `ETag = hash(body)` would hand a passive observer a plaintext-confirmation oracle.
  - Wrapped responses carry no `Cache-Control`.
  - A 205 is sent with a 58-byte `vnd.xwing-hpke` body.
  - Mutants M2 (ASGI keeps validators) and M6 (server wraps 304) **survive**.
- **Fix**
  - Use `wraps_response` (A11) and `STRIPPED_RESPONSE_HEADERS` (A10) for *every* response to an encrypted request, and set `Cache-Control: no-store`.
  - Use the same helper in `http.py:46` and `httpx.py:66`, so that the client side also treats 205 and 1xx as unwrapped.
- **Tests**
  - ASGI and WSGI validator stripping, including the digest headers.
  - HEAD, 204, 205 and 304 come back stripped and with `no-store`.
  - A 304 from the app is not wrapped.

### P8 — important — Compression inside the middleware silently corrupts responses — CONFIRMED
- **Where.**
  - `asgi.py:208-219` and `wsgi.py:132-140` pass the client's `Accept-Encoding` through to the app.
  - `_server.py:39` strips `Content-Encoding` from the sealed response.
- **Evidence.** `exp_asgi.py` M10: Starlette `GZipMiddleware` sits inside the xwing-hpke middleware, and the client is httpx through `XWingHPKETransport`. The response is a 200, but the decrypted body starts with `1f 8b 08 00` and has no `content-encoding`, so `r.json()` raises `UnicodeDecodeError`.
- **Same mechanism elsewhere.** Django's `GZipMiddleware` and Flask-Compress behind the WSGI middleware. Django's middleware chain is always inside the WSGI wrapper, and httpx sends `Accept-Encoding: gzip` by default.
- **Fix**
  - Remove `Accept-Encoding` from the decrypted request, or set it to `identity`.
  - Also refuse to seal a response whose `Content-Encoding` is not `identity`: return a 500 and log it.
  - The README must state where compression sits.
- **Test.** Starlette with `GZipMiddleware` inside, and Django with `GZipMiddleware`: the client gets the exact JSON.

### P9 — minor — Well-known path: methods other than GET pass to the app in plaintext — CONFIRMED (the test pins it)
- **Where.** `_server.py:100-101`. HEAD and POST are forwarded to the app as plaintext. `test_asgi_raw.py:310-316` asserts that POST reaches the app.
- **Fix.** Per the new rule: answer GET and HEAD with `public_keys_document` (A8), and return 405 for any other method. When the option is off, it is an ordinary path.
- **Test.** HEAD → 200 with no body. POST → 405. With the option off → 400 for a plaintext request.

### P10 — minor — The httpx transport lets httpx follow unauthenticated redirects — CONFIRMED (the test pins it)
- **Where.** `httpx.py:77-78` returns `Location` unchanged, so `httpx.Client(follow_redirects=True)` follows it. `test_httpx_transport.py:68-69` asserts that the redirect is followed.
- **Fix.** The transport cannot see `follow_redirects`, so it must not hand httpx a followable `Location`.
  - Move it into `response.extensions["xwing_hpke_location"]`, or a documented header such as `PQE-Unauthenticated-Location`.
  - Return the decrypted 3xx to the caller.
- **Test.** With `follow_redirects=True`, a 3xx is returned as is, and the inner transport receives exactly one request.

### P11 — minor — Middleware options are not validated at construction — CONFIRMED
- **Where.** `_server.py:68-93`.
- **Evidence** (`exp_asgi.py` M8). Each of these options constructs without error but fails every request:
  - `window_seconds=1.5` → 503 per request;
  - `replay_store=object()` → 503 per request;
  - `exempt_paths=[None]` → `TypeError` (500) per request.
- **Fix.** Validate at construction:
  - ints that are not bool and fit in u64;
  - `replay_store` is a `MemoryReplayStore` or has a callable `check_and_store`;
  - `exempt_paths` is a list of `str` starting with `/`;
  - the flags are bool.

  Raise `InvalidArgumentError` or `TypeError`.
- **Test.** Each bad option raises at construction.

### P12 — minor — WSGI: a chunked encrypted body is treated as empty, giving a confusing 400 — CONFIRMED (fails closed)
- **Where.** `wsgi.py:126-130`. With no `CONTENT_LENGTH`, the length is 0. `wsgi.input_terminated` and `Transfer-Encoding` are ignored.
- **Evidence** (`exp_wsgi.py` W1, real werkzeug threaded server)
  - With `Content-Length`, a POST returns 200.
  - The same request sent chunked returns 400 `invalid encrypted request`, and the log says `invalid_format`.
- **Is there a bypass?** No plaintext reaches the app: it only ever sees a `BytesIO` of the decrypted body. Valid clients are refused, though, and the Stage 2 rule "streamed bodies alike" is not met.
- **Fix**
  - When `wsgi.input_terminated` is true, read in chunks up to `max_body_bytes + 1` and return 413 beyond the limit.
  - Otherwise, with no length, reject with a distinct log reason (`length_required`).
- **Test.** Against a real server (werkzeug `make_server`): a chunked encrypted POST → 200, and an oversized chunked POST → 413.

### P13 — minor — SQLAlchemy: filtering by an encrypted column silently returns nothing — CONFIRMED
- **Where.** `sqlalchemy.py:22-61` has no `comparator_factory`.
- **Evidence.** `exp_sa.py` D1: `where(User.ssn == "123-45-6789")` and `.like("123%")` both return `[]` without an error.
- **Contract.** §A: "Where the ORM allows it, raise a clear error."
- **Fix.** A `comparator_factory` that raises `InvalidArgumentError` for every operator except `is_(None)` and `is_not(None)`.
- **Test.** `==`, `like` and `in_` raise; `is_(None)` works.

### P14 — minor — Django `EncryptedTextField` silently coerces values that are not `str` — CONFIRMED (the test pins it)
- **Where.** `django.py:50` (`self.to_python(value)`). `test_django.py:171` asserts that `get_db_prep_value(12)` encrypts `"12"`.
- **Rule.** "Strict DB inputs" requires `invalid_argument` here.
- **Fix.** Pass `value` straight to `_db.encrypt_text`, which already checks the type.
- **Test.** An int, bytes or float value → `InvalidArgumentError`.

### P15 — minor — Sealing failures send the wrong body and catch only `XWingHPKEError` — CONFIRMED
- **Where.** `_server.py:149-154`, `asgi.py:93-97`, `wsgi.py:160-168`.
- **Failures**
  - The body is `internal server error`, not `REJECTION_BODY`. `test_asgi_raw.py:282` and `test_wsgi_raw.py:201` pin this.
  - Other errors are not caught. A status above 65535 raises `OverflowError` from `response_seal`, and a non-numeric WSGI status line raises `ValueError`.
- **Fix.** Catch `Exception` around sealing, answer with a plaintext 500 and `REJECTION_BODY` (A7), and log the code or class.
- **Test.** An invalid content type and an out-of-range status, on both adapters.

### P16 — minor — Glue re-implements keyring text parsing: wrong order, and not atomic — CONFIRMED
- **Where.** `src/keyring.rs:14-36` (`add_token`/`add_text`), used by `Keyring(str)`, by text items in `Keyring([...])` (`src/keyring.rs:85-97`) and by `add_text` (`src/keyring.rs:140-143`).
- **Failure and evidence**
  - `exp_keys.py`: `Keyring.from_text("wk sk")` works, but `Keyring("wk sk")` and `Keyring().add_text("wk sk")` both raise `unknown_key`. §11 says wrapped tokens are processed after all keys.
  - `exp_atomic.py`: a failed `add_text("sk garbage")` leaves 1 key in the ring.
  - `test_core.py:145-146` pins the in-order behaviour.
  - The shared `load_keyring` vectors only go through `from_text`, so this parser is never checked against them.
- **Repo rule.** This is a format re-implementation in glue.
- **Fix**
  - Use core `Keyring::add_text` (A2, atomic, wrapped keys last). `Keyring(str)` becomes `Keyring::from_text`.
  - For lists, add the handles, then pass the text items to `add_text`.
- **Test**
  - wk-before-sk works through all three entry points.
  - A failed `add_text` leaves the ring unchanged.
  - Run the `load_keyring` vectors through `Keyring(str)` and `add_text` as well.

### P17 — minor — Glue re-implements `Keyring.open` — CONFIRMED (code)
- **Where.** `src/keyring.rs:241-265`. It dispatches on `inspect().kind == 'M'` and looks up the secret key itself.
- **Fix.** Use core `Keyring::open` (A1).
- **Test.** The existing `test_text_forms_and_open` cases.

### P18 — minor — int subclasses in an AAD list are encoded with `str()`, not as decimal — CONFIRMED
- **Where.** `src/convert.rs:33-37` (`o.str()`).
- **Evidence.** `exp_keys.py`: `encode_aad([Color.RED])`, where `Color(int, Enum)`, gives `Color.RED` instead of `1`. An int subclass with a custom `__str__` gives that string.
- **Impact.** The value decrypts in Python but fails in Node and Ruby.
- **Fix.** Convert through `operator.index` and the exact `int` (for example, extract as `BigInt`/`i128`, or call `int.__repr__`).
- **Test.** An `(int, Enum)` member and an int subclass with a custom `__str__` both encode as decimal.

### P19 — minor — Crypto runs with the GIL held — CONFIRMED (code)
- **Where.** `src/keyring.rs:85-97` and `134-143`. `keyring_new` and `keyring_add_text` (secret-key derivation, unwrapping) and `keyring_add_wrapped_data_key` (HPKE decapsulation) run without `py.detach`.
- **Contract.** §B: "Use `Python::detach` around every crypto call."
- **Fix.** Detach for these calls, and take the write lock inside the detached closure. That is also part of the P1/P2 fix.

### P20 — minor — The README lacks every required section except the quickstart — CONFIRMED
- **Where.** `bindings/python/README.md` (17 lines: introduction, quickstart, module list).
- **Missing**
  - where the middleware sits relative to ETag, compression (P8), method-override (P5), sendfile (P4) and static-file layers, for FastAPI/Starlette, Flask and Django;
  - that `MemoryReplayStore` is per process, so gunicorn and uvicorn workers need a shared store;
  - the PostgreSQL `bytea` limitation (already required by the original Stage 2 rules);
  - the dialect scope;
  - a licence section;
  - the encrypt-only update pattern (`update()`/`load_only`, `QuerySet.update`/`only()`);
  - `hide_parameters` (P6);
  - the target-binding fallback limitation (P26).

### P21 — minor — Wheel junk: `__pycache__` and a `LICENSE` at the top of site-packages — CONFIRMED
- **Where.** `pyproject.toml` `[tool.maturin] include = [{ path = "LICENSE", format = ["sdist", "wheel"] }]`, plus a build from a tree that contains `__pycache__`.
- **Evidence**
  - `unzip -l` shows 13 files under `xwing_hpke/__pycache__/*.cpython-313.pyc` and a top-level `LICENSE`.
  - After installing into `venv3.12`, `venv3.13` and `venv3.14`, each has `site-packages/LICENSE`, which can collide with other packages.
  - The licence already ships in `dist-info/licenses/LICENSE`.
- **Fix.** Drop `"wheel"` from that `include`, exclude `python/xwing_hpke/__pycache__/**`, and add a wheel-content check to the gate.

### P22 — minor — The sdist builds outside the repo but does not follow the new sdist rule
- **CONFIRMED**
  - `maturin sdist` produces a sdist that builds and installs in a scratch venv and imports every adapter (`sdist-install.log`).
  - It uses maturin's workspace layout: a root `Cargo.toml` with `members = ["crates/xwing-hpke", "bindings/python"]` and the core sources copied from the tree.
  - It is not the required standalone crate: an empty `[workspace]` table, the core vendored from `cargo package` output and referenced by path, and `Cargo.lock`.
  - It also ships `bindings/python/tests` and the core's tests (`rng_shim.c` and others).
- **PLAUSIBLE** (not proven, because it would mean deleting the repo's ignored `LICENSE` copy)
  - The gate command `maturin build --release` fails without running `scripts/prepare-license.sh` first, because `license-files = ["LICENSE"]` must match a file.
  - The rule requires the gate command to produce the LICENSE itself.
- **Fix.** Follow the rule, and add the gate step "install the sdist outside the repo, then import every adapter".

### P23 — minor — Flaky ciphertext assertions — CONFIRMED
- **Where.** `test_django.py:65` (`"123" not in ssn`) and `test_sqlalchemy.py:76` (`"caf" not in profile`). Both search base64url text for substrings drawn from the base64 alphabet.
- **Evidence.**
  - `exp_misc.py`: the assertions fail 12/3000 (0.40%) and 21/3000 (0.70%) of the time.
  - The Django one failed in my baseline run.
- **Fix.** Assert on the decoded bytes of the ciphertext, or use plaintext with characters outside the base64url alphabet.

### P24 — minor — Test gaps: surviving mutants and vacuous checks — CONFIRMED (`mutate.py`)
- **Mutants that SURVIVED** (each needs a killing test)
  - **M1.** The ASGI target ignores `raw_path` and uses `quote(path)`. `test_asgi_raw.py:136-147` only uses paths where the two are equal.
  - **M2.** The ASGI middleware keeps `ETag`, `Last-Modified`, `Content-MD5` and `Content-Encoding`. Only the WSGI path is tested (`test_cross_binding_rules.py:29`).
  - **M6.** The server wraps a 304.
  - **M13.** The WSGI middleware masks app exceptions as 400. No test asserts that app exceptions propagate. The behaviour itself is correct (`exp_misc.py`).
- **Mutants KILLED:** fail-closed replay (M4), downgrade refusal (M5), the streamed-body limit (M7), WSGI validators (M8), the status binding (M9), WSGI `RAW_URI` (M10), the header-form body check (M11), `bind_target` (M12) and, incidentally, the ASGI app-exception mask (M14).
- **Vacuous or weak checks**
  - `test_httpx_transport.py:56-74` wraps the whole scenario in `pytest.raises(InvalidFormatError)`. Any early `InvalidFormatError` would skip the remaining asserts.
  - In `test_http_acceptance.py:164`, the "conflicting forms" case is already a 400 because the request uses a stranger's key.
  - `test_errors.py:148` checks the test's own dict, not `errors._BY_CODE`.
  - `test_api_surface.py:145` (`_roundtrip_response`) is dead code.
  - `SealedRequest` members are not enumerated by the surface test.
- **Missing tests**
  - the two-thread lock tests (P1, P2);
  - encrypt-only **update** in both ORMs;
  - method-override stripping (P5), sendfile (P4) and `no-store` (P7).

### P25 — nit — A non-ASCII digit in `Content-Length` crashes the middleware — CONFIRMED
- **Where.** `asgi.py:195` and `wsgi.py:127`. `'²'.isdigit()` is true, and then `int('²')` raises `ValueError`.
- **Evidence.** `exp_asgi.py` M9 shows `ValueError` escaping, which the server answers with a 500. Most servers reject such a header before it reaches the app.
- **Fix.** Check `declared.isascii() and declared.isdigit()`.

### P26 — nit — The target fallback re-encodes the path — PLAUSIBLE
- **Where.** `asgi.py:52` and `wsgi.py:40`.
- **Failure.** When the server provides neither `raw_path` (ASGI) nor `RAW_URI`/`REQUEST_URI` (WSGI, for example wsgiref), `quote()` is applied to the decoded path. That changes `,;=@` and non-ASCII paths (a WSGI `PATH_INFO` is latin-1 "bytes-as-str", so `quote` encodes it as UTF-8 a second time). Valid clients then get a 400.
- **Fix.** Document the limitation in the README, which the "Target binding" rule asks for.

### P27 — nit — A store that raises an `XWingHPKEError` is mapped by that error's code, not to 503 — CONFIRMED (code)
- **Where.** `_server.py:140-145`. If a custom store raises, for example, `InvalidArgumentError`, the client gets 400. The rule is 503 for every store exception except `rng_failure`.
- **Fix.** The glue should mark store-originated exceptions, for example by chaining them into a dedicated wrapper, so that the middleware maps them to 503. A4 then maps only core errors.

### Checked and found sound (no finding)
- **No secret leaks.**
  - `repr`/`str` of `SecretKey`, `DataKey` and `Keyring` show only ids.
  - Handles have no attributes and an opaque `repr`.
  - `pickle` and `deepcopy` of keys and keyrings raise `TypeError` (`copy.copy` shares the handle and leaks nothing).
  - Core error messages carry only the code text.
  - `OpenedRequest.__repr__` shows only the body length.
  - Rejection logs carry the code or exception class only.
- **ASGI request side**
  - Body reads are bounded both by the declared length and while streaming (M7 is killed).
  - The target is `raw_path` plus `?query`. `raw_path` includes the mount and root prefix under uvicorn and Starlette `Mount`.
  - The header form with a body → 400.
  - Websockets are refused with close code 1008 where encryption is required.
- **ASGI response side**
  - `pathsend`, `zerocopysend`, `trailers`, `push` and `debug` are removed from the extensions.
  - `FileResponse` is sealed even when the server advertises `pathsend` or `zerocopysend` (`exp_m5.py`).
  - Unexpected response messages fail closed.
- **WSGI**
  - The `write()` callable, lazy `start_response` and `close()` on the result iterable are handled.
  - App exceptions propagate in both adapters.
- **Replay and status mapping**
  - The replay check runs strictly after authentication.
  - TTL `2w+1` is computed in the core and asserted in `test_custom_replay_store`.
  - Errors map to 400, 413, 503 and 500 as specified.
- **httpx**
  - Downgrade refusal works (M5 is killed).
  - A body on a bodyless method → `invalid_argument`.
  - The request stream is read in full before sealing.
- **DB adapters**
  - The AAD is `[table, column, *extra]` with context `xwing-hpke:db`, filled in at attach time. Copies made by `to_metadata` rebind.
  - `NULL` passes through. JSON `null` cannot be stored, because Python `None` is SQL `NULL`.
  - Garbage stored data raises.
  - Encrypt-only keyrings: inserts work; reads raise `UnknownKeyError`.
  - Updates work through SQLAlchemy Core `update()` and ORM `load_only`, and through Django `QuerySet.update()` and `only()` plus `save(update_fields=...)` (`exp_sa.py`, `exp_dj.py`).
  - Default model `repr`s show no plaintext (`<User object …>`, `Person object (1)`). Neither ORM has an attribute filter.
- **Packaging metadata** matches the overview: `License-Expression: LicenseRef-xwing-hpke-1.0`, the licence file, the `License :: Other/Proprietary License` classifier, a "Source-available" summary, and no "open source" anywhere.

---

## What Amendment A replaces in the Python code

| Item | Python code to delete or replace |
|---|---|
| A1 `Keyring::open` | `src/keyring.rs:241-265` (`keyring_open`: inspect, kind check, key lookup) |
| A2 `Keyring::add_text` | `src/keyring.rs:14-36` (`add_token`, `add_text`); the string branch of `keyring_new` (`src/keyring.rs:85-97`); `keyring_add_text` (`:140-143`). This fixes P16. |
| A3 `seal_text`/`open_text` | No Python code to replace. Expose them if Contract 02 adds them to the common surface. |
| A4 `ErrorCode::http_status` | The code→status mapping in `_server.Options.open` (`_server.py:140-145`). Store-originated errors still need P27. |
| A5 `replay_ttl_secs` | The TTL is not computed in Python today. The P1 fix (replay check moved out of the lock) must use it. |
| A6 generic `encode_aad` | `src/convert.rs:52-54` (the `Vec<&[u8]>` refs shim): a simplification only. |
| A7 `REJECTION_BODY`, `WELL_KNOWN_PATH` | `_server.py:18` (`KEYS_PATH`), `:22` (`BAD_REQUEST`); also the sealing-failure body `:26` (P15); and the hard-coded strings in tests. |
| A8 `public_keys_document` | `_server.Options.keys_document` (`_server.py:120-127`) |
| A9 `is_exempt_path` | `_server.Options.is_exempt` (`_server.py:95-96`) and its callers: `classify` (`:102`) and `asgi._refuses_websocket` (`asgi.py:148-150`). The inputs change to the raw path (`asgi.py:142,159`, `wsgi.py:99`). |
| A10 header lists | `_server.PLAINTEXT_VALIDATORS` (`_server.py:32-40`), `asgi._RESPONSE_HEADERS_REPLACED` (`asgi.py:42`), `wsgi._RESPONSE_HEADERS_REPLACED` (`wsgi.py:32`). New uses: override stripping in `asgi._decrypted_scope` (`asgi.py:208-219`) and `wsgi._decrypted_environ` (`wsgi.py:132-140`); the sendfile check in `asgi._ResponseBuffer._finish` (`asgi.py:85-104`) and `wsgi._respond` (`wsgi.py:142-172`). |
| A11 `wraps_response` | `_server.UNWRAPPED_STATUSES` (`_server.py:29`), `asgi.py:88`, `wsgi.py:161`, `http._UNWRAPPED_STATUSES` and `SealedRequest.open_response` (`http.py:21,46`), `httpx._open` (`httpx.py:66`) |
| A12 `is_media_type`, `is_encrypted_request` | `_server.media_type` (`_server.py:60-62`) and the BODY/HEADER decision in `Options.classify` (`_server.py:104-108`); `httpx._open` (`httpx.py:68`, plus the `media_type` import at `httpx.py:8`) |

---

## Acceptance checks 1–6

| # | Where | Gaps |
|---|---|---|
| 1. Common surface | `test_api_surface.py` enumerates exports in both directions and calls each one; `test_native_functions_are_all_used_by_the_package`. The surface matches §A, and aad/context coercion matches (bytes, str, list/tuple; anything else → `TypeError`). | `SealedRequest` members and the `xwing_hpke.errors` module are not enumerated. `_roundtrip_response` is dead code. |
| 2. Shared vectors | `test_vectors.py`: all 45 vectors (positive and negative, class and `.code`), plus 2 extra. | The `load_keyring` vectors go only through `from_text`, not through the glue parser behind `Keyring(str)` and `add_text` (P16). |
| 3. Error mapping | `test_errors.py`: one test per code. `rng_failure` is mapped through `error_from_code`, because the OS RNG cannot be made to fail from Python. | `test_every_code_has_exactly_one_class` is tautological (P24). |
| 4. HTTP adapters, real frameworks | `servers.py` and `test_http_acceptance.py` run every required case on FastAPI, Starlette and Flask. `test_asgi_raw.py` and `test_wsgi_raw.py` cover the edge cases. `test_httpx_transport.py` runs sync and async against ASGI and WSGI apps and a live uvicorn. Django runs behind the WSGI middleware. | The exempt test pins wrong semantics (P3). Unaddressed: ASGI validator stripping, 304, `raw_path` preference, app-exception propagation (P24). No test of method override, sendfile or `no-store` (unimplemented). WSGI is never run under a real server, and chunked bodies are untested (P12). |
| 5. DB | `test_sqlalchemy.py` and `test_django.py`: round trip, NULL, rotation, cross-column and cross-table copy, encrypt-only write plus refused read, garbage data, `aad_extra` (SQLAlchemy), Django lookup refusal. | No encrypt-only **update** test. No SQLAlchemy query refusal (P13). Two flaky assertions (P23). |
| 6. Gates and build | pytest at 100% lines and branches; ruff, format and mypy clean; the attribution check passes; the wheel exists and installs; the sdist builds and installs. | The suite is not reliably green (P23). Not re-run here: clippy, `maturin build --release` and instrumented glue coverage. The wheel content is wrong (P21), and the sdist rule is not met (P22). |

---

## Divergences from the rule sections

**"Cross-binding rules fixed during Stage 2"**

| Rule | Status |
|---|---|
| JSON helpers | Conform (`decrypt_json` also accepts bytes, which is an extension). |
| Bodyless methods | Conform. |
| Downgrade protection | Conforms for 204, 304, HEAD and ≥400. 205 is treated as encrypted, unlike A11 (P7). |
| Which requests are encrypted | Conforms, except that exempt paths short-circuit before the check (P3). |
| `max_body_bytes` | ASGI conforms. WSGI does not read streamed (chunked) bodies (P12). |
| Target | Conforms (`raw_path`, `RAW_URI`/`REQUEST_URI`). The fallback is lossy (P26), and the ASGI preference is untested (P24). |
| App errors propagate | Conform. WSGI is untested (P24). |
| Validators stripped | Conform for wrapped responses. ASGI is untested (P24). |
| Replay-store failures fail closed | Conform, except for a store that raises an `XWingHPKEError` (P27). |
| Logging | Conforms. |
| README `bytea` limitation | Missing (P20). |
| DB adapters | AAD and NULL conform. SQLAlchemy does not refuse queries (P13). Django has no `aad_extra`. §B fixes Django's AAD as `[db_table, column]`, so this is not a contract breach. It does mean Django users cannot add the extra AAD part that the threat model offers against row swapping, and no adapter in any binding supports a *per-row* AAD part. |

**"Rules from the Stage 2 reviews"**

| Rule | Status |
|---|---|
| Exempt paths | Diverges (P3). |
| Method override | Diverges (P5). |
| Response wrapping | Diverges (P7). |
| No plaintext bypass | Streaming and file responses are buffered and sealed. Sendfile headers diverge (P4). Hijack: ASGI has no equivalent beyond the removed extensions, and WSGI socket handles stay in the environ (P4, plausible). |
| Sealing failures | Diverges (P15). |
| Well-known path | Diverges (P9). |
| Clients never follow redirects | Diverges (P10). |
| Target binding | Conforms. The README limitation is missing (P20, P26). |
| Strict DB inputs | SQLAlchemy conforms. Django text diverges (P14). |
| Dialect scope in the README | Missing (P20). |
| Tests must kill mutants | Replay TTL, downgrade, fail-closed replay and the status binding conform. Target binding (ASGI) and validator stripping (ASGI) diverge. Exempt matching is pinned to the wrong behaviour. There are no method-override tests (P24). |
| Replay-store failures | Conform, apart from P27. |
| Locks and host callbacks | Diverges: two confirmed deadlocks (P1, P2) and no two-thread test. |
| Options | Diverges (P11). |
| ORM repr and encrypt-only | `repr` is clean, and updates are possible in both ORMs, but untested and undocumented. The SQLAlchemy exception text leaks plaintext (P6). |
| README | Diverges (P20). |
| Source distributions | Diverges in structure and in the LICENSE gate step (P22). It does build and install outside the repo. |

---

## Verdict

- **Blocks release (security or availability):**
  - P1 and P2: deadlocks that wedge the interpreter;
  - P3: an exemption that is too broad, and encrypted requests on exempt paths skipping decryption;
  - P4: a plaintext bypass through sendfile;
  - P5: method override;
  - P6: plaintext in SQLAlchemy exception text;
  - P7: response header rules;
  - P8: silent corruption under inner compression.
- **Blocks the Stage 2b gate (normative-rule divergences or Amendment A adoption; not exploitable on their own):** P9–P17, P20–P24.
- **Fix when convenient:** P18, P19, P25–P27.

---

## Re-review (round 2) — 2026-12-10

This round re-reviews the binding after the fix agent's pass over P1–P27, against the same contracts. It also covers:
- the Contract 01 A9 update: entries containing `#`, `?` or `//`, and paths containing `%25`, now fail closed;
- the Contract 02 §A rules added since round 1:
  - "Rules from the Stage 2 reviews": header lists, compression, ORM errors, `aad_extra`, 101, redirects, mutant-killing tests;
  - the five rules added after the Node re-review: downgrade, encrypt-only reads, `max_response_bytes`, keyring constructor order, header views and no escape hatches.

A round-1 finding is closed here only if a test kills a mutant that reverts its fix. Glue fixes are the exception: they are checked against the round-1 build instead. New findings are numbered P2-1 onward.

### Baseline (round 2)

| Gate | Result |
|---|---|
| Native module | Debug build `python/xwing_hpke/_native.abi3.so` (2026-12-10 00:28). It is newer than every glue and core source and was used as is; there was no rebuild. |
| `pytest --cov=xwing_hpke --cov-branch` | **549 passed**, 0 failed, in 55.6 s. Coverage 100%: 895 statements, 150 branches. |
| Coverage config | no `omit`, no `pragma`, no `skip` or `xfail` |
| `ruff check`, `ruff format --check` (python, tests, scripts) | clean, 44 files |
| `mypy python` | clean, 14 files |
| `scripts/check-attribution.sh` | OK |
| Glue coverage (the fixer claims 100% lines and 87.26% regions) | **not re-measured**: no instrumented build, because of the RAM limit |
| `scripts/gate-package.sh` (`CARGO_BUILD_JOBS=2`, `TMPDIR` in scratch) | **Passes** (exit 0, 15.8 s). `check_dist.py` reports `dist contents ok`. The wheel and the sdist each install into a fresh venv outside the repo and import every adapter (`smoke ok 0.1.0`). It was fast because the inherited `CARGO_TARGET_DIR` reused the warm `target/`. Log: `r2-gate.log`. |
| Standalone sdist install | **Passes.** My own `stage_sdist.py` + `maturin sdist` output (`r2-dist/xwing_hpke-0.1.0.tar.gz`) installed cold into a fresh CPython 3.12 venv: `CARGO_TARGET_DIR` unset, `CARGO_NET_OFFLINE=true`, `uv --no-cache`, run from a scratch directory. It took 2 min 12 s with a peak RSS of 359 MB. `smoke_installed.py` imports every adapter from site-packages. The sdist contains concrete manifest fields, an empty `[workspace]`, `vendor/xwing-hpke`, `Cargo.lock` and `LICENSE`. PKG-INFO has `License-Expression: LicenseRef-xwing-hpke-1.0` and `Classifier: License :: Other/Proprietary License`. Log: `r2-sdist-install.log`. |
| Repository files touched by the packaging runs | `Cargo.lock` and `bindings/python/LICENSE` hashed before and after: unchanged |

**Round-2 evidence scripts.** All are in `$SCRATCH/review-python/`. Run them with `bindings/python/.venv/bin/python -B <script>`.

| Script | Covers |
|---|---|
| `exp_deadlock2.py`, `exp_deadlock3.py` (round 1, re-run) | P1 and P2. Both now finish, printing `{'open': 4, 'add': 400}` and `{'err': 200000, 'read': 200000}`. |
| `r2_locks_old.py` | Runs the three `test_locks.py` scripts against the round-1 build in `venv3.13`. All three hit the 20 s faulthandler timeout, so the new test kills P1 and P2. |
| `exp_asgi.py`, `exp_m5.py`, `exp_wsgi.py`, `exp_dj.py`, `exp_keys.py`, `exp_atomic.py` (round 1, re-run) | P3, P4, P5, P7, P8, P9, P11, P12, P14, P16, P18: all now behave correctly. |
| `mutate2.py` → `mut2-w0.log`, `mut2-w1.log`, `mut2-x.log` | 82 mutants of the new code; the full suite runs with `-x` against each |
| `r2_sa.py` | P6 and P13 re-check, P2-1, the global-hook judgement |
| `r2_conditional.py` | P2-2 |
| `r2_newrules.py` | P2-3, P2-4, P2-6, P2-7, P2-8; encrypt-only reads |
| `r2_rowswap.py` | P2-5 |
| `r2_redirect.py` | downgrade and redirect: a plaintext 3xx is refused (the code is correct, but untested; see P2-9) |
| `r2_exempt.py` | A9 edge cases through both middlewares; P2-10 |
| `r2_dj.py` | P2-11 |
| `r2-stage/`, `r2-dist/`, `r2-gate.log`, `venv-r2-sdist/`, `r2-sdist-install.log` | packaging |

### Round-1 findings: status

"Killed by" names the first test that failed on a mutant reverting the fix, with the mutant ID from `mutate2.py` in brackets.

| ID | Status | Evidence |
|---|---|---|
| P1 | **Closed** | Glue `open_request` runs steps 1–4 under `with_read` (detached, lock released), then calls the Python store with no Rust lock held (`src/http.rs:200-215`). `test_locks.py::test_no_thread_deadlocks_on_a_keyring_lock[store]` hangs on the round-1 build (`r2_locks_old.py`). `exp_deadlock2.py` finishes. |
| P2 | **Closed** | Every guard now lives inside a `py.detach` closure, and `to_py` runs after the closure (`src/keyring.rs:59-74`, `:192`–`:272`). `take()` drops the guard before it builds the error (`src/http.rs:73-76`). `test_locks.py[errors]` and `[writes]` hang on the round-1 build. `exp_deadlock3.py` finishes. |
| P3 | **Closed** | Exemption is decided by A9 (`_server.py:184-186`), and an encrypted request is opened before exemption is considered (`_server.py:197-201`). Killed by `test_hardening.py::test_an_encrypted_request_to_an_exempt_path_is_still_decrypted` [S01], `::test_exempt_paths_match_on_segment_boundaries_only` [S02] and `::test_paths_that_could_escape_are_never_exempt` [A12, W02, W13]. In `r2_exempt.py`, all 24 edge cases match A9 in both middlewares: `/public/..#`, `/public/%2e%2e/admin`, `/public/%2E./admin`, `/public/..;/admin`, `/public/.;x/admin`, `%2f`, `%5c`, `\`, `%252e`, `#`, `//public/x`, DEL and non-ASCII all give 400; `/publicity` and `/healthcare` are not exempt. |
| P4 | **Closed** | A sendfile header gives 500 [S07, `test_a_sendfile_header_turns_the_response_into_a_500`]. The ASGI unbuffered extensions are removed [A07]. `gunicorn.socket` and `werkzeug.socket` are removed [W04, W05]. In `exp_wsgi.py`, Flask `X-Sendfile` gives 500. Residual risk: P2-7 (`wsgi.websocket`). |
| P5 | **Closed for the exact header names** | Killed: [A03], [A05], [A06], [W06], [W08] (`test_every_stripped_request_header_is_removed_from_an_encrypted_request`). Residual: the `_` spellings, P2-4. |
| P6 | **Partly closed** | The hook is killed by `test_a_failed_bind_never_puts_plaintext_into_the_exception` [Q01, Q02]. Q03 survives but is equivalent: once `params` is `None`, `hide_parameters` makes no difference to the text. Residual leak: **P2-1**. |
| P7 | **Closed** | Wrapped and unwrapped responses are stripped, and both get `no-store`. Killed: [S09], [S10], [S11], [S12 `etag`], [S13 `repr-digest`], [S14 `accept-ranges`], [S15]. In `exp_asgi.py` M7, HEAD now has no ETag and has `cache-control: no-store`. A 205 is unwrapped (A11). |
| P8 | **Closed** | `Accept-Encoding` is stripped [A04, W07], and a non-identity `Content-Encoding` gives 500 [S16]. `test_compression.py` uses the real Starlette and Django GZip middleware. In `exp_asgi.py`, M10 returns JSON again. |
| P9 | **Closed** | 405 with `Allow: GET, HEAD` [S03]. |
| P10 | **Closed** | `Location` is moved to `extensions["xwing_hpke_location"]` [H02, H06]. A plaintext 3xx is refused (`r2_redirect.py`), but untested (P2-9). |
| P11 | **Closed** | Options are validated at construction [S21, S22, S23, S27]. Residual: P2-10 (nit). |
| P12 | **Closed** | Chunked bodies are read when `wsgi.input_terminated` is set [W10, W11, W12]. `test_real_wsgi_server.py` uses werkzeug `make_server` and sends a real chunked body. `exp_wsgi.py`: chunked gives 200. |
| P13 | **Closed** | [Q04, Q05]. In `r2_sa.py` Q6, `==`, `!=`, `in_`, `like`, `order_by(desc)`, the reflected form and `update().where(col == …)` raise `InvalidArgumentError`. `== None`, `!= None` and `is_(None)` build. |
| P14 | **Closed** | [D03, B01]. No `to_python` coercion remains. |
| P15 | **Closed** | A sealing failure gives a plaintext 500 with `REJECTION_BODY` for any exception [S18, S19]. |
| P16 | **Closed** | The glue calls `Keyring::add_text`, which is atomic and processes wrapped keys last. `exp_atomic.py` leaves 0 keys; `test_keyring_text.py`. The new constructor-order rule is a separate divergence: P2-6. |
| P17 | **Closed** | `keyring_open` calls the core `Keyring::open` (`src/keyring.rs:262-275`). |
| P18 | **Closed** | `int.__repr__` (`src/convert.rs:36-42`). In `exp_keys.py`, `Color.RED` encodes as `1`. `test_int_subclasses_in_an_aad_list_encode_as_plain_decimal`. |
| P19 | **Closed** | Every core call runs inside `py.detach`. Two GIL-release tests in `test_locks.py`. |
| P20 | **Partly closed** | Every required README section is present, but the README makes two false security statements: P2-2 (`If-*` headers) and P2-5 (`aad_extra`). |
| P21 | **Closed** | `check_dist.py` (run by the gate) asserts there is no bytecode and no root `LICENSE`, and that the licence is under `dist-info/licenses/`. The gate passes. |
| P22 | **Closed** | `stage_sdist.py` produces concrete manifest fields, an empty `[workspace]`, the core vendored from `cargo package`, a pruned `Cargo.lock` and `LICENSE` (contents of `r2-dist/` checked). The gate regenerates `LICENSE` itself. |
| P23 | **Closed** | The Django check uses the decoded bytes, and the SQLAlchemy check searches for `@`, which is not in the base64url alphabet. A residual 1-in-15,000 flake remains (P2-9). |
| P24 | **Mostly closed** | 77 of 82 mutants are killed. The round-1 survivors are all killed now: M1 [A01], M2 [S11–S14], M6 [S09, S10, H04] and M13 [X01, `test_application_exceptions_are_not_masked[wsgi]`]. The new survivors are listed under P2-9. |
| P25 | **Closed** | [A14]. |
| P26 | **Accepted as documented** | See "Design choices" below. Pinned by `test_without_a_raw_path_the_decoded_path_is_quoted_again`. |
| P27 | **Closed** | `_GuardedStore` [S05, S06]. |

### Mutation run (round 2)

There are 82 mutants: 80 in `mutate2.py` and 2 more (X01, X02) in `mut2-x.log`. Each mutant was applied to a scratch copy of the package, loaded through `PYTHONPATH`, and the whole suite was run with `-x`.

**77 killed, 5 survived.**

| Mutant | What it does | Verdict |
|---|---|---|
| H05 | The httpx transport accepts a plaintext **3xx** (the threshold changes from `>= 400` to `>= 300`) | **Real gap.** Downgrade refusal is on the contract's mutant-killing list. P2-9. |
| S24 | `max_body_bytes` off by one | Real gap: there is no test at exactly the limit. P2-9. |
| A13 | The `PQE-Request` header is forwarded to the app | Real gap, low impact (the header only carries ciphertext). P2-9. |
| Q03 | The hook stops setting `hide_parameters` | Equivalent: `params = None` already keeps values out of the text. |
| B02 | The JSON error message quotes the exception text | Near-equivalent: `json` messages name only types, or `nan`/`inf`. |

The contract's mutant-killing list is replay TTL `2w+1` (S25), target binding, validator stripping, exempt-path matching, downgrade refusal, method-override stripping and fail-closed replay. All of these mutants are killed except H05:
- target binding: A01, A02, W01, W03, H03, H07, S20;
- validator stripping: S11–S14;
- exempt-path matching: S01, S02, A12, W13;
- downgrade refusal: H01, H04, T01;
- method-override stripping: A05, W06;
- fail-closed replay: S04–S06, S26.

### New findings (round 2), most severe first

#### P2-1 — important — SQLAlchemy: a bind failure on a *plain* column still puts encrypted-column plaintext into the exception — CONFIRMED (`r2_sa.py` Q2, Q2b)
- **Where.**
  - `python/xwing_hpke/sqlalchemy.py:32-42`: `_hide_parameters` acts only when `context.original_exception` is an `XWingHPKEError`.
  - `README.md:91-93` says "so plaintext never reaches exception messages".
- **Failure.**
  - SQLAlchemy runs every bind processor in the statement before it executes anything. If a processor that is not xwing-hpke's fails, the `StatementError` carries the *unprocessed* parameters. Those include the plaintext of every encrypted column in the row. Example: a `DateTime` given a `str` on SQLite.
  - The ORM flush and the Core insert both show it:
    ```text
    (builtins.TypeError) SQLite DateTime type only accepts Python datetime and date objects as input.
    [SQL: INSERT INTO users (ssn, meta, "when", nick) VALUES (?, ?, ?, ?)]
    [parameters: [{'when': '2026-01-01', 'ssn': '123-45-6789', ...
    ```
  - `.params` holds the same values. This is the round-1 P6 leak with a different trigger. A typo in an unrelated column of the same model sends SSNs to the error tracker.
  - Only the bind phase is affected. A database error after binding (`IntegrityError`, Q3) shows ciphertext, and so does echo logging (Q4).
- **Fix.** In the hook, also hide the parameters when the failure happened before execution (`context.execution_context is None`, so the parameters are unprocessed) and the statement binds an xwing-hpke-typed column. One way: record the `(table, column)` pairs in `_attached` and match them against the parameter keys. A simpler way: hide the parameters of every bind-phase `StatementError`, which only ever carries unprocessed values. Keep `hide_parameters=True` as advice, but the adapter itself must close this leak (Contract 02 §A).
- **Killing test.** Insert a row with `ssn=PLAINTEXT` and an invalid `DateTime`, through the ORM and through Core. Assert that `PLAINTEXT` appears nowhere in `str`, `repr`, the formatted traceback or `.params`.

#### P2-2 — important (cross-binding; a gap in A10) — Conditional request headers are not stripped: a 304/200 oracle on encrypted responses — CONFIRMED (`r2_conditional.py`)
- **Where.**
  - `crates/xwing-hpke/src/http.rs:41-50`: `STRIPPED_REQUEST_HEADERS` has `range` and `if-range`, but not `if-none-match`, `if-modified-since`, `if-match` or `if-unmodified-since`.
  - Python uses the list unchanged (`_server.py:49`).
  - `README.md:60` says "`If-*` … headers … are removed from encrypted requests". That is false.
- **Failure.**
  - Request headers are not authenticated. An on-path party adds `If-None-Match: "<md5 of a guessed body>"` to a client's encrypted GET.
  - With Django's stock `ConditionalGetMiddleware` (ETag = md5 of the body), the status that is visible on the wire answers the guess:
    ```text
    attacker guesses b'{"approved":true}': wire status 200  -> client got 200 body=b'{"approved":false}'
    attacker guesses b'{"approved":false}': wire status 304  -> client got 304 body=b''
    ```
  - Low-entropy answers are fully disclosed. `If-Modified-Since` lets the attacker binary-search a hidden `Last-Modified`. werkzeug `make_conditional` (Flask `send_file`) and Starlette `StaticFiles` behave the same way.
  - The threat model says the middleware strips "the dangerous ones".
- **Fix.**
  - Add the four conditional headers to A10 `STRIPPED_REQUEST_HEADERS`. Python reads the list from `_native`, so it then needs no code change.
  - Legitimate clients lose nothing, because `ETag` and `Last-Modified` never reach them.
  - Until the list changes, correct `README.md:60`. Raise this with the coordinator for all three bindings.
- **Killing test.** Send an encrypted GET with an injected `If-None-Match` equal to the app's ETag, using Django `ConditionalGetMiddleware`. Expect a sealed 200, never a 304.

#### P2-3 — important — `max_response_bytes` is missing (new rule) — CONFIRMED (`r2_newrules.py` N1)
- **Where.**
  - `_server.py:143-182` (`Options`);
  - `asgi.py:72-99`: `_ResponseBuffer` appends without a limit;
  - `wsgi.py:164-177`: `chunks.extend(result)` has no limit.
- **Failure.** `XWingHPKEMiddleware(app, ring, max_response_bytes=…)` raises `TypeError` in both adapters. Responses to encrypted requests are buffered without bound. Anyone holding the public key can make the server hold any large streamed or file response in memory, which is exactly what the rule bounds.
- **Fix.**
  - Add the option with a 16 MiB default and validate it at construction, as `max_body_bytes` is.
  - ASGI: count bytes while buffering. On overflow, stop buffering, send a plaintext 500 with `REJECTION_BODY`, and log.
  - WSGI: count bytes while iterating; on overflow, `close()` the iterable and return the same 500.
- **Killing test.** For both adapters:
  - a streamed response of `max_response_bytes + 1` bytes gives a 500 with `REJECTION_BODY`;
  - a response of exactly `max_response_bytes` is sealed;
  - bad values for the option raise at construction.

#### P2-4 — important — `_` spellings of stripped request headers survive the ASGI middleware (header views) — CONFIRMED (`r2_newrules.py` N3)
- **Where.** `asgi.py:44-46` and `asgi.py:199`: the match is on exact lower-case names.
- **Failure.**
  - h11 and httptools accept `_` in header names. `x_http_method_override: DELETE`, `accept_encoding: gzip` and `x_original_url: /admin` pass through the ASGI middleware unchanged.
  - Any ASGI-to-WSGI bridge folds `-` and `_` into the same `HTTP_*` key. Flask under `asgiref.wsgi.WsgiToAsgi`, behind the ASGI middleware, receives:
    ```json
    {"HTTP_X_HTTP_METHOD_OVERRIDE": "DELETE", "HTTP_ACCEPT_ENCODING": "gzip", "HTTP_RANGE": null, "HTTP_X_ORIGINAL_URL": "/admin"}
    ```
    (`range` has no `_` form; it was sent as is and was stripped.)
  - This is the round-1 P5 issue returning through another view of the headers. The rule "Every header view is cleaned" applies.
  - Not affected: Django's own ASGI handler (it drops names containing `_`, `django/core/handlers/asgi.py:94`) and the WSGI middleware (it filters environ keys after the fold).
- **Fix.** Compare `name.lower().replace(b"_", b"-")` against the stripped set, or drop every header name containing `_` from encrypted requests, as Django and gunicorn do.
- **Killing test.** Send each stripped header in its `_` spelling through `WsgiToAsgi` or a raw ASGI scope. The app sees none of them.

#### P2-5 — important (documentation of a security property) — The README says `aad_extra` rejects row swapping; it does not — CONFIRMED (`r2_rowswap.py`)
- **Where.** `README.md:97-99`: "Without it, ciphertext copied between rows of the same column still decrypts; with it the row-swapping attack is rejected."
- **Failure.**
  - `aad_extra` is fixed per column, so every row of the column shares it. With `aad_extra=["tenant-1"]`, copying row 2's ciphertext into row 1 gives `row 1 now decrypts to: MALLORY-IBAN`.
  - Contract 02 §A requires the README to state the opposite. The threat model lists row swapping as not protected.
  - A user who follows the README trusts a protection that does not exist.
- **Fix.** Rewrite the paragraph:
  - `aad_extra` separates columns and configurations;
  - ciphertexts can be swapped between rows of the same column, with or without `aad_extra`;
  - per-row AAD is not in v1.
- **Killing test.** A test that swaps ciphertexts between two rows of the same `aad_extra` column, asserts that the swap decrypts, and is referenced from the README. This pins the documented limitation.

#### P2-6 — minor — `Keyring([...])` does not keep argument order, and the joined text is not `Zeroizing` (new rule) — CONFIRMED (`r2_newrules.py` N2)
- **Where.** `src/keyring.rs:19-39` (`split_items`) and `:99-112`.
- **Failure.**
  - Key objects are added first, in order, and all the text items follow as one `add_text` call. `Keyring([sk_a.to_text(), sk_b])` makes **B** primary; the contract requires **A**.
  - `DataKey` objects are added before the text instead of after everything else.
  - The text items are collected into a plain `Vec<String>` and joined into a plain `String`, not a `Zeroizing<String>`.
- **Fix.**
  - Walk the items in argument order. Append each item's text form to one `Zeroizing<String>`; for key objects, use the core `to_text()`, which is already `Zeroizing`.
  - Call `add_text` once, then add the `DataKey` objects, all in a fresh ring. The constructor is already atomic.
- **Killing test.**
  - `Keyring([text_a, obj_b]).primary_public_key.id == a.id`, and `Keyring([obj_b, text_a])` gives B.
  - `public_keys` order follows the arguments.
  - `DataKey` objects are added after wrapped tokens.

#### P2-7 — minor — Upgrades are not refused before the app runs (no escape hatches) — CONFIRMED; `wsgi.websocket` PLAUSIBLE
- **Where.**
  - `_server.py:188-201` (`classify`);
  - `_server.py:264-265`: a 101 is refused only after the app has run.
- **Failure.**
  - In both adapters, an encrypted GET with `Upgrade: websocket` and `Connection: Upgrade` runs the app (`r2_newrules.py` N4: app ran, status 200). The new rule requires refusal before the app runs.
  - On WSGI, gevent-websocket completes the handshake before the app runs and hands it `environ["wsgi.websocket"]`, a raw channel. The middleware does not remove it. It is not installed here, so this part is PLAUSIBLE.
  - ASGI `http` scopes cannot switch protocols. WebSocket scopes are already refused unless the path is exempt.
- **Fix.**
  - For BODY and HEADER plans, refuse with 500 when `Upgrade` is present, or when `Connection` contains `upgrade`, before calling the app.
  - Add `wsgi.websocket` to `_SOCKET_HANDLES`.
  - Keep the 101 check as a backstop.
- **Killing test.** An encrypted request with `Upgrade` gets 500 and the app is never called, in both adapters.

#### P2-8 — minor — 103 Early Hints make the request fail instead of being suppressed — CONFIRMED (`r2_newrules.py` N5)
- **Where.**
  - `asgi.py:36-42`: `http.response.early_hint` is not in `_UNBUFFERED_EXTENSIONS`;
  - `asgi.py:92`: unknown message types raise.
- **Failure.** A server that advertises `http.response.early_hint` (Hypercorn does) keeps advertising it to the app. Starlette's `request.send_early_hints()` then sends the message, and the buffer raises `RuntimeError: unsupported ASGI message 'http.response.early_hint' on an encrypted request`, so the whole encrypted request fails. The new rule says interim 1xx responses are *suppressed*.
- **Fix.** Remove `http.response.early_hint` from the extensions the app sees. In `_ResponseBuffer`, ignore `http.response.early_hint` messages instead of raising.
- **Killing test.** The scope advertises the extension and the app calls `send_early_hints`. The result is a sealed 200, and no early-hint message reaches the server's `send`.

#### P2-9 — minor — Test gaps from the round-2 mutation run
- **Surviving mutants.**
  - **H05.** The client accepts a plaintext 3xx. The code refuses it (`r2_redirect.py`: a forged `302 Location: https://evil.example/steal` raises `InvalidFormatError` for GET and POST), but no test fails when that refusal is removed. Every redirect test uses an *encrypted* 3xx. Downgrade refusal is on the contract's mutant-killing list.
  - **S24.** There is no test at exactly `max_body_bytes`, for either declared or streamed bodies.
  - **A13.** No test asserts that the `PQE-Request` header is absent from the decrypted request.
- **Vacuous check.** `test_sqlalchemy.py:308-312` (`test_other_statement_errors_keep_their_parameters`) asserts `"[parameters" in str(…) or "[SQL" in str(…)`. The second condition is always true.
- **Rare flake.** `test_sqlalchemy.py:90` asserts `b"png" not in bytes(photo)`. That is 3 fixed bytes in about 1.1 KB of random ciphertext: p ≈ 7·10⁻⁵ per run, or 1 in about 15,000.
- **Missing.** Tests for P2-1 through P2-8.
- **Fix.**
  - Add a plaintext 301, 302, 303, 307 and 308 with `Location`, each expected to raise `InvalidFormatError`.
  - Add tests at exactly the limit and one byte over it.
  - Assert that `PQE-Request` is absent.
  - Replace the vacuous assertion.
  - Search for a longer plaintext marker.

#### P2-10 — nit — Exempt entries that can never match are accepted — CONFIRMED (`r2_exempt.py`)
- **Where.** `_server.py:163`.
- **Failure.** `exempt_paths=["/a//b"]`, `["/a#b"]` and `["/a?b"]` are accepted. Under A9 they match nothing, so a typo silently disables an exemption.
- **Fix.** Raise `InvalidArgumentError` for entries containing `//`, `#` or `?`.
- **Test.** Extend `test_options.py`.

#### P2-11 — nit — Django `filter(field=None)` raises; SQLAlchemy `== None` works — CONFIRMED (`r2_dj.py`)
- **Where.** `django.py:182-187`.
- **Failure.** Django resolves `field=None` through the `exact` lookup before turning it into `isnull`, so `filter(ssn=None)` raises `InvalidArgumentError`. `filter(ssn__isnull=True)` works. The two ORMs are inconsistent.
- **Fix.** Allow `exact` only when the right-hand side is `None` (a custom lookup), or document `__isnull`.

#### P2-12 — nit (design note; contract-compliant) — Unwrapped responses keep the plaintext `Content-Type`
- **Where.** `_server.py:266-268`.
- **Failure.** A HEAD answer shows the content type that the GET answer hides inside the envelope. `exp_asgi.py` M7 shows `content-type: text/plain; charset=utf-8` on HEAD.
- **Fix.** This is a cross-binding decision for the contract: drop `Content-Type` from unwrapped responses to encrypted requests, or record that it is accepted metadata.

### Design choices the coordinator asked about

1. **The SQLAlchemy `handle_error` hook is engine-global once imported. Acceptable, but not sufficient.**
   - It acts only when the original exception is an `XWingHPKEError`.
   - An unrelated engine and table keep their parameters and `hide_parameters=False` (`r2_sa.py` Q5).
   - The cost per error is negligible.
   - A class-level listener reaches every `Engine`, including `AsyncEngine`'s sync engine.
   - It does not cover bind failures that start in other columns (P2-1).
   - The test that pins "unrelated errors are untouched" is vacuous (P2-9).
2. **httpx moves `Location` into `response.extensions`. Acceptable.**
   - httpx follows a redirect whenever a `Location` header is present, so removing the header is the only way a transport can stop it.
   - The status and body stay authenticated. `Location` is not authenticated, and the caller decides what to do with it.
   - The README documents this.
   - The cost: `response.headers["location"]` is gone and `next_request` is `None`.
   - A plaintext 3xx is refused, but untested (P2-9, H05).
3. **P26 documented rather than fixed. Acceptable.**
   - The fallback is used only when the server provides no raw target. uvicorn, Hypercorn, Daphne, gunicorn, werkzeug, mod_wsgi and uWSGI all provide one; wsgiref does not.
   - Re-quoting can only make the server's target differ from the client's, which gives a 400: it fails closed.
   - For exemptions, `quote()` keeps segment boundaries and turns every literal `%` into `%25`, which A9 refuses. The fallback therefore never widens an exemption.
4. **A missing or invalid WSGI `Content-Length` gives 400. Acceptable.**
   - PEP 3333 forbids reading without a length unless `wsgi.input_terminated` is set. De-chunking servers set it; this is tested with a real werkzeug server.
   - 411 would be more precise, but Contract 00 §8 maps request failures to 400, 413 and 503.
   - An invalid value such as `²` gives 400 [W09].
5. **101 is refused only for status 101, and unwrapped responses keep their `Content-Type`.**
   - The 101 check is a correct backstop: no other 1xx can switch protocols.
   - The new rule needs upgrades refused *before* the app runs (P2-7) and early hints suppressed (P2-8).
   - Keeping `Content-Type` on unwrapped responses complies with A10 and A11, but leaks a little metadata on HEAD (P2-12).

### Divergences (round 2)

| Rule (Contract 02 §A) | Python, round 2 |
|---|---|
| Exempt paths (A9; exemption only allows plaintext; well-known path) | Conforms (`r2_exempt.py`; S01, S02, S03 killed). Nit: P2-10. |
| Request headers (A10) and never upgrading | The exact names conform. The `_` spellings diverge (P2-4). Conditional headers are a contract gap (P2-2). Upgrades: P2-7. |
| Response wrapping (A11, stripping, `no-store`) | Conforms. |
| No plaintext bypass, no escape hatches | Sendfile gives 500. Extensions and socket handles are removed. Streaming and file responses are buffered and sealed. Diverges for `Upgrade` and `wsgi.websocket` (P2-7) and for 103 (P2-8). |
| Sealing failures | Conforms. |
| Clients never follow redirects; downgrade protection | Conforms. The plaintext-3xx refusal is untested (P2-9). |
| Target binding | Conforms. The fallback is documented. |
| Raw writes, one module instance | Node only. |
| Strict DB inputs; dialect scope in the README | Conforms. |
| Compression | Conforms. |
| No plaintext in ORM errors | **Diverges (P2-1).** Django is clean: its errors do not carry parameters. |
| `aad_extra` in every ORM | Implemented and tested in both ORMs. The README statement is wrong (P2-5). |
| Tests must kill mutants | Every listed behaviour is killed except downgrade for 3xx (H05, P2-9). |
| Replay-store failures; locks and host callbacks | Conforms. The two-thread tests fail on the round-1 build. |
| Options | Conforms, except `max_response_bytes` (P2-3) and P2-10. |
| ORM `repr`, encrypt-only insert, update and read (`unknown_key`) | Conforms (`exp_dj.py`; `r2_newrules.py` N6; tests in both ORMs). |
| `max_response_bytes` | **Diverges (P2-3).** |
| Keyring constructor order | **Diverges (P2-6).** |
| Every header view is cleaned | **Diverges (P2-4).** |
| README | Every section is present. Two false statements (P2-2, P2-5). |
| Source distributions build outside the repo | Conforms (gate, and a cold standalone install). |

### Verdict (round 2)

- **Round-1 findings.**
  - P1–P5, P7–P19 and P21–P25 are closed and mutation-checked. P27 is closed. P26 is accepted as documented.
  - P6 is only partly closed (P2-1). P20 is reopened in part (P2-2, P2-5). P24 has new survivors (P2-9).
- **Blocks release:**
  - P2-1: plaintext in SQLAlchemy errors;
  - P2-2: conditional-header oracle. It needs a core A10 change for all bindings, plus the Python README;
  - P2-3: unbounded response buffering;
  - P2-4: header views;
  - P2-5: a false security claim in the README.
- **Blocks the gate:** P2-6, P2-7, P2-8, P2-9.
- **Fix when convenient:** P2-10, P2-11, P2-12.

## Re-review (round 3) — 2026-12-10

This round re-reviews the binding after the fix agent's pass over P2-1 to P2-11 (P2-12 is accepted as is). It also checks the rules applied since round 2:
- Contract 02 §A, from "Keyring constructor order" to the end;
- Contract 01 A10 (conditional headers and `pqe-request` in the stripped list) and A13 (`is_stripped_request_header`).

A P2 finding is closed here only if a mutant that reverts its fix is killed. Glue fixes are the exception: they are checked by experiment. New findings are numbered P3-1 onward. Scripts are in the reviewer's scratch directory (`r2_*.py`, `r3_*.py`, `mutate3.py`, `mutate2b.py`).

### Baseline (round 3)

| Check | Result |
|---|---|
| `pytest --cov=xwing_hpke --cov-branch` | **705 passed** in 80.8 s. 100% of 945 statements and 172 branches. No `pragma`, `omit`, `skip` or `xfail` in `python/`, `tests/` or `pyproject.toml`. |
| `ruff check`, `ruff format --check` | Pass (45 files). |
| `mypy --strict python/xwing_hpke` | Pass (14 files). |
| `cargo clippy -p xwing-hpke-python -- -D warnings` | Pass. |
| `scripts/check-attribution.sh` | OK. |
| Glue coverage | Reproduced from the fix agent's instrumented build (`target/py-cov/debug/lib_native.so` with `target/py-cov/crypt.profdata`, via `llvm-cov report`; no rebuild). **707/707 lines**, 125/125 functions, **1403 regions with 183 missed (86.96%)**. See "Glue regions" below. |
| `scripts/gate-package.sh` | **Green** in 82 s (warm `target/`). The wheel and the sdist install and import outside the repository. `check_dist.py` asserts that the sdist's `[profile.release]` equals the workspace's (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`). |
| Repo unchanged by the review | SHA-256 of 11,962 files (outside `target/`, `.venv`, `node_modules`) before and after the gate. Nothing under `bindings/python` changed, and the regenerated `LICENSE` is byte-identical. The only differences are Node `dist/`/coverage files and Ruby `.so` files written by other tracks running at the same time. |

### Round-2 findings: status

| ID | Status | Evidence |
|---|---|---|
| P2-1 | **Closed** | `r2_sa.py` Q1, Q2, Q2b: no plaintext in the message or in `params`. RQ1 (bind-phase hiding removed) is killed by `test_a_bind_failure_on_a_plain_column_never_puts_encrypted_plaintext_into_the_error`. `r3_rq2.py`: every XWingHPKEError that reaches `handle_error` does so in the bind phase (ORM bulk insert, Core `executemany`, `insert().returning()`); failed reads raise `UnknownKeyError` directly and never reach the hook. Side effect: P3-3. |
| P2-2 | **Closed** | The oracle is gone in every setup tried, **even with the real ETag** (the attacker's best case); without the middleware the same request gives 304/412. `r3_conditional.py`: Starlette `StaticFiles` with `If-None-Match`, `If-Modified-Since: 2100` and `if_none_match` gives 200 (control 304). Django `ConditionalGetMiddleware` GET with `If-None-Match` gives 200 (control 304), and with a wrong `If-Match` gives 200 (control 412). Flask under `WsgiToAsgi` with `if_none_match` gives 200 (control 304). `r2_conditional.py`: both guesses give 200. Mutants R01, RA7 and RW5 are killed. |
| P2-3 | **Closed**, residual P3-2 | `r3_limits.py`, limit 16: on ASGI, 16 bytes give a sealed 200; 17 bytes, streamed or in one chunk, give exactly one plaintext 500 (one `start`, one `body` sent to the server). WSGI iterables behave the same, and `write()` overflow gives 500. R08, R09, R13, RA4, RA5, RW2 and RW3 are killed. |
| P2-4 | **Closed** | `r2_newrules.py` N3: Flask under `WsgiToAsgi` sees none of the `_` spellings. `r3_r02.py`: `content_type`, `content_length` and `transfer_encoding` are removed too. RA7 is killed; R02 survives (P3-4). |
| P2-5 | **Closed** | README lines 103–107 now say `aad_extra` does not prevent row swaps, which matches `r2_rowswap.py`. |
| P2-6 | **Closed** | `r2_newrules.py` N2: `[textA, objB]` gives primary A and `[objB, textA]` gives B. `Keyring(str)`, `Keyring([str])` and `from_text` agree on `""`, whitespace, newline separators, duplicates and `pk + sk`. The joined text is `Zeroizing<String>`, and `SecretKey::to_text` returns `Zeroizing`. Test: `test_keyring_text.py:106`. Nits: P3-6. |
| P2-7 | **Closed** | `r2_newrules.py` N4: an encrypted GET with `Upgrade` gives 500 before the app runs, on ASGI and WSGI. `wsgi.websocket` is removed. R04–R07, RA6, RW1 and RW4 are killed. |
| P2-8 | **Closed** | `r2_newrules.py` N5: 200. RA1 (extension advertised), RA2 (raise) and RA3 (forwarded to the server) are killed. |
| P2-9 | **Closed** | H05 is killed by `test_a_forged_plaintext_redirect_is_refused_by_the_client[GET-301]`. S24 (R14, R15) and A13 (R03) are killed. The vacuous assertion is replaced (`test_sqlalchemy.py:313` requires `[parameters` and `[SQL: select ?]`). The flake marker is 5 bytes (`\x00\x01png`, p ≈ 10⁻⁹). Tests for P2-1 to P2-8 are present. |
| P2-10 | **Closed** | `r2_exempt.py`: `/a//b`, `/a#b`, `/a?b` and `''` are rejected at construction. R12 is killed. (`/public/x?q` gives ASGI 400 and WSGI 200 only because httpx's `ASGITransport` puts the query into `raw_path`; uvicorn does not.) |
| P2-11 | **Closed** | `filter(ssn=None)` gives 1 and `exclude(ssn=None)` gives 2; `filter(ssn='a')` and `get_or_create(ssn='a')` raise `InvalidArgumentError`. RD1 and RD2 are killed. |
| P2-12 | Accepted | As agreed with the coordinator. |

### Mutation run (round 3)

Method as in round 2: a scratch copy of the package shadowed through `PYTHONPATH`, then the whole suite with `-x`.

- **New code** (`mutate3.py`): 34 mutants, **31 killed, 3 survived**.
- **Round-2 set, re-anchored** (`mutate2b.py`): 73 mutants. That is the 71 whose anchors still match, plus S03 and S04 re-anchored. A03–A06, A13 and W05–W08 are superseded by R01–R03, RA7 and RW4–RW6. Result: **71 killed, 2 survived**. The survivors are Q03 and B02, the same equivalent mutants as in round 2, so there are no regressions.

| Survivor | What it does | Verdict |
|---|---|---|
| R02 | `drops_request_header` stops folding `_` for `content-type`, `content-length` and `transfer-encoding` | Real gap, low impact (P3-4). Starlette treats `content_type` as an unrelated header, and Werkzeug ignores `HTTP_CONTENT_TYPE`. |
| RW6 | WSGI keeps the outer `CONTENT_TYPE` | Real gap, low impact (P3-4). When the decrypted request has no inner content type, the app would see `application/vnd.xwing-hpke`. |
| RQ2 | The hook's `isinstance(…, XWingHPKEError)` branch is removed | **Equivalent** on SQLAlchemy 2: `r3_rq2.py` shows no XWingHPKEError reaches the hook outside the bind phase. |
| Q03 (round-2 set) | The hook stops setting `hide_parameters` | Equivalent, as in round 2: `params = None` already keeps values out of the text. |

### Glue regions (183 missed of 1403)

Every missed region is the early-return arm of a `?`. None continues with partial state: each one returns the error to Python.

| File | Missed | What they are |
|---|---|---|
| `lib.rs` | 133 | All in the one `#[pymodule]` function, after each `add_function`/`add`. They run only if module initialisation itself fails. Not reachable in practice. |
| `keyring.rs` | 30 | Reachable and untested: <ul><li>`:18`/`:19`: non-iterable input, or an iterator that raises;</li><li>**`:90`**: `str` with a lone surrogate (P3-1);</li><li>`:101`: a `DataKey` that fails to add inside the constructor (atomic, but untested);</li><li>`:249`;</li><li>**`:286`**: `encrypt_json` output with a lone surrogate (P3-1);</li><li>`:302`/`:304`: `decrypt_json` failure propagation.</li></ul> The rest (`set_item`, `PyList::new`, `import json`) are not reachable in practice. |
| `keys.rs` | 15 | <ul><li>`blob(aad)?`/`blob(context)?` in six functions: bad AAD types give `TypeError` before any crypto;</li><li>`:74`, `:187`, `:230`: core seal errors (RNG failure only).</li></ul> |
| `convert.rs` | 5 | <ul><li>`:26`: an AAD string with a lone surrogate. The AAD is not secret by design.</li><li>`:38`/`:39`: an int over 4,300 digits gives `ValueError` without the number.</li><li>`:54`/`:55`: errors from iterating an AAD list.</li></ul> |

Two of the missed regions are reachable, untested **and** security-relevant: `keyring.rs:90` and `keyring.rs:286`. Both are P3-1. Tests for `:101` (constructor atomicity when a data key fails) and for `decrypt_json` failures would close cheap gaps toward Node's 100%.

### New findings (round 3), most severe first

#### P3-1 — minor — A lone surrogate puts secret key text or plaintext into a `UnicodeEncodeError` (`args`, `repr`, pickle) — CONFIRMED (`r3_surrogate.py`, `r3_glue_paths.py`)
- **What.** The glue converts a Python `str` to UTF-8 with PyO3's extraction. For a string containing a lone surrogate, that raises Python's `UnicodeEncodeError`. Its `.object` (`args[1]`) is the **whole input string**.
- **Key text.** The full key text, including every key in the string, ends up in the error from:
  - `Keyring(str)` (`src/keyring.rs:90`);
  - `Keyring.from_text`, `Keyring.add_text` and `SecretKey.from_text` (PyO3 `&str` parameters: `keyring.rs:109`, `keyring.rs:156`, `keys.rs:100`).
- **Plaintext.** The serialized plaintext ends up in the error from `Keyring.encrypt_json`, via the `json.dumps` result extracted at `keyring.rs:284-286`.
- **Where it shows.** `str(e)` and the formatted traceback do not show it. `repr(e)`, `e.args` and `pickle.dumps(e)` do. Common channels:
  - `logger.error("%r", e)`;
  - Celery's result backend, which stores `exc.args`;
  - `multiprocessing`/`concurrent.futures`, which pickle exceptions;
  - error trackers that record arguments.
- **Trigger.**
  - Plaintext: any string from stdlib `json` can hold a lone surrogate (`json.loads('"\\ud800"')`). An attacker can therefore trigger it on any JSON endpoint whose handler calls `encrypt_json` directly.
  - Keys: key text decoded from non-UTF-8 bytes with `surrogateescape`, as `os.environ` and files opened with `errors="surrogateescape"` do.
- **Not affected.**
  - The ORM adapters. `_db.encrypt_text`/`encrypt_json` re-raise `InvalidArgumentError ... from None`, so SQLAlchemy and Django are clean on the exception chain that Python tracebacks follow (`__suppress_context__` honoured).
  - `Keyring.from_env`, because the core reads bytes.
  - `encrypt_text` and `seal_text`, which take bytes only.
  - The list path `Keyring([str])`. It is safe, but raises a misleading `TypeError` ("expected SecretKey, PublicKey, DataKey or key text").
- **Rule.** Contract 05 §8: "No secrets in logs, exception messages or `repr`/`inspect` output". Contract 01: error messages never contain key material or plaintext.
- **Fix.** Add one glue helper that takes `&Bound<PyString>` and maps any `to_str()` failure to a fresh `InvalidArgumentError("… is not valid UTF-8")`, with no chained exception. Use it for:
  - the `str` path of `keyring_new` (wrapping the copy in `Zeroizing`, see P3-6);
  - `keyring_from_text`, `keyring_add_text` and `secret_key_from_text`, which should take `&Bound<PyString>` instead of `&str`;
  - the `str` item in `join_items`, which then gives `InvalidArgumentError` instead of `TypeError`;
  - the `json.dumps` result in `keyring_encrypt_json`.
- **Killing tests.** For each entry point, pass a string with `\ud800` or `\udcff` and assert:
  - `InvalidArgumentError` is raised;
  - the secret is absent from `repr(e)`, `str(e.args)` and `pickle.dumps(e)`;
  - nothing is chained, unless suppressed.

#### P3-2 — minor — WSGI `write()` bytes are not bounded while the app runs — CONFIRMED (`r3_limits.py`)
- **What.** `capture` returns `chunks.append` as the `write` callable (`wsgi.py:173-175`). Bytes written through it are checked only after the app returns (`wsgi.py:189`). In the experiment, an app wrote 64 × 1 MiB with `max_response_bytes` = 1 MiB. Peak traced memory was 64 MiB, and the client got its 500 only at the end. Iterables and ASGI are cut off at the first chunk over the limit.
- **Rule.** Contract 02, `max_response_bytes`: "This bounds the server memory that anyone holding the public key can make it use."
- **Impact.** Only apps that use the PEP 3333 `write()` callable; Flask and Django do not. The attacker also needs an endpoint whose response size they can influence.
- **Fix.** Return a `write` that counts bytes and raises a private exception once over the limit (PEP 3333 allows `write` to raise). Catch it in `_respond`, call `close()`, and return `respond_failed("response_too_large")`.
- **Killing test.** An app writes `limit + 1` bytes in two calls, then records whether a third `write()` returned. Assert a 500 and that the third call never completed. The existing `test_bytes_sent_through_the_wsgi_write_callable_count_too` checks only the outcome.

#### P3-3 — nit — The SQLAlchemy hook hides bind-phase parameters for every engine, but the README says "for xwing-hpke errors"
- `r2_sa.py` Q5: a bind-processor failure on an unrelated engine and table now has `hide_parameters = True`. Hiding everything in the bind phase is the safe choice. It cannot easily be narrowed, because in the bind phase `ExceptionContext` carries only the SQL string and no compiled statement.
- **Fix.** Accept the behaviour and document it in README lines 96–98: "importing `xwing_hpke.sqlalchemy` hides the parameters of any bind-processor failure, on every engine". Pin it with a test. `test_other_statement_errors_keep_their_parameters` covers only execute-phase errors.
- The `XWingHPKEError` branch of the hook is unreachable on SQLAlchemy 2 (RQ2 is equivalent). Delete it, or keep it with a comment saying it is defensive.

#### P3-4 — nit — Two test gaps from the mutation run
- R02 and RW6 survive; see the table above. The code is right today (`r3_r02.py`).
- Add:
  - an ASGI test that sends `content_type`, `content_length` and `transfer_encoding` and asserts the app sees none of them;
  - a WSGI test with an encrypted request that has no inner content type, asserting that `CONTENT_TYPE` is absent from the app's environ.
- `tests/test_hardening.py:425` and `:429` both list `("yes", 503)`. Drop one of them.

#### P3-5 — nit — Django allows `order_by()` on an encrypted field
- `P.objects.order_by("ssn")` runs and sorts by ciphertext. README line 95 says encrypted columns "cannot be filtered or ordered on". SQLAlchemy does refuse ordering (P13).
- There is no security impact: the ciphertext is randomised.
- **Fix.** Correct the README for Django, or refuse ordering if that is practical.

#### P3-6 — nit — Glue hygiene in `keyring_new`
- The single-`str` path copies the key text into a plain `String` (`keyring.rs:90`), which is freed without being wiped. Node wraps its copy in `Zeroizing` (`bindings/node/src/keyring.rs:45`). Fold this into the P3-1 helper.
- The doc comment at `keyring.rs:80-82` is stale. It says "Key objects are added first", but the code joins in argument order.
- Cross-binding: Python and Node both grow the `Zeroizing<String>` with `push_str` and reserve no capacity, so each reallocation frees an unwiped copy of the prefix. Reserve the summed length first, or provide a joining helper in the core.

#### P3-7 — nit — On ASGI, an encrypted HEAD counts the body the app emits
- Starlette sends the GET body for HEAD. A HEAD to a resource larger than `max_response_bytes` therefore gets 500 on ASGI, while WSGI (Flask) gets 200.
- This fails closed: unwrapped responses carry `b""`, so no plaintext is sent.
- **Fix.** Do not accumulate or count body bytes for HEAD.

### Other checks the coordinator asked about
- **Upgrade refusal.** Both the `Upgrade` header and the `Connection: upgrade` token trigger it, before `open`, for BODY and HEADER plans only. ASGI reads the first header value, and WSGI servers join repeated values. An ASGI `http` scope cannot switch protocols anyway. No finding.
- **Early hints.** Suppressed; the extension is not advertised to the app (RA1–RA3 killed).
- **Generated-reply bodies.** 503 gives `service unavailable`; 400, 405, 413 and 500 give `REJECTION_BODY`. R10 and R11 are killed.
- **Strict bool from the replay store.** The answers `0`, `1`, `None` and `"yes"` each give 503 (`test_hardening.py:418-432`). `http.rs` has 100% region coverage, `extract::<bool>` failure included.
- **`seal_text` / `open_text`.**
  - A round trip with AAD works.
  - Wrong AAD gives `decryption_failed`.
  - Another key gives `unknown_key`.
  - Garbage gives `invalid_format`.
- **Locks.** `r3_deadlock.py` runs four threads opening requests with a Python replay store while a fifth thread adds 400 keys, yielding between adds. On this build it completes 677 opens. The same script deadlocks on the round-1 build, so the check still tells the builds apart.
- **No hidden plaintext copies.** The adapters have no caches or memoisation. The README has a "Plaintext in memory" section. `_db._env_cache` holds the environment variable's text, which the process environment already holds.

### Divergences (round 3)
- Node wraps its copy of single-text key input in `Zeroizing`; Python does not (P3-6).
- Lone surrogates (P3-1): not checked for Node or Ruby. Their string conversions differ (N-API may substitute U+FFFD), so each binding's reviewer should check this separately.

### Verdict (round 3)
- **Round-2 findings:** P2-1 to P2-11 are closed and mutation-checked. P2-12 is accepted.
- **Blocks release:** nothing.
- **Blocks the gate (minor; each is a small fix):**
  - P3-1: secret key text or plaintext in `UnicodeEncodeError.args`, against Contract 05 §8;
  - P3-2: WSGI `write()` memory is not bounded, against the stated purpose of `max_response_bytes`.
- **Fix when convenient:** P3-3, P3-4, P3-5, P3-6, P3-7.

## Verification (round 4) — 2026-12-10

This round verifies only the fixes for P3-1 to P3-7. It uses the round-3 scripts, new `r4_*.py` scripts and `mutate4.py`, all in the reviewer's scratch directory. New findings are numbered P4-1 onward.

### Baseline (round 4)

| Check | Result |
|---|---|
| `pytest --cov=xwing_hpke --cov-branch` | **727 passed**. 100% of 956 statements and 174 branches, with no waivers. |
| Glue coverage | Reproduced from the fix agent's instrumented build (`target/py-cov`, built after the last glue edit), with no rebuild: **745/745 lines**, 1486 regions with 179 missed (87.95%). The `utf8()` error paths are covered. |
| `scripts/gate-package.sh` | **Green** in 82 s. The wheel and the sdist install outside the repository. Repo hashes taken before and after show no change outside the Node and Ruby build outputs. |
| Native module | `_native.abi3.so` was built after every source file it compiles, so the tests ran against the current glue. |

### P3 findings: status

| ID | Status | Evidence |
|---|---|---|
| P3-1 | **Closed** | `r3_surrogate.py` and `r3_glue_paths.py`: every key-text and plaintext entry point now raises `InvalidArgumentError`. The input is absent from `str`, `repr`, `args` and pickle, and nothing is chained. That includes `Keyring([str])`, which no longer raises `TypeError`. `test_text_and_limits.py` covers all 15 entry points across the 12 `utf8()` call sites. Each test asserts the error type, `UTF-8` in the message, the secret absent from `str`, `repr`, `args`, pickle and `vars`, and no cause or context. A glue mutant that passed PyO3's `UnicodeEncodeError` through would fail every case, so these mutants were judged from the tests instead of rebuilt (resource rule). |
| P3-2 | **Closed**, with regression P4-1 | `r3_limits.py`: an app writing 64 × 1 MiB through `write()` against a 1 MiB limit now peaks at 2.0 MiB (64 MiB before). `r4_checks.py`: the write that crosses the limit raises; the app never reaches its next write; apps that swallow the exception still get a 500, with memory bounded. |
| P3-3 | **Closed** | The dead branch is gone. README lines 98–101 describe the hook accurately. `test_the_hook_hides_bind_phase_parameters_on_every_engine_and_only_those` pins the behaviour. `r3_rq2.py` and `r2_sa.py` are unchanged (Q1–Q4: no plaintext; Q5: hidden). |
| P3-4 | **Closed** | R02 and RW6 are killed (see the mutation run). `r3_r02.py` is clean. |
| P3-5 | **Accepted as documented** | See the judgement below. |
| P3-6 | **Closed** | Text items and the single string are borrowed (`utf8()`), not copied. `join_items` reserves the `Zeroizing<String>` at its final size before writing. The doc comment is correct. Using a borrowed `&str` while the GIL is released is sound: the `Bound` keeps the immutable string alive. |
| P3-7 | **Closed** | `r4_checks.py`: an encrypted HEAD to a 20-byte resource with a 16-byte limit gets 200 on ASGI and on WSGI. GET over the limit still gets 500. |

The round-2 and round-3 scripts give unchanged results: the conditional oracle stays closed, upgrades are refused, early hints are suppressed, A9 edge cases are rejected, and plaintext redirects are refused. `r3_deadlock.py` finishes (753 opens while 400 keys are added).

### Mutation run (round 4)

`mutate4.py` has 41 mutants:
- the 30 round-3 mutants whose anchors still match. RW2 and RW3 are superseded by V01–V04 and V11, RQ1 by V10, and RQ2's branch was deleted.
- 11 new ones (V01–V11) on the `write()` counter, the post-check, both HEAD paths and the narrowed hook.

Result: **41 of 42 killed**: the 41 above plus V12, added after P4-1 was fixed. The fix agent changed `wsgi.py` for P4-1 while the run was in progress, so V03, V04 and V11 lost their anchors. They were re-anchored and re-run against the fixed code, and all three were killed. R02 and RW6 (the round-3 survivors) are killed, and so are V01 and V05–V10. V12 (building the failure reply eagerly again) is killed by `test_a_successful_encrypted_request_logs_nothing[wsgi]`.

| Survivor | What it does | Verdict |
|---|---|---|
| V02 | `write()` aborts one byte late (`size - 1`) | Equivalent in outcome: the post-check still turns `limit + 1` bytes into a 500. Memory differs by one byte. |

### Judgements the coordinator asked for

- **Lone surrogates in the HTTP helper strings: no secret material can leak.** `seal_request`'s method, target and content type, `open_request`'s method and target, and `response_seal`'s content type still raise PyO3's `UnicodeEncodeError` (`r4_checks.py`). That error carries only the one string that failed to encode. The body (`PyBackedBytes`), keys and the `PQE-Request` value are never in it.
  - The method and target travel in the clear on the request line anyway.
  - The content type is metadata, not a key or a body.
  - Network input cannot produce these errors: ASGI header names and values are decoded as latin-1, and PEP 3333 environ strings are latin-1, so neither can hold a surrogate.
  - A WSGI app that returns a `Content-Type` containing a surrogate gets a plaintext 500, with no body plaintext on the wire.
  - Optional, for consistency only: route these through `utf8()` too, so that every bad string raises `InvalidArgumentError`.
- **P3-5 as documentation only: acceptable.** Contract 02 (line 130) asks for a clear error for querying or filtering "where the ORM allows it", and says Django allows only `isnull`.
  - Filtering is refused: P2-11 and RD1/RD2 are still killed.
  - Django has no field-level hook that can tell `ORDER BY` apart from `SELECT`.
  - Ordering by randomised ciphertext reveals nothing the stored values do not already show, so this is a usability trap, not a security gap.
  - The README (lines 95–97) states the behaviour plainly.
  - Optional: a Django system check that rejects `Meta.ordering` naming an encrypted field would catch the static case cheaply.

### New findings (round 4)

#### P4-1 — important (operational regression, not a security issue) — Every encrypted WSGI request logs a false "could not seal" warning — CONFIRMED (`r4_logs.py`)
- **What.** `wsgi.py:193` evaluates `too_large = self.options.respond_failed("response_too_large")` *before* the app runs, and `respond_failed` logs (`_server.py:292`). So three successful encrypted GETs through Flask log `WARNING: xwing-hpke could not seal a response: response_too_large` three times. ASGI logs nothing.
- **Impact.**
  - Every WSGI deployment gets one false warning per encrypted request.
  - The contract logs sealing failures so that operators can see them; on WSGI that signal is now useless, and real `response_too_large` events cannot be told apart from noise.
  - Nothing is exposed.
- **Why the tests missed it.** No test asserts on the log for a successful request.
- **Fix.** Build the reply only when it is needed. For example, replace the variable with `def too_large(): return _send(start_response, self.options.respond_failed("response_too_large"))` and call it at the three return sites.
- **Killing test.** Using `caplog` on `xwing_hpke` at WARNING:
  - a successful encrypted WSGI request logs nothing;
  - an over-limit request logs exactly one `response_too_large`.

  Run the same assertions on ASGI.

### Verdict (round 4)
- P3-1, P3-2, P3-3, P3-4, P3-6 and P3-7 are closed. P3-5 is accepted as documented.
- **P4-1: closed after this section was first written.** `wsgi.py` now builds the failure reply only when it is used. `r4_logs.py` shows no log lines for successful requests on WSGI or ASGI. `test_a_successful_encrypted_request_logs_nothing` kills mutant V12. Re-run on the fixed tree: **743 passed**, 100% of lines and branches, and ruff and `mypy --strict` clean.
- **Release verdict:** nothing blocks release.

#### Final check (round 4): the fix agent's last three items
- **HTTP helpers through `utf8()`: no regression.** `r4_final.py`:
  - A latin-1 path byte works exactly as before. ASGI `raw_path` `b"/caf\xe9"` and WSGI `RAW_URI` `"/caf\xe9"`, sealed with target `"/caf\xe9"`, give 200.
  - Different bytes for the same text are still refused. `b"/caf\xc3\xa9"` and `"/cafe"` give 400 `bind_target`.
  - httpx `GET /café?q=é` gives 200.
  - `is_exempt_path` with `"/public/\xe9"` gives `False`, unchanged.
  - Why: `&str` and `utf8()` both bind the UTF-8 form of the same `str`; only the error raised for a lone surrogate changes. `test_the_http_helpers_reject_text_that_is_not_utf8_the_same_way` covers that.
- **Django check `xwing_hpke.E001`:**
  - It flags `ssn`, `-ssn` and an encrypted JSON field.
  - It does not flag `?`, unrelated models, a plain field called `ssn`, or `owner__id`.
  - It raises no other model check errors.
  - It misses expressions and related lookups (P4-3).
- **JSON lone surrogates (keys, nested values, lists, scalars):**
  - `Keyring.encrypt_json` raises `InvalidArgumentError` with a clean chain.
  - The SQLAlchemy JSON column and the Django JSON field raise `StatementError`/`InvalidArgumentError`. Their `str`, `repr`, `args`, `params` and pickle never contain the input.
  - However, the *suppressed* `__context__` keeps the input (P4-2).
- **Suite and gate:** 743 passed, 100% of lines and branches. `gate-package.sh` is green in 71 s, wheel and sdist.
  - The first two attempts failed with "Disk quota exceeded" while installing the sdist into the scratch venv. `/tmp` is a shared tmpfs, and other sessions use 4.5 GB of it.
  - The gate passed after the reviewer removed 420 MB of its own old scratch venvs. This was an environment problem, not a code problem.

#### P4-2 — nit — The ORM text and JSON paths keep the plaintext in a suppressed `__context__`
- **What.** `_db.encrypt_text` (`_db.py:64-67`) raises `InvalidArgumentError(...) from None` *inside* `except UnicodeEncodeError`. `from None` hides the original error from tracebacks, but `__context__` still refers to the `UnicodeEncodeError`, whose `.object` is the whole document. That covers every text and JSON column in both ORMs: `StatementError.orig.__context__` for SQLAlchemy, `error.__context__` for Django.
- **Exposure.** Tracebacks, `logging`, pickle and `args` do not show it, because each honours `__suppress_context__` or ignores the context. Only code that walks `__context__` itself would see it.
- **Fix.** Set a flag in the `except` block and raise after it, so no context is attached. Alternatively, hand the `str` to the glue, where `utf8()` creates no Python exception. Then assert `error.__context__ is None` in the existing surrogate tests.

#### P4-3 — nit — `xwing_hpke.E001` misses expressions and related lookups
- **What.** These `Meta.ordering` entries are not flagged:
  - `F("ssn").asc()`, `F("ssn").desc(nulls_last=True)` and `Lower("ssn")`;
  - `"owner__ssn"` and `"-owner__ssn"`, where the encrypted field is on the related model.

  The docstring says these are skipped on purpose.
- **Fix, optional because P3-5 is accepted as documented.**
  - Expressions: collect the `F` names from `entry.flatten()`.
  - Strings: resolve `a__b__c` one relation at a time through `_meta.get_field`, stopping at the first part that is not a field (a transform).
  - Flag the result if the final field is encrypted.

**Final verdict (round 4):** nothing blocks release. P4-2 and P4-3 are nits.

#### Final check (JSON profile, Contract 02 §A)
- **Python profile** (`r4_json.py`): every case behaves as the contract requires.
  - Depth 512 round-trips, as nested lists and as nested objects. It still works when called 920 frames deep, so Python's recursion limit does not lower the accepted depth.
  - Depth 513 is refused on write with `invalid_argument`, and on read with `invalid_format` (a document crafted with `encrypt_text`).
  - Hostile documents are refused with `invalid_format`: depth 100,000 and 2,000,000 (the `RecursionError` path), unterminated objects, strings and arrays, trailing garbage, non-UTF-8 bytes, and a 5,000-digit integer.
  - `NaN`, `Infinity` and `-Infinity` are refused in both directions, and so are cyclic values, unserializable objects and lone surrogates on write.
  - With a duplicate key, the last one wins.
  - No error echoes the input, in `str`, `repr`, `args`, pickle or `vars`. No error has a `__cause__` or `__context__`.
  - The SQLAlchemy JSON column follows the same profile: depth 512 round-trips; depth 513 gives `StatementError` with no echo, and the original error has no context. P4-2 is closed for JSON, since `_json` raises after its `except` blocks.
- **Interop spot check.** The installed Node and Ruby bindings decrypt Python's `encrypt_json` output identically to Python. That covers depth 512 as nested lists and as nested objects, the innermost value, non-ASCII text, an emoji, the numbers `1e300` and `-2.5`, `true`, `null` and an empty key. A duplicate-key document written by Python's `encrypt_text` decodes to `{"k":"last"}` in both.
- **Removed glue functions.** Nothing refers to `keyring_encrypt_json` or `keyring_decrypt_json` in `src/`, `python/`, `_native.pyi`, the README or `tests/`, and the built module no longer exports either.
- **Suite, gate and glue.** 773 tests pass with 100% of lines and branches, and there are no waivers. `gate-package.sh` is green in 41 s for both the wheel and the sdist. Glue coverage reproduces at 725/725 lines from the fix agent's instrumented build.

#### P4-4 — nit (cross-binding; profile wording) — Integers beyond 2^53 are not portable to Node
Python writes `{"n": 2**64 + 1}` exactly. Ruby reads it back exactly, but Node's `decryptJson` returns `18446744073709552000`, because JavaScript numbers are doubles. The profile is silent on integer range. Add one line to Contract 02 §A: integers outside ±(2^53 − 1) do not round-trip in JavaScript, so store them as strings. Alternatively, writers could refuse them. This needs no Python change.

**Verdict (JSON profile):** nothing blocks release.
