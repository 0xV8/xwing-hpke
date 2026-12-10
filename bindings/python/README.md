# xwing-hpke for Python

Post-quantum hybrid encryption (X-Wing = X25519 + ML-KEM-768 inside HPKE, RFC 9180) with HTTP
middleware and database adapters. Source-available: free to use, including commercially;
modifying or distributing a modified version needs written permission (see `LICENSE`).

```python
from xwing_hpke import Keyring, SecretKey

sk = SecretKey.generate()
ring = Keyring([sk])
token = ring.encrypt_text(b"secret", aad=["users", "email"], context="xwing-hpke:db")
assert ring.decrypt_text(token, aad=["users", "email"], context="xwing-hpke:db") == b"secret"
```

Modules: `xwing_hpke.http`, `xwing_hpke.asgi`, `xwing_hpke.wsgi`, `xwing_hpke.httpx`,
`xwing_hpke.sqlalchemy` and `xwing_hpke.django`. Install extras as needed:
`pip install "xwing-hpke[httpx,sqlalchemy,django]"`. Cryptography and byte formats live only in the Rust
core; this package never re-implements them.

## HTTP middleware

The server holds a `Keyring`; clients seal requests to its public key (published at
`/.well-known/xwing-hpke-keys` when `serve_public_keys=True`, GET and HEAD only). Encrypted requests are decrypted and the response is
sealed back to the caller. Plaintext requests are refused unless their path is in `exempt_paths`; an
encrypted request to an exempt path is still decrypted. Exempt paths match whole path segments of the
raw (undecoded) path.

```python
# ASGI: FastAPI / Starlette
from xwing_hpke.asgi import XWingHPKEMiddleware

app.add_middleware(XWingHPKEMiddleware, keyring=ring, exempt_paths=["/health"])

# WSGI: Flask
from xwing_hpke.wsgi import XWingHPKEMiddleware

flask_app.wsgi_app = XWingHPKEMiddleware(flask_app.wsgi_app, keyring=ring)

# Django: MIDDLEWARE is not used; wrap the WSGI/ASGI application in wsgi.py / asgi.py.
application = XWingHPKEMiddleware(get_wsgi_application(), keyring=ring)

# Client
import httpx
from xwing_hpke.httpx import XWingHPKETransport

client = httpx.Client(transport=XWingHPKETransport(server_public_key))
```

### Middleware placement

The envelope middleware must be the OUTERMOST layer, so everything inside it sees plaintext and
everything it emits is sealed:

- Compression (Starlette/FastAPI `GZipMiddleware`, Django `GZipMiddleware`, proxies): put it INSIDE.
  Compressed responses are never sealed; a non-identity `Content-Encoding` on a response to an encrypted
  request becomes a plaintext 500. The middleware strips `Accept-Encoding` from encrypted requests.
- ETag, `Last-Modified`, `Content-Type`, `Content-Length`, `Content-Encoding`, `Content-Range`,
  `Accept-Ranges` and the other describers of the plaintext are removed from sealed responses and
  `Cache-Control: no-store` is set. `If-*`, `Range` and method-override headers (`X-HTTP-Method-Override`
  and friends) are removed from encrypted requests, whatever the case or `-`/`_` spelling, so conditional
  and range handling cannot be used to probe the plaintext.
- Sendfile and static files (`X-Sendfile`, `X-Accel-Redirect`, ...): a response that hands the body to the
  server cannot be sealed and becomes a plaintext 500. Serve files outside the encrypted routes.
- Encrypted requests that ask for an upgrade (`Upgrade` header) are refused with a plaintext 500 before
  the app runs, and WebSocket scopes are refused unless exempt. `wsgi.websocket`, server socket handles
  and the ASGI `pathsend`, `zerocopysend` and early-hint extensions are not offered to the app.
- Responses to encrypted requests are buffered and sealed as one object; `max_response_bytes` (default
  16 MiB) bounds that memory. A larger response is not sealed: the client gets a plaintext 500.
- WSGI: chunked encrypted bodies are accepted only when the server sets `wsgi.input_terminated`
  (gunicorn, werkzeug, uvicorn's WSGI adapter do); otherwise a `Content-Length` is required (400).

### Replay protection

The default `MemoryReplayStore` is per process. With several gunicorn or uvicorn workers (or hosts) a
request replayed to another worker is not detected: pass a shared store via `replay_store=` (any object
with `check_and_store(request_id, ttl_seconds, now) -> bool`). A store that raises fails closed (503).

### Limitations

- Target binding uses the raw request target (`raw_path`, `RAW_URI` or `REQUEST_URI`). Servers that do
  not provide one fall back to re-quoting the decoded path, which may differ byte for byte from what the
  client sent; such requests fail to authenticate rather than being accepted wrongly. Run behind a server
  that provides the raw target, or construct the client with `bind_target=False` on both sides.
- `XWingHPKETransport` never follows redirects: a `Location` is moved to
  `response.extensions["xwing_hpke_location"]` so the caller decides whether to follow it.

## Databases

`EncryptedText`, `EncryptedBytes`, `EncryptedJSON` (SQLAlchemy) and `EncryptedTextField`,
`EncryptedBinaryField`, `EncryptedJSONField` (Django) store armored ciphertext bound to the table and
column as AAD. They work with any dialect that stores text. PostgreSQL `bytea` is not supported for
the binary variants; use the text types.

- Encrypted columns cannot be filtered on (only `IS NULL` is allowed): ciphertext is randomised.
  SQLAlchemy refuses `order_by` on them too. Django cannot hook query ordering, so `order_by()` on an
  encrypted field runs and sorts by ciphertext, which is meaningless; do not use it. A Django system
  check (`xwing_hpke.E001`) rejects `Meta.ordering` that names an encrypted field, including `-ssn`,
  `owner__ssn` (followed through relations) and expressions such as `F("ssn").asc()`. It does not see
  annotations or transforms (`name__lower`), and does not cover `order_by()` calls.
- SQLAlchemy: importing `xwing_hpke.sqlalchemy` installs a `handle_error` hook on every engine that
  hides the parameters of any bind-phase error (a bind processor failing, for any column, encrypted or
  not), because those errors carry the unprocessed values of the whole row. Errors raised after
  execution keep their parameters. Also set
  `create_engine(..., hide_parameters=True)` for your own statements.
- Encrypt-only updates: updating one column of a row that you loaded without its encrypted columns must
  not decrypt them. SQLAlchemy: `update(Model).where(...).values(...)` or `load_only(...)`; Django:
  `QuerySet.update(...)` and `.only(...)`.
- `aad_extra` (SQLAlchemy type argument, Django field argument) adds your own static values, for example a
  tenant id, to the AAD after the table and column names. It separates columns and configurations from
  each other. It does **not** stop row swapping: every row of a column shares the same AAD, so a
  ciphertext copied from one row to another row of the same column still decrypts there, with or without
  `aad_extra`. Per-row AAD (for example the primary key) is not part of v1; if row integrity matters,
  protect it another way (database permissions, signed rows).
- Django fields take exact types (str, bytes, JSON-serialisable); no coercion is performed.
- JSON (`Keyring.encrypt_json`/`decrypt_json` and the SQLAlchemy and Django JSON columns) follows one
  profile shared by every binding: compact UTF-8 with no NaN or infinities; nesting deeper than 512 is
  refused (`InvalidArgumentError` on write, `InvalidFormatError` on read, measured without recursion);
  malformed JSON is an `InvalidFormatError` (never a `JSONDecodeError`, which would carry the document);
  with duplicate member names the last one wins. Errors never echo the input.
  Integers outside ±(2^53 − 1) are not portable across bindings, because JavaScript reads them as doubles, so store them as strings.

## Plaintext in memory

The binding keeps no plaintext of its own beyond what your ORM holds: model objects loaded through
`EncryptedText`, `EncryptedBytes`, `EncryptedJSON` or the Django fields carry the **decrypted** values in
their attributes. Do not pickle them, put them in a cache, a session store or a task queue that is not
as trusted as your database, or log them. Secret key text is handled inside the native module and is
never copied into a Python string by the `Keyring([...])` constructor.

## Licence

Source-available under the xwing-hpke License 1.0 (`LICENSE`): free use; modification needs permission.
