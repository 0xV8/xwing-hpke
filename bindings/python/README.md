# xwing-hpke for Python

Post-quantum encryption for Python. xwing-hpke uses X-Wing, a hybrid of X25519 and ML-KEM-768 (the NIST post-quantum KEM formerly known as Kyber), inside HPKE (RFC 9180). It ships HTTP middleware for FastAPI, Starlette, Flask and Django, an httpx client, and encrypted column types for SQLAlchemy and Django.

The encryption is hybrid, so it stays secure if either X25519 or ML-KEM-768 holds. It protects data that someone records today against a quantum computer that exists later ("harvest now, decrypt later").

This package is part of xwing-hpke. The source code, the full documentation and the issue tracker are on GitHub at https://github.com/0xV8/xwing-hpke, and this README is also at https://github.com/0xV8/xwing-hpke/blob/main/bindings/python/README.md. Report security problems privately through https://github.com/0xV8/xwing-hpke/security/advisories/new, not in a public issue.

## Features

- Encrypt text, bytes and JSON with a keyring. Rotation is built in: the first key (or the first data key, if the keyring holds one) encrypts, later keys only decrypt.
- Seal a message to a public key, so that only the holder of the secret key can open it.
- Encrypt HTTP requests and responses end to end, with replay protection, as ASGI or WSGI middleware plus an httpx transport.
- Encrypt database columns with SQLAlchemy types and Django fields.
- One Rust core does all cryptography and byte formats. This package never re-implements them, and the output is byte-compatible with the Node.js, Ruby and Rust packages.

## Install

```sh
pip install xwing-hpke                              # core, HTTP middleware
pip install "xwing-hpke[httpx,sqlalchemy,django]"   # add the extras you use
```

The extras are `httpx` (httpx 0.27 or later), `sqlalchemy` (SQLAlchemy 2.0 or later) and `django` (Django 4.2 or later). The ASGI and WSGI middleware need no extra.

- **Python:** 3.11 or later. One abi3 wheel installs on Python 3.11 and later.
- **Prebuilt binary:** in 0.1.0, the only prebuilt wheel is `cp311-abi3-manylinux_2_34_x86_64`: Linux x86_64 with glibc 2.34 or newer. Everywhere else, including older glibc (for example Ubuntu 20.04, Debian 11, RHEL 8 and Amazon Linux 2), macOS, Windows, ARM and musl, pip builds from the source distribution. That needs a Rust toolchain (1.89 or later) and `maturin`.

To build from source instead, for example on a platform without the prebuilt wheel, clone the repository and build with maturin:

```sh
git clone https://github.com/0xV8/xwing-hpke && cd xwing-hpke/bindings/python
pip install "maturin>=1.9,<2"
scripts/build-release.sh --out wheels
pip install wheels/xwing_hpke-*.whl "httpx>=0.27" "sqlalchemy>=2.0" "django>=4.2"   # keep the extras you use
```

The build needs a Rust toolchain (1.89 or later). On a small machine you can set `CARGO_BUILD_JOBS=4` to limit parallel compiler jobs. See [CONTRIBUTING.md](https://github.com/0xV8/xwing-hpke/blob/main/CONTRIBUTING.md) for the toolchains.

## Quickstart

<!-- check: run -->
```python
from xwing_hpke import Keyring, SecretKey

# Generate a key at run time. Keep it out of source control (see "Keys and rotation").
secret_key = SecretKey.generate()
keyring = Keyring([secret_key])

# aad and context bind the ciphertext to where it belongs. Decrypt with the same values.
token = keyring.encrypt_text(b"hello", aad=["users", "email"], context="myapp")
assert keyring.decrypt_text(token, aad=["users", "email"], context="myapp") == b"hello"

# JSON values use the same keyring.
token = keyring.encrypt_json({"plan": "pro", "seats": 3}, aad=["accounts", "settings"])
settings = keyring.decrypt_json(token, aad=["accounts", "settings"])
assert settings == {"plan": "pro", "seats": 3}
print("decrypted:", settings)
```

`encrypt_text` returns armored text (`pqe1f:` or `pqe1m:`). `encrypt` returns bytes. Plaintext goes in as `bytes`. `aad` and `context` are optional: pass `bytes`, a `str`, or a list of `str`, `bytes` and `int` parts.

## Keys and rotation

<!-- check: run -->
```python
import os

from xwing_hpke import DecryptionError, Keyring, PublicKey, SecretKey, UnknownKeyError

# 1. Save a key as text and load it again. In production the text comes from a secret manager.
old_key = SecretKey.generate()
os.environ["XWING_HPKE_KEYS"] = old_key.to_text()  # "pqe1sk:" followed by the key
keyring = Keyring.from_env()  # reads XWING_HPKE_KEYS
token = keyring.encrypt_text(b"written before rotation", aad="notes")

# 2. Rotate: the new key goes first, the old key stays so old data still decrypts.
new_key = SecretKey.generate()
os.environ["XWING_HPKE_KEYS"] = f"{new_key.to_text()},{old_key.to_text()}"
rotated = Keyring.from_env()
assert rotated.decrypt_text(token, aad="notes") == b"written before rotation"
fresh = rotated.encrypt_text(b"written after rotation", aad="notes")
assert rotated.primary_public_key.id == new_key.id

# A keyring that only has the new key cannot read the old data.
try:
    Keyring([new_key]).decrypt_text(token, aad="notes")
except UnknownKeyError as error:
    assert error.code == "unknown_key"
else:
    raise AssertionError("the new key alone must not read old data")

# 3. Encrypt-only keyring: it holds just the public key, so it can encrypt but never decrypt.
public_text = new_key.public_key.to_text()  # "pqe1pk:..."
writer = Keyring([PublicKey.from_text(public_text)])
sealed = writer.encrypt_text(b"for the key owner", aad="inbox")
assert rotated.decrypt_text(sealed, aad="inbox") == b"for the key owner"
try:
    writer.decrypt_text(sealed, aad="inbox")
except UnknownKeyError:
    pass
else:
    raise AssertionError("an encrypt-only keyring must not decrypt")

# 4. Seal straight to a public key, and open with the secret key.
message = PublicKey.from_text(public_text).seal(b"one-off message", aad="m")
assert new_key.open(message, aad="m") == b"one-off message"
try:
    new_key.open(message, aad="other")
except DecryptionError as error:
    assert error.code == "decryption_failed"
else:
    raise AssertionError("a wrong aad must not open the message")
print("keys ok")
```

- **Text forms.** Secret keys start with `pqe1sk:` and public keys with `pqe1pk:`. `Keyring.from_env()` reads `XWING_HPKE_KEYS` (pass another variable name if you like). `Keyring.from_text()` takes tokens separated by commas or white space.
- **Primary key.** The first secret or public key in the list is the primary key: new data is encrypted to it (or with the first data key, if the keyring holds one). Every later key only decrypts, which is how rotation works. Put the new key first and keep the old keys until no data uses them.
- **Encrypt-only keyrings.** A keyring with only public keys can encrypt but never decrypt, so a service that only writes does not need the secret key. Reading with a keyring that lacks the row's secret key raises `UnknownKeyError`.
- **Sealing.** `PublicKey.seal()` encrypts to one key, and `SecretKey.open()` decrypts it. `Keyring.seal()` and `Keyring.open()` do the same with the keyring's primary public key.
- **Where to keep secret keys.** Keep them in an environment variable set by your platform or in a secret manager, never in source control. Printing a `SecretKey` or a `Keyring` shows only key ids, and `to_text()` and `to_bytes()` return the secret itself, so never log their results.

### Data keys (smaller ciphertexts)

A keyring that encrypts to a public key pays for the post-quantum key exchange on every value: about 1.5 KB of text for a 1-byte value. A `DataKey` is a symmetric key that you wrap once to your public key (a `pqe1wk:` token). A keyring that holds a data key encrypts with it, which gives much smaller ciphertexts: 90 bytes of text, or 63 bytes of binary, for a 1-byte value, against 1552 and 1159 bytes with the public key alone. The database adapters use the keyring you give them, so a data key in that keyring keeps rows small.

<!-- check: run -->
```python
from xwing_hpke import DataKey, Keyring, SecretKey

secret_key = SecretKey.generate()
data_key = DataKey.generate()
wrapped = data_key.wrap_text(secret_key.public_key)  # store this "pqe1wk:" token with your config
assert wrapped.startswith("pqe1wk:")

# A keyring that holds a data key encrypts with it.
keyring = Keyring([secret_key, data_key])
small = keyring.encrypt_text(b"x", aad="t")
large = Keyring([secret_key]).encrypt_text(b"x", aad="t")
assert len(small) < 100 < 1000 < len(large)
assert keyring.decrypt_text(small, aad="t") == b"x"

# Load it again later from text: the secret key first, then the wrapped data key.
reloaded = Keyring.from_text(f"{secret_key.to_text()},{wrapped}")
assert reloaded.decrypt_text(small, aad="t") == b"x"
print(len(small), len(large))
```

The trade-off: anyone who holds the data key can decrypt what it encrypted. Do not put a data key in an encrypt-only keyring: such a keyring would then be able to read the data. An encrypt-only service should hold the public key alone.

A keyring that holds a data key encrypts with its first data key, not with the primary public key, and rotating the secret key alone does not change that. Whoever holds the old secret key can unwrap the stored `pqe1wk:` token, so new data would stay readable to them. To rotate, wrap a new data key to the new public key and put its `pqe1wk:` token before the old one; keep the old token so old data stays readable. Back up every `pqe1wk:` token: without it, the data it encrypted cannot be read.

<!-- check: run -->
```python
from xwing_hpke import DataKey, Keyring, SecretKey, UnknownKeyError

old_secret, old_data = SecretKey.generate(), DataKey.generate()
old_token = old_data.wrap_text(old_secret.public_key)
before = Keyring([old_secret, old_data]).encrypt_text(b"before", aad="t")

# Rotate: a new secret key, and a new data key wrapped to the new public key.
new_secret, new_data = SecretKey.generate(), DataKey.generate()
new_token = new_data.wrap_text(new_secret.public_key)
# New keys first, old keys kept, so old data stays readable.
keyring = Keyring.from_text(",".join([new_secret.to_text(), old_secret.to_text(), new_token, old_token]))
after = keyring.encrypt_text(b"after", aad="t")
assert keyring.decrypt_text(before, aad="t") == b"before"  # old data still opens
assert keyring.decrypt_text(after, aad="t") == b"after"

# New data opens with the new data key...
assert Keyring([new_data]).decrypt_text(after, aad="t") == b"after"
# ...and not with a keyring that holds only the old data key.
try:
    Keyring([old_data]).decrypt_text(after, aad="t")
except UnknownKeyError:
    pass
else:
    raise AssertionError("new data must not open with the old data key")
print("data key rotation ok")
```

## HTTP

The server holds a `Keyring`. Clients seal each request to its public key, and the server seals the response back to the caller. With `serve_public_keys=True` the server publishes its public keys at `/.well-known/xwing-hpke-keys` (GET and HEAD only), so clients can fetch the key instead of having it pasted in.

Plaintext requests are refused with a plain-text 400 unless their path is in `exempt_paths`. An encrypted request to an exempt path is still decrypted. Exempt paths match whole path segments of the raw (undecoded) path.

### Server

FastAPI and Starlette (ASGI). This is a complete in-process round trip, including the client. It needs `pip install "xwing-hpke[httpx]" fastapi`:

<!-- check: run -->
```python
import asyncio

import httpx
from fastapi import FastAPI, Request
from xwing_hpke import Keyring, SecretKey
from xwing_hpke.asgi import XWingHPKEMiddleware
from xwing_hpke.httpx import XWingHPKETransport

keyring = Keyring([SecretKey.generate()])

api = FastAPI()


@api.post("/echo")
async def echo(request: Request):
    return {"got": await request.json()}


@api.get("/health")
async def health():
    return {"ok": True}


# Wrap the finished app, so the middleware is truly the outermost layer.
app = XWingHPKEMiddleware(api, keyring=keyring, exempt_paths=["/health"])


async def main():
    server = httpx.ASGITransport(app=app)
    transport = XWingHPKETransport(keyring.primary_public_key, transport=server)
    async with httpx.AsyncClient(transport=transport, base_url="http://localhost") as client:
        reply = await client.post("/echo", json={"msg": "hello"})
        assert reply.status_code == 200 and reply.json() == {"got": {"msg": "hello"}}
    # An exempt path may be called without encryption.
    async with httpx.AsyncClient(transport=server, base_url="http://localhost") as plain:
        assert (await plain.get("/health")).json() == {"ok": True}
        assert (await plain.post("/echo", json={})).status_code == 400
    print("fastapi round trip ok")


asyncio.run(main())
```

Flask (WSGI), with the client fetching the public key from the well-known endpoint. It needs `pip install "xwing-hpke[httpx]" flask`:

<!-- check: run -->
```python
import httpx
from flask import Flask, jsonify, request
from xwing_hpke import Keyring, PublicKey, SecretKey
from xwing_hpke.httpx import XWingHPKETransport
from xwing_hpke.wsgi import XWingHPKEMiddleware

keyring = Keyring([SecretKey.generate()])

app = Flask(__name__)


@app.post("/echo")
def echo():
    return jsonify(got=request.get_json())


# The middleware must be the outermost layer.
app.wsgi_app = XWingHPKEMiddleware(app.wsgi_app, keyring=keyring, serve_public_keys=True)
server = httpx.WSGITransport(app=app)

# The client fetches the public key, then seals every request to it.
# In production, fetch it over HTTPS or ship the server's pqe1pk: text with the client.
with httpx.Client(transport=server, base_url="http://localhost") as plain:
    document = plain.get("/.well-known/xwing-hpke-keys")
    assert document.status_code == 200
    public_key = PublicKey.from_text(document.json()["keys"][0]["public_key"])

client = httpx.Client(transport=XWingHPKETransport(public_key, transport=server), base_url="http://localhost")
reply = client.post("/echo", json={"msg": "hello"})
assert reply.status_code == 200 and reply.json() == {"got": {"msg": "hello"}}

# Without encryption the server refuses the request.
with httpx.Client(transport=server, base_url="http://localhost") as plain:
    assert plain.post("/echo", json={"msg": "hello"}).status_code == 400
print("flask round trip ok")
```

Django does not use `MIDDLEWARE`. Wrap the WSGI application in `wsgi.py` (`pip install "xwing-hpke[django]"`). Only the WSGI wrap is verified end to end with Django. Wrapping `get_asgi_application()` in `asgi.py` uses the same ASGI middleware, but is not verified with Django.

<!-- check: syntax -->
```python
# wsgi.py
from django.core.wsgi import get_wsgi_application
from xwing_hpke import Keyring
from xwing_hpke.wsgi import XWingHPKEMiddleware

application = XWingHPKEMiddleware(get_wsgi_application(), keyring=Keyring.from_env())
```

### Client

Install it with `pip install "xwing-hpke[httpx]"`. `XWingHPKETransport` is an httpx transport for both `httpx.Client` and `httpx.AsyncClient`. It wraps another transport (by default a plain `httpx.HTTPTransport` or `AsyncHTTPTransport`), seals every request to the server's public key and opens every response.

<!-- check: syntax -->
```python
import httpx
from xwing_hpke import PublicKey
from xwing_hpke.httpx import XWingHPKETransport

server_public_key = PublicKey.from_text("pqe1pk:...")  # from /.well-known/xwing-hpke-keys
client = httpx.Client(transport=XWingHPKETransport(server_public_key))
reply = client.post("https://api.example.com/orders", json={"item": "book"})
```

The server leaves some responses unwrapped: replies to HEAD requests, and statuses 1xx, 204, 205 and 304. These must have an empty body, and the client returns them as they are. A reply with status 400 or above may be plain text, and the client passes it through unchanged. Every other response must be encrypted, and an unencrypted one is rejected with `InvalidFormatError`. For other HTTP libraries, `xwing_hpke.http` has the primitives: `seal_request`, `open_request` and the `SealedRequest` and `OpenedRequest` classes.

### Public-key endpoint

With `serve_public_keys=True`, `GET /.well-known/xwing-hpke-keys` returns JSON: `{"keys": [{"id": ..., "public_key": "pqe1pk:..."}], "primary": <id>}`. The endpoint answers GET and HEAD, and any other method gets 405. It is answered by the middleware itself, so it needs no route in your app.

The document is unsigned JSON. Fetch it over HTTPS, or ship the server's `pqe1pk:` text with the client. If an active attacker can swap the key, that attacker can read and change every request.

### Options

The ASGI and WSGI middleware take the same options. A bad option raises `InvalidArgumentError` when you build the middleware, never per request.

| Option | Default | Meaning |
|---|---|---|
| `keyring` | required | The `Keyring` that decrypts requests. |
| `require_encryption` | `True` | Refuse plaintext requests with 400 unless the path is exempt. |
| `exempt_paths` | `()` | Paths that may be served without encryption. Entries start with `/` and contain no `//`, `#` or `?`. |
| `window_seconds` | `300` | How far a request timestamp may differ from the server clock. |
| `replay_store` | a new `MemoryReplayStore` | Remembers request ids so a replay is refused. |
| `bind_target` | `True` | Bind each request to its raw target (path and query). The method is always bound. The client must use the same setting. |
| `max_body_bytes` | `16777216` (16 MiB) | Largest request body. A larger one gets 413. |
| `serve_public_keys` | `False` | Publish the public keys at the well-known path. |
| `max_response_bytes` | `16777216` (16 MiB) | Largest response the middleware buffers and seals. |

### Where the middleware goes in the stack

The envelope middleware must be the outermost layer, so everything inside it sees plaintext and everything it emits is sealed.

- **`add_middleware` is not outermost.** In Starlette and FastAPI, `app.add_middleware(XWingHPKEMiddleware, ...)` works, but the middleware then sits inside Starlette's `ServerErrorMiddleware`. An unhandled exception is answered by that outer layer in plaintext, including the exception text when `debug=True`, which can leak plaintext from your handlers. Wrap the finished app instead (`app = XWingHPKEMiddleware(api, keyring=...)`, as in the example above). If you do use `add_middleware`, keep `debug=False`.
- **Compression** (Starlette or FastAPI `GZipMiddleware`, Django `GZipMiddleware`, proxies): put it inside. Compressed responses are never sealed. A non-identity `Content-Encoding` on a response to an encrypted request becomes a plaintext 500. The middleware strips `Accept-Encoding` from encrypted requests.
- **Validators and describers.** `ETag`, `Last-Modified`, `Content-Type`, `Content-Length`, `Content-Encoding`, `Content-Range`, `Accept-Ranges` and the other headers that describe the plaintext are removed from sealed responses, and `Cache-Control: no-store` is set. `If-*`, `Range` and method-override headers (`X-HTTP-Method-Override` and similar) are removed from encrypted requests, whatever the case or `-`/`_` spelling, so conditional and range handling cannot be used to probe the plaintext.
- **Sendfile and static files** (`X-Sendfile`, `X-Accel-Redirect` and similar): a response that hands the body to the server cannot be sealed and becomes a plaintext 500. Serve files outside the encrypted routes.
- **Upgrades.** An encrypted request that asks for an upgrade (`Upgrade` header) is refused with a plaintext 500 before the app runs, and WebSocket scopes are refused unless exempt. `wsgi.websocket`, server socket handles and the ASGI `pathsend`, `zerocopysend` and early-hint extensions are not offered to the app.
- **Buffering.** Responses to encrypted requests are buffered and sealed as one object. `max_response_bytes` (default 16 MiB) bounds that memory. A larger response is not sealed: the client gets a plaintext 500.
- **WSGI request bodies.** Chunked encrypted bodies are accepted only when the server sets `wsgi.input_terminated` (gunicorn, werkzeug and uvicorn's WSGI adapter do). Otherwise a `Content-Length` is required, or the request gets 400.

Every reply the middleware generates itself (400, 405, 413, 500) is plaintext with `Cache-Control: no-store` and the body `invalid encrypted request`. A 503 has the body `service unavailable`. No reply says why the request was refused. The reason is logged under the logger `xwing_hpke`, as an error code only, and never includes keys, plaintext or ciphertext.

### Replay protection

The default `MemoryReplayStore` is per process and holds up to 100,000 request ids. When it is full of live entries it fails closed, and the request gets 503 until entries expire. With several gunicorn or uvicorn workers, or several hosts, a request replayed to another worker is not detected. Pass a shared store with `replay_store=`: any object with `check_and_store(request_id, ttl_seconds, now) -> bool`, which returns `True` for a new id and `False` for a replay. It must return a real `bool`. A store that raises, or returns anything else, fails closed with 503.

This example uses the synchronous `redis` client (`pip install redis`). The store protocol is synchronous, so under ASGI each call blocks the event loop while it waits for Redis. Keep the Redis round trip fast, or run the app under WSGI workers. The store works only with a client whose `set()` takes `nx=` and `ex=` and returns a falsy value when the key exists, as redis-py does. An asynchronous client does not work here.

<!-- check: syntax -->
```python
import redis
from xwing_hpke import Keyring
from xwing_hpke.asgi import XWingHPKEMiddleware


class RedisReplayStore:
    def __init__(self, client: redis.Redis) -> None:
        self.client = client

    def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
        # SET NX EX succeeds only for an id that is not already stored.
        return bool(self.client.set(b"xwing-hpke:" + request_id, b"1", nx=True, ex=ttl_seconds))


store = RedisReplayStore(redis.Redis())
app = XWingHPKEMiddleware(api, keyring=Keyring.from_env(), replay_store=store)
```

Check the store once, in a test or a one-off script, not in the app file. Use a random id, so the check leaves nothing that matters in Redis:

<!-- check: syntax -->
```python
import os

rid = os.urandom(16)
assert store.check_and_store(rid, 60, 0) is True  # a new id
assert store.check_and_store(rid, 60, 0) is False  # the same id again is a replay
```

Run this check against your own Redis before you rely on the store: the second call with the same id must return `False`.

### Limitations

- **Raw request target.** Target binding uses the raw request target (`raw_path`, `RAW_URI` or `REQUEST_URI`). Servers that do not provide one fall back to re-quoting the decoded path, which may differ byte for byte from what the client sent. Such requests fail to authenticate rather than being accepted wrongly. Run behind a server that provides the raw target, or construct the client and the server with `bind_target=False`.
- **`bind_target=False` weakens replay protection.** With it off, an attacker on the path can replay a captured request once, within the window, to another path or query. Use it only if the raw target is unavailable.
- **No automatic redirects.** `XWingHPKETransport` never follows redirects. The `Location` header of a 3xx response is not authenticated, so it is removed from the response and moved to `response.extensions["xwing_hpke_location"]`, and the caller decides whether to follow it. Treat that value as untrusted: an attacker on the path can set it.
- **Headers and some statuses are not authenticated.** Only the request method, the target and the body are authenticated. See the [threat model](https://github.com/0xV8/xwing-hpke/blob/main/docs/architecture/overview.md#threat-model).

## Databases

`EncryptedText`, `EncryptedBytes` and `EncryptedJSON` (SQLAlchemy) and `EncryptedTextField`, `EncryptedBinaryField` and `EncryptedJSONField` (Django) store armored ciphertext bound to the table and column as AAD. They work with any dialect that stores text. PostgreSQL `bytea` is not supported for the binary variants. Use the text types.

Where the keyring comes from: the SQLAlchemy types take `keyring` as the first argument (a `Keyring` or a function that returns one), and otherwise read `XWING_HPKE_KEYS`. The Django fields use `settings.XWING_HPKE_KEYRING` (a `Keyring` or a callable), and otherwise `XWING_HPKE_KEYS`.

SQLAlchemy (`pip install "xwing-hpke[sqlalchemy]"`):

<!-- check: run -->
```python
from sqlalchemy import Column, Integer, String, create_engine, select, text
from sqlalchemy.orm import DeclarativeBase, Session
from xwing_hpke import Keyring, SecretKey
from xwing_hpke.sqlalchemy import EncryptedJSON, EncryptedText

keyring = Keyring([SecretKey.generate()])


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    name = Column(String)
    email = Column(EncryptedText(keyring))
    profile = Column(EncryptedJSON(keyring, aad_extra=["tenant-1"]))


engine = create_engine("sqlite://", hide_parameters=True)
Base.metadata.create_all(engine)

with Session(engine) as session:
    session.add(User(name="Ada", email="ada@example.com", profile={"plan": "pro"}))
    session.commit()

with Session(engine) as session:
    user = session.scalars(select(User)).one()
    assert user.email == "ada@example.com" and user.profile == {"plan": "pro"}

# The database holds ciphertext, not the address.
with engine.connect() as connection:
    stored = connection.execute(text("select email from users")).scalar_one()
assert stored.startswith("pqe1") and "ada@example.com" not in stored
print("sqlalchemy ok")
```

Django (`pip install "xwing-hpke[django]"`):

<!-- check: run -->
```python
import django
from django.conf import settings
from xwing_hpke import Keyring, SecretKey

settings.configure(
    DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}},
    INSTALLED_APPS=[],
    XWING_HPKE_KEYRING=Keyring([SecretKey.generate()]),
)
django.setup()

from django.db import connection, models  # noqa: E402
from xwing_hpke.django import EncryptedJSONField, EncryptedTextField  # noqa: E402


class Customer(models.Model):
    name = models.CharField(max_length=100)
    email = EncryptedTextField()
    profile = EncryptedJSONField(aad_extra=["tenant-1"])

    class Meta:
        app_label = "shop"


with connection.schema_editor() as schema:
    schema.create_model(Customer)

Customer.objects.create(name="Ada", email="ada@example.com", profile={"plan": "pro"})
customer = Customer.objects.get(name="Ada")
assert customer.email == "ada@example.com" and customer.profile == {"plan": "pro"}

with connection.cursor() as cursor:
    cursor.execute("select email from shop_customer")
    stored = cursor.fetchone()[0]
assert stored.startswith("pqe1") and "ada@example.com" not in stored
print("django ok")
```

### What the AAD binds

The AAD is `[table, column, *aad_extra]` and the context is `"xwing-hpke:db"`. A ciphertext copied to a different column, or read by a column with a different `aad_extra`, fails to decrypt. `NULL` passes through unchanged. `aad_extra` (a SQLAlchemy type argument or a Django field argument) adds your own static values, for example a tenant id, after the table and column names. It separates columns and configurations from each other.

`aad_extra` does **not** stop row swapping: every row of a column shares the same AAD, so a ciphertext copied from one row to another row of the same column still decrypts there, with or without `aad_extra`. Per-row AAD (for example the primary key) is not part of v1. If row integrity matters, protect it another way (database permissions, signed rows).

### Limitations

- **No filtering or ordering.** Encrypted columns cannot be filtered on, because ciphertext is randomised. Only `IS NULL` is allowed. SQLAlchemy refuses `order_by` on them too. Django cannot hook query ordering, so `order_by()` on an encrypted field runs and sorts by ciphertext, which is meaningless. Do not use it. A Django system check (`xwing_hpke.E001`) rejects `Meta.ordering` that names an encrypted field, including `-ssn`, `owner__ssn` (followed through relations) and expressions such as `F("ssn").asc()`. It does not see annotations or transforms (`name__lower`), and does not cover `order_by()` calls.
- **SQLAlchemy error text.** Importing `xwing_hpke.sqlalchemy` installs a `handle_error` hook on every engine. It hides the parameters of any bind-phase error (a bind processor failing, for any column, encrypted or not), because those errors carry the unprocessed values of the whole row. Errors raised after execution keep their parameters. Also set `create_engine(..., hide_parameters=True)` for your own statements.
- **Encrypt-only updates.** Updating one column of a row that you loaded without its encrypted columns must not decrypt them. In SQLAlchemy use `update(Model).where(...).values(...)` or `load_only(...)`. In Django use `QuerySet.update(...)` and `.only(...)`.
- **Strict types.** Django fields take exact types (`str`, `bytes`, JSON-serialisable values). No coercion is performed, and anything else raises `InvalidArgumentError`.
- **PostgreSQL `bytea`.** Not supported for `EncryptedBytes` and `EncryptedBinaryField`. Binary mode is verified on SQLite. Use the text types.
- **JSON profile.** `Keyring.encrypt_json` and `decrypt_json`, and the SQLAlchemy and Django JSON columns, follow one profile shared by every binding. The output is compact UTF-8 with no NaN or infinities. Nesting deeper than 512 is refused (`InvalidArgumentError` on write, `InvalidFormatError` on read, measured without recursion). Malformed JSON is an `InvalidFormatError`, never a `JSONDecodeError`, which would carry the document. With duplicate member names the last one wins. Errors never echo the input. Integers outside ±(2^53 − 1) are not portable across bindings, because JavaScript reads them as doubles, so store them as strings.
- **Plaintext in memory.** The binding keeps no plaintext of its own beyond what your ORM holds. Model objects loaded through the encrypted types or fields carry the **decrypted** values in their attributes. Do not pickle them, put them in a cache, a session store or a task queue that is not as trusted as your database, or log them.

## Errors

Every error is an `XWingHPKEError` with a stable `.code` string that is the same in every language. Messages never contain plaintext or keys.

| Class | Codes | What it means for you |
|---|---|---|
| `InvalidFormatError` | `invalid_format`, `unsupported_version`, `unsupported_suite` | The input is not a valid xwing-hpke object, or comes from an unsupported version or suite. Stored data is damaged or was not written by this library. |
| `InvalidKeyError` | `invalid_key` | The key bytes or text fail validation. |
| `UnknownKeyError` | `unknown_key` | The keyring has no secret key for the object. You may hold only the public half, or the key was rotated out too early. |
| `DecryptionError` | `decryption_failed` | Wrong key, wrong `aad` or `context`, or tampered data. These cases are deliberately not told apart. |
| `ReplayError` | `request_expired`, `replay_detected`, `replay_store_full` | HTTP freshness failed: the timestamp is outside the window, the request id was seen, or the in-memory store is full. |
| `InvalidArgumentError` (also a `ValueError`) | `invalid_argument` | Bad caller input: wrong type, oversized part, a bad option, or an empty keyring used to encrypt. |
| `RandomnessError` | `rng_failure` | The operating system random number generator failed. |

The middleware turns these into plain replies without a reason: 400 for bad or replayed requests, 503 for a replay store that fails or is full, and 500 for responses it cannot seal.

## Security notes

- **What is protected.** Confidentiality and integrity of payloads against someone who records traffic or database contents today and has a large quantum computer later. The [threat model](https://github.com/0xV8/xwing-hpke/blob/main/docs/architecture/overview.md#threat-model) lists what is not protected, including sender authenticity, forward secrecy, metadata such as sizes and key ids, and denial of service.
- **Plaintext in memory.** Loaded records and decrypted values are plain Python objects. The package does not wipe them. Secret key text is handled inside the native module and is never copied into a Python string by the `Keyring([...])` constructor, but `SecretKey.to_text()` and `to_bytes()` return the secret.
- **Forgeable statuses.** Only the request method, the target and the body are authenticated, and a status is authenticated only for responses that have a body. An attacker on the path can replace an exchange with an unauthenticated 204, 205 or 304, or with an error status. Do not treat those as proof that a request succeeded.
- **Sender not authenticated.** Anyone who has the public key can encrypt to it. Combine encryption with your own authentication.
- **Rate limiting.** Anyone holding the public key can send valid requests and fill the replay store. Put rate limiting in front of the server.
- **Not audited.** The primitives are formally verified (libcrux ML-KEM, X25519 and ChaCha20-Poly1305 through `hpke-rs`) and the rest comes from RustCrypto crates. xwing-hpke itself has not been independently audited.
- **Report a vulnerability** privately: [open a security advisory](https://github.com/0xV8/xwing-hpke/security/advisories/new). See [SECURITY.md](https://github.com/0xV8/xwing-hpke/blob/main/SECURITY.md).

## Other languages

Every binding is byte-compatible, because all of them run the same Rust core and pass the same shared test vectors. Data encrypted in one language decrypts in any other.

- [Node.js package](https://github.com/0xV8/xwing-hpke/blob/main/bindings/node/README.md)
- [Ruby package](https://github.com/0xV8/xwing-hpke/blob/main/bindings/ruby/README.md)
- [Rust crate](https://github.com/0xV8/xwing-hpke/tree/main/crates/xwing-hpke)

## License

xwing-hpke is source-available under the [xwing-hpke License 1.1](https://github.com/0xV8/xwing-hpke/blob/main/LICENSE).

- Free for everyone, including commercial use.
- Modifying the library or distributing a modified version needs prior written permission from the copyright holder.
- Contributions are welcome under section 5 of the license. Forking and changing the code to send a pull request is allowed; other modification and distributing modified versions still need permission. See [CONTRIBUTING.md](https://github.com/0xV8/xwing-hpke/blob/main/CONTRIBUTING.md).

Copyright (c) 2026 Vipin.

## Development

The Python gate runs `ruff check`, `ruff format --check`, `mypy --strict python/xwing_hpke` and `pytest` with `--cov=xwing_hpke --cov-branch --cov-fail-under=100`. See [CONTRIBUTING.md](https://github.com/0xV8/xwing-hpke/blob/main/CONTRIBUTING.md).
