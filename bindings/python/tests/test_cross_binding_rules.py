"""Cross-binding rules fixed during Stage 2 (Contract 02) plus the Python wrapper classes."""

from __future__ import annotations

import pytest
import xwing_hpke
from xwing_hpke import DataKey, Keyring, PublicKey, SecretKey
from xwing_hpke.http import MEDIA_TYPE, REQUEST_HEADER, seal_request

from .servers import FACTORIES


@pytest.fixture(params=sorted(FACTORIES))
def make(request: pytest.FixtureRequest, ring: Keyring):  # type: ignore[no-untyped-def]
    return lambda **options: FACTORIES[request.param](ring, **options)


def test_what_counts_as_an_encrypted_request(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    # a bodyless method with an empty or missing PQE-Request header is plaintext
    assert server.send("GET", "/hello", {REQUEST_HEADER: ""}, b"").status == 400
    # a bodyless method does not count as encrypted just because of the media type
    assert server.send("GET", "/hello", {"Content-Type": MEDIA_TYPE}, b"x").status == 400
    # a body method needs the media type; the header alone is plaintext
    sealed = seal_request(ring.primary_public_key, "GET", "/echo")
    assert server.send("POST", "/echo", sealed.headers, b"").status == 400


def test_validators_are_dropped_from_encrypted_responses(ring):  # type: ignore[no-untyped-def]
    from flask import Flask, Response
    from xwing_hpke.wsgi import XWingHPKEMiddleware

    app = Flask(__name__)

    @app.get("/v")
    def view() -> Response:
        return Response(
            "x",
            headers={
                "ETag": '"a"',
                "Content-MD5": "z",
                "Last-Modified": "now",
                "Content-Encoding": "identity",
                "X-Keep": "1",
            },
        )

    app.wsgi_app = XWingHPKEMiddleware(app.wsgi_app, ring)  # type: ignore[method-assign]
    sealed = seal_request(ring.primary_public_key, "GET", "/v")
    reply = app.test_client().get("/v", headers=sealed.headers)
    names = {k.lower() for k, _ in reply.headers}
    assert {"etag", "content-md5", "last-modified", "content-encoding"}.isdisjoint(names)
    assert "x-keep" in names and reply.headers["Content-Type"] == MEDIA_TYPE


def test_replay_store_failures_fail_closed(make, ring):  # type: ignore[no-untyped-def]
    class Down:
        def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
            raise ConnectionError("redis down")

    server = make(replay_store=Down())
    sealed = seal_request(ring.primary_public_key, "POST", "/echo", b"x", "text/plain")
    reply = server.send("POST", "/echo", sealed.headers, sealed.body)
    assert reply.status == 503 and server.seen == []


def test_key_objects_are_not_constructible_or_mixed_up(secret_key: SecretKey) -> None:
    for cls in (PublicKey, SecretKey, DataKey):
        with pytest.raises(TypeError):
            cls()
    assert secret_key.public_key == PublicKey.from_text(secret_key.public_key.to_text())
    assert secret_key.public_key != "other" and len({secret_key.public_key, secret_key.public_key}) == 1
    with pytest.raises(TypeError):
        Keyring().add_secret_key(secret_key.public_key)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        DataKey.generate().wrap("pqe1pk:")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        import pickle

        pickle.dumps(secret_key)
    assert xwing_hpke.Keyring([secret_key]).encrypt_json({"a": 1}).startswith("pqe1m:")
