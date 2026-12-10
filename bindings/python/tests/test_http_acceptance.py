"""Contract 02 acceptance check 4: every HTTP adapter against its real framework."""

from __future__ import annotations

import json
import time

import pytest
from xwing_hpke import DecryptionError, Keyring, SecretKey
from xwing_hpke._native import REJECTION_BODY, WELL_KNOWN_PATH, public_keys_document
from xwing_hpke.http import MEDIA_TYPE, REQUEST_HEADER, seal_request

from .servers import FACTORIES, Server


@pytest.fixture(params=sorted(FACTORIES))
def make(request: pytest.FixtureRequest, ring: Keyring):  # type: ignore[no-untyped-def]
    def build(**options: object) -> Server:
        return FACTORIES[request.param](ring, **options)

    return build


def post_json(server: Server, ring: Keyring, target: str = "/echo?x=1", **seal: object):  # type: ignore[no-untyped-def]
    body = json.dumps({"n": 1, "text": "café"}).encode()
    sealed = seal_request(ring.primary_public_key, "POST", target, body, "application/json", **seal)  # type: ignore[arg-type]
    return body, sealed, server.send("POST", target, sealed.headers, sealed.body)


def test_post_json_round_trip(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    body, sealed, reply = post_json(server, ring)
    assert reply.status == 200
    assert reply.headers["content-type"] == MEDIA_TYPE
    assert reply.headers["x-echo"] == "1"  # headers other than the content type pass through
    assert sealed.open_response(reply.status, reply.body) == ("application/json", body)
    assert server.seen == [{"body": body, "content_type": "application/json"}]  # app never sees ciphertext


def test_get_uses_the_header_form(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    sealed = seal_request(ring.primary_public_key, "GET", "/hello")
    assert sealed.body == b"" and list(sealed.headers) == [REQUEST_HEADER]
    reply = server.send("GET", "/hello", sealed.headers, b"")
    assert reply.status == 200
    content_type, body = sealed.open_response(reply.status, reply.body)
    assert content_type.startswith("application/json") and json.loads(body) == {"hello": "world"}
    assert server.seen[0]["content_type"] is None  # no inner content type for a bodyless request


def test_tampered_body_is_400(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    sealed = seal_request(ring.primary_public_key, "POST", "/echo", b"x", "text/plain")
    bad = bytearray(sealed.body)
    bad[-1] ^= 1
    reply = server.send("POST", "/echo", sealed.headers, bytes(bad))
    assert (reply.status, reply.body) == (400, b"invalid encrypted request")
    assert server.seen == []


def test_replay_is_400(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    sealed = seal_request(ring.primary_public_key, "POST", "/echo", b"x", "text/plain")
    assert server.send("POST", "/echo", sealed.headers, sealed.body).status == 200
    again = server.send("POST", "/echo", sealed.headers, sealed.body)
    assert (again.status, again.body) == (400, b"invalid encrypted request")
    assert len(server.seen) == 1


def test_expired_request_is_400(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    sealed = seal_request(ring.primary_public_key, "POST", "/echo", b"x", now=int(time.time()) - 1000)
    assert server.send("POST", "/echo", sealed.headers, sealed.body).status == 400
    ok = seal_request(ring.primary_public_key, "POST", "/echo", b"x", now=int(time.time()) - 200)
    assert server.send("POST", "/echo", ok.headers, ok.body).status == 200
    tight = make(window_seconds=5)
    old = seal_request(ring.primary_public_key, "POST", "/echo", b"x", now=int(time.time()) - 60)
    assert tight.send("POST", "/echo", old.headers, old.body).status == 400


def test_plaintext_is_400_when_required(make):  # type: ignore[no-untyped-def]
    server = make()
    post = server.send("POST", "/echo", {"Content-Type": "text/plain"}, b"hello")
    assert (post.status, post.body) == (400, REJECTION_BODY.encode())
    assert server.send("GET", "/hello", {}, b"").status == 400
    assert server.seen == []


def test_plaintext_allowed_when_not_required(make):  # type: ignore[no-untyped-def]
    server = make(require_encryption=False)
    reply = server.send("POST", "/echo", {"Content-Type": "text/plain"}, b"hello")
    assert (reply.status, reply.body) == (200, b"hello")
    assert reply.headers["content-type"].startswith("text/plain")  # not encrypted


def test_exempt_path_passes_unencrypted(make):  # type: ignore[no-untyped-def]
    server = make(exempt_paths=["/open"])
    reply = server.send("GET", "/open", {}, b"")
    assert (reply.status, reply.body) == (200, b"public")
    assert server.send("GET", "/hello", {}, b"").status == 400  # other paths stay protected


def test_body_limit_is_413(make, ring):  # type: ignore[no-untyped-def]
    server = make(max_body_bytes=2000)
    big = seal_request(ring.primary_public_key, "POST", "/echo", b"x" * 5000, "text/plain")
    reply = server.send("POST", "/echo", big.headers, big.body)
    assert reply.status == 413
    small = seal_request(ring.primary_public_key, "POST", "/echo", b"x" * 10, "text/plain")
    assert server.send("POST", "/echo", small.headers, small.body).status == 200
    huge_header = server.send("GET", "/hello", {REQUEST_HEADER: "A" * 5000}, b"")
    assert huge_header.status == 413


def test_public_key_endpoint(make, ring):  # type: ignore[no-untyped-def]
    server = make(serve_public_keys=True)
    reply = server.send("GET", WELL_KNOWN_PATH, {}, b"")
    assert reply.status == 200 and reply.headers["content-type"] == "application/json"
    document = json.loads(reply.body)
    pk = ring.primary_public_key
    assert document == {"primary": pk.id, "keys": [{"id": pk.id, "public_key": pk.to_text()}]}
    assert reply.body == public_keys_document(ring._h).encode()  # the core's exact bytes
    assert make().send("GET", WELL_KNOWN_PATH, {}, b"").status == 400  # off by default: path is protected


def test_wrong_target_is_400_with_bind_target(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    sealed = seal_request(ring.primary_public_key, "POST", "/echo?x=1", b"x", "text/plain")
    assert server.send("POST", "/echo?x=2", sealed.headers, sealed.body).status == 400
    unbound = make(bind_target=False)
    sealed = seal_request(ring.primary_public_key, "POST", "", b"x", "text/plain")
    assert unbound.send("POST", "/echo?x=2", sealed.headers, sealed.body).status == 200


def test_streamed_response_is_buffered_and_encrypted(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    sealed = seal_request(ring.primary_public_key, "GET", "/stream")
    reply = server.send("GET", "/stream", sealed.headers, b"")
    assert reply.headers["content-type"] == MEDIA_TYPE
    assert sealed.open_response(reply.status, reply.body)[1] == b"one,two,three"


def test_empty_response_is_not_wrapped(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    sealed = seal_request(ring.primary_public_key, "GET", "/nobody")
    reply = server.send("GET", "/nobody", sealed.headers, b"")
    assert (reply.status, reply.body) == (204, b"")
    assert sealed.open_response(204, reply.body) == ("", b"")


def test_error_status_is_bound_into_the_response(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    sealed = seal_request(ring.primary_public_key, "POST", "/boom", b"x", "text/plain")
    reply = server.send("POST", "/boom", sealed.headers, sealed.body)
    assert reply.status == 418
    with pytest.raises(DecryptionError):  # an attacker cannot change the status code
        sealed.open_response(200, reply.body)


def test_unknown_key_and_conflicting_forms_are_400(make, ring):  # type: ignore[no-untyped-def]
    server = make()
    stranger = SecretKey.generate().public_key
    sealed = seal_request(stranger, "POST", "/echo", b"x", "text/plain")
    assert server.send("POST", "/echo", sealed.headers, sealed.body).status == 400
    own = seal_request(ring.primary_public_key, "POST", "/echo", b"x", "text/plain")
    both = {**own.headers, REQUEST_HEADER: "AAAA"}  # the header is not the encrypted form of a POST: ignored
    assert server.send("POST", "/echo", both, own.body).status == 200
    get = seal_request(ring.primary_public_key, "GET", "/hello")
    assert server.send("GET", "/hello", get.headers, b"smuggled").status == 400
    assert server.send("GET", "/hello", {REQUEST_HEADER: "not base64!"}, b"").status == 400
