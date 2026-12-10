"""The WSGI middleware driven directly with WSGI environs."""

from __future__ import annotations

import io
import logging
from collections.abc import Callable, Iterable
from typing import Any

import pytest
from xwing_hpke import Keyring, MemoryReplayStore
from xwing_hpke._native import REJECTION_BODY
from xwing_hpke.http import MEDIA_TYPE, SealedRequest, seal_request
from xwing_hpke.wsgi import XWingHPKEMiddleware

Result = tuple[str, list[tuple[str, str]], bytes]


def call(app: Any, environ: dict[str, Any]) -> Result:
    captured: list[Any] = []
    written: list[bytes] = []

    def start_response(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> Any:
        captured[:] = [status, headers]
        return written.append

    result = app(environ, start_response)
    try:
        body = b"".join([*written, *result])
    finally:
        if hasattr(result, "close"):
            result.close()
    return captured[0], captured[1], body


def environ_for(
    sealed: SealedRequest | None,
    *,
    method: str = "POST",
    path: str = "/echo",
    query: str = "",
    body: bytes | None = None,
    **extra: Any,
) -> dict[str, Any]:
    payload = sealed.body if body is None and sealed is not None else (body or b"")
    environ: dict[str, Any] = {
        "REQUEST_METHOD": method,
        "SCRIPT_NAME": "",
        "PATH_INFO": path,
        "QUERY_STRING": query,
        "wsgi.input": io.BytesIO(payload),
        "CONTENT_LENGTH": str(len(payload)),
        "HTTP_X_KEEP": "1",
    }
    if sealed is not None:
        for key, value in sealed.headers.items():
            if key == "Content-Type":
                environ["CONTENT_TYPE"] = value
            else:
                environ["HTTP_" + key.upper().replace("-", "_")] = value
    environ.update(extra)
    return environ


def echo_app(environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
    body = environ["wsgi.input"].read(int(environ["CONTENT_LENGTH"]))
    write = start_response("200 OK", [("Content-Type", "text/plain"), ("Set-Cookie", "a=1")])
    write(b"w:")
    return [b"re:", body]


def post(ring: Keyring, body: bytes = b"hi", target: str = "/echo") -> SealedRequest:
    return seal_request(ring.primary_public_key, "POST", target, body, "text/plain")  # type: ignore[arg-type]


def test_round_trip_through_the_environ(ring: Keyring) -> None:
    app = XWingHPKEMiddleware(echo_app, ring)
    sealed = post(ring)
    environ = environ_for(sealed)
    status, headers, body = call(app, environ)
    assert status == "200 OK"
    assert ("content-type", MEDIA_TYPE) in headers and ("Set-Cookie", "a=1") in headers
    assert sealed.open_response(200, body) == ("text/plain", b"w:re:hi")


def test_the_app_sees_the_decrypted_environ(ring: Keyring) -> None:
    seen: dict[str, Any] = {}

    def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        seen.update(
            body=environ["wsgi.input"].read(),
            content_type=environ.get("CONTENT_TYPE"),
            length=environ["CONTENT_LENGTH"],
            keep=environ["HTTP_X_KEEP"],
            header="HTTP_PQE_REQUEST" in environ,
        )
        start_response("200 OK", [])
        return iter(())

    sealed = post(ring)
    call(XWingHPKEMiddleware(app, ring), environ_for(sealed))
    assert seen == {"body": b"hi", "content_type": "text/plain", "length": "2", "keep": "1", "header": False}
    sealed = seal_request(ring.primary_public_key, "GET", "/echo")
    call(XWingHPKEMiddleware(app, ring), environ_for(sealed, method="GET", body=b""))
    assert seen["content_type"] is None and seen["length"] == "0"  # bodyless: no inner content type


def test_target_prefers_the_server_supplied_raw_uri(ring: Keyring) -> None:
    app = XWingHPKEMiddleware(echo_app, ring)
    sealed = post(ring, target="/a%2Fb?x=1")
    assert call(app, environ_for(sealed, path="/a/b", query="x=1", RAW_URI="/a%2Fb?x=1"))[0] == "200 OK"
    sealed = post(ring, target="/a%2Fb?x=2")
    assert call(app, environ_for(sealed, path="/a/b", REQUEST_URI="/a%2Fb?x=2"))[0] == "200 OK"
    sealed = post(ring, target="/app/a%20b?x=1")
    assert call(app, environ_for(sealed, path="/a b", query="x=1", SCRIPT_NAME="/app"))[0] == "200 OK"
    sealed = post(ring, target="/echo")
    assert call(app, environ_for(sealed))[0] == "200 OK"


def test_a_missing_content_length_needs_a_terminated_stream(
    ring: Keyring, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="xwing_hpke")
    app = XWingHPKEMiddleware(echo_app, ring)
    sealed = post(ring)
    environ = environ_for(sealed)
    del environ["CONTENT_LENGTH"]
    status, _, body = call(app, environ)  # PEP 3333: no length and no terminator means no body
    assert (status, body) == ("400 Bad Request", REJECTION_BODY.encode())
    assert "length_required" in caplog.text
    environ = environ_for(sealed, CONTENT_LENGTH="junk")
    assert call(XWingHPKEMiddleware(echo_app, ring), environ)[0].startswith("400")
    assert "invalid content-length" in caplog.text
    environ = environ_for(sealed, CONTENT_LENGTH="\u00b2")  # a non-ASCII digit must not crash int()
    assert call(XWingHPKEMiddleware(echo_app, ring), environ)[0].startswith("400")


def test_a_terminated_stream_without_a_length_is_read_in_chunks(ring: Keyring) -> None:
    class Chunky(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:  # never hands out more than 100 bytes
            return super().read(min(100, size or 100) if size is not None and size > 0 else 100)

    sealed = post(ring)
    environ = environ_for(sealed)
    del environ["CONTENT_LENGTH"]
    environ["wsgi.input_terminated"] = True
    environ["wsgi.input"] = Chunky(sealed.body)
    status, _, body = call(XWingHPKEMiddleware(echo_app, ring), environ)
    assert status == "200 OK" and sealed.open_response(200, body)[1] == b"w:re:hi"
    big = post(ring, b"x" * 3000)
    environ = environ_for(big)
    del environ["CONTENT_LENGTH"]
    environ["wsgi.input_terminated"] = True
    environ["wsgi.input"] = Chunky(big.body)
    assert call(XWingHPKEMiddleware(echo_app, ring, max_body_bytes=1000), environ)[0].startswith("413")


def test_limits_and_plain_error_replies(ring: Keyring) -> None:
    sealed = post(ring, b"x" * 3000)
    status, headers, _ = call(XWingHPKEMiddleware(echo_app, ring, max_body_bytes=1000), environ_for(sealed))
    assert status.startswith("413 ") and ("content-type", "text/plain; charset=utf-8") in headers
    full = XWingHPKEMiddleware(echo_app, ring, replay_store=MemoryReplayStore(capacity=1))
    for expected in ("200 OK", "503 Service Unavailable"):
        assert call(full, environ_for(post(ring)))[0] == expected
    assert call(XWingHPKEMiddleware(echo_app, ring), environ_for(None, method="POST"))[0].startswith("400")


def test_header_form_must_not_carry_a_body(ring: Keyring) -> None:
    app = XWingHPKEMiddleware(echo_app, ring)
    sealed = seal_request(ring.primary_public_key, "GET", "/echo")
    assert call(app, environ_for(sealed, method="GET", body=b""))[0] == "200 OK"
    sealed = seal_request(ring.primary_public_key, "GET", "/echo")
    assert call(app, environ_for(sealed, method="GET", body=b"smuggled"))[0].startswith("400")
    sealed = seal_request(ring.primary_public_key, "GET", "/echo")
    environ = environ_for(sealed, method="GET", body=b"", HTTP_TRANSFER_ENCODING="chunked")
    assert call(app, environ)[0].startswith("400")


def test_streamed_and_lazy_responses_are_buffered(ring: Keyring) -> None:
    class Body:
        closed = False

        def __iter__(self) -> Iterable[bytes]:
            yield b"one,"
            yield b"two"

        def close(self) -> None:
            Body.closed = True

    def lazy(environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        def generate() -> Iterable[bytes]:
            start_response("201 Created", [("Content-Type", "text/csv")])  # called only while iterating
            yield from Body()

        return generate()

    sealed = post(ring)
    _, _, body = call(XWingHPKEMiddleware(lazy, ring), environ_for(sealed))
    assert sealed.open_response(201, body) == ("text/csv", b"one,two")

    def closing(environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        start_response("200 OK", [])
        return Body()

    sealed = post(ring)
    _, _, body = call(XWingHPKEMiddleware(closing, ring), environ_for(sealed))
    assert Body.closed and sealed.open_response(200, body) == ("", b"one,two")


def test_head_and_no_content_are_not_wrapped(ring: Keyring) -> None:
    def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        start_response("204 No Content" if environ["REQUEST_METHOD"] == "POST" else "200 OK", [("X-A", "b")])
        return [b"" if environ["REQUEST_METHOD"] == "POST" else b"x"]

    sealed = seal_request(ring.primary_public_key, "HEAD", "/echo")
    status, headers, body = call(XWingHPKEMiddleware(app, ring), environ_for(sealed, method="HEAD", body=b""))
    assert (status, headers, body) == ("200 OK", [("X-A", "b"), ("cache-control", "no-store")], b"")
    sealed = post(ring)
    assert call(XWingHPKEMiddleware(app, ring), environ_for(sealed))[0] == "204 No Content"


def test_an_unsealable_response_is_a_500(ring: Keyring) -> None:
    def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> Iterable[bytes]:
        start_response("200 OK", [("Content-Type", "x\x01y")])
        return [b"data"]

    sealed = post(ring)
    status, _, body = call(XWingHPKEMiddleware(app, ring), environ_for(sealed))
    assert (status, body) == ("500 Internal Server Error", REJECTION_BODY.encode())


def test_pass_through_and_exempt(ring: Keyring) -> None:
    app = XWingHPKEMiddleware(echo_app, ring, exempt_paths=["/echo"])
    environ = environ_for(None, body=b"plain", CONTENT_TYPE="text/plain")
    status, headers, body = call(app, environ)
    assert status == "200 OK" and body == b"w:re:plain" and ("Content-Type", "text/plain") in headers
    open_policy = XWingHPKEMiddleware(echo_app, ring, require_encryption=False)
    assert call(open_policy, environ_for(None, body=b"plain"))[2] == b"w:re:plain"


def test_public_key_endpoint(ring: Keyring) -> None:
    app = XWingHPKEMiddleware(echo_app, ring, serve_public_keys=True)
    status, headers, body = call(
        app, environ_for(None, method="GET", path="/.well-known/xwing-hpke-keys", body=b"")
    )
    assert status == "200 OK" and ("content-type", "application/json") in headers
    assert ring.primary_public_key.id.encode() in body  # type: ignore[union-attr]
