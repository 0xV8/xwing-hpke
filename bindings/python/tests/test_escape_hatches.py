"""Round-2 rules for the ASGI and WSGI middleware: header views, upgrades, early hints,
response limits, size boundaries and the conditional-request oracle. Both adapters, real frameworks."""

from __future__ import annotations

import asyncio
import io
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from asgiref.wsgi import WsgiToAsgi
from flask import Flask
from flask import Response as FlaskResponse
from xwing_hpke import InvalidFormatError, Keyring, _native
from xwing_hpke._native import REJECTION_BODY
from xwing_hpke.asgi import XWingHPKEMiddleware as AsgiMiddleware
from xwing_hpke.http import seal_request
from xwing_hpke.httpx import XWingHPKETransport
from xwing_hpke.wsgi import XWingHPKEMiddleware as WsgiMiddleware

from .drivers import DRIVERS, Answer, Driver, Seen, default_handler
from .test_hardening import opened, sealed_get, sealed_post

STRIPPED = sorted(set(_native.STRIPPED_REQUEST_HEADERS) - {"pqe-request"})  # that one is the envelope


def names_seen(seen: Seen) -> set[str]:
    return {k.lower().replace("_", "-") for k in seen.headers}


# ------------------------------------------------------------------ P2-2: the conditional oracle


def test_an_injected_conditional_header_cannot_turn_a_sealed_200_into_a_304(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    def conditional(seen: Seen) -> Answer:  # what Django ConditionalGetMiddleware or send_file do
        if "if-none-match" in seen.headers or "if-modified-since" in seen.headers:
            return Answer(304)
        return Answer(200, [("content-type", "text/plain"), ("etag", '"v1"')], b"secret")

    server = make(conditional)
    for header in ("if-none-match", "if-modified-since", "if-match", "if-unmodified-since"):
        sealed = sealed_get(ring)
        out = server.send("GET", "/echo", {**sealed.headers, header: '"v1"'})
        assert out.status == 200 and opened(out, sealed)[1] == b"secret", header


# ------------------------------------------------------------------ P2-4: every header view


@pytest.mark.parametrize("header", STRIPPED)
@pytest.mark.parametrize("spelling", ["underscore", "upper_underscore", "mixed"])
def test_underscore_and_case_spellings_of_stripped_headers_are_removed(
    make: Callable[..., Driver], ring: Keyring, header: str, spelling: str
) -> None:
    name = {
        "underscore": header.replace("-", "_"),
        "upper_underscore": header.replace("-", "_").upper(),
        "mixed": header.title(),
    }[spelling]
    server = make()
    for sealed, method in ((sealed_post(ring), "POST"), (sealed_get(ring), "GET")):
        assert (
            server.send(method, "/echo", {**sealed.headers, name: "x", "x-keep": "1"}, sealed.body).status
            == 200
        )
        assert header not in names_seen(server.seen[-1]) and server.seen[-1].headers["x-keep"] == "1"


def test_a_wsgi_app_behind_an_asgi_bridge_never_sees_a_stripped_header(ring: Keyring) -> None:
    """asgiref folds `-` and `_` into the same HTTP_* key, so the ASGI headers must be clean."""
    environs: list[dict[str, Any]] = []

    def wsgi_app(environ: dict[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
        environs.append(dict(environ))
        start_response("200 OK", [("content-type", "text/plain")])
        return [b"ok"]

    middleware = AsgiMiddleware(WsgiToAsgi(wsgi_app), ring)
    sealed = sealed_get(ring)
    hostile = {"x_http_method_override": "DELETE", "accept_encoding": "gzip", "x_original_url": "/admin"}
    hostile |= {"if_none_match": '"a"', "range": "bytes=0-1", "x-method-override": "PUT"}
    headers = [(k.lower().encode(), v.encode()) for k, v in {**sealed.headers, **hostile}.items()]
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/echo",
        "raw_path": b"/echo",
        "query_string": b"",
        "headers": headers,
        "server": ("h", 80),
        "client": ("c", 1),
        "scheme": "http",
        "http_version": "1.1",
        "root_path": "",
    }
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(middleware(scope, receive, send))
    assert sent[0]["status"] == 200
    leaked = [k for k in environs[0] if k.startswith("HTTP_") and k[5:].replace("_", "-").lower() in STRIPPED]
    assert leaked == []


def test_the_pqe_request_header_never_reaches_the_application(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    server = make()
    sealed = sealed_get(ring)
    assert "PQE-Request" in sealed.headers
    assert server.send("GET", "/echo", sealed.headers).status == 200
    assert "pqe-request" not in names_seen(server.seen[-1])


# ------------------------------------------------------------------ P2-7: upgrades and raw channels


@pytest.mark.parametrize(
    "headers",
    [
        {"upgrade": "websocket", "connection": "Upgrade"},
        {"upgrade": "h2c"},
        {"connection": "keep-alive, Upgrade"},
    ],
)
def test_an_encrypted_request_asking_for_an_upgrade_is_refused_before_the_app_runs(
    make: Callable[..., Driver], ring: Keyring, headers: dict[str, str]
) -> None:
    server = make()
    sealed = sealed_get(ring)
    out = server.send("GET", "/echo", {**sealed.headers, **headers})
    assert out.status == 500 and out.body == REJECTION_BODY.encode() and server.seen == []
    post = sealed_post(ring)
    assert server.send("POST", "/echo", {**post.headers, **headers}, post.body).status == 500
    assert server.seen == []


def test_a_plain_connection_header_is_not_an_upgrade(make: Callable[..., Driver], ring: Keyring) -> None:
    server = make()
    sealed = sealed_get(ring)
    assert server.send("GET", "/echo", {**sealed.headers, "connection": "keep-alive"}).status == 200


def test_the_wsgi_websocket_channel_is_removed(ring: Keyring) -> None:
    server = DRIVERS["wsgi"](ring, default_handler)
    sealed = sealed_post(ring)
    assert (
        server.send("POST", "/echo", sealed.headers, sealed.body, extra={"wsgi.websocket": object()}).status
        == 200
    )
    assert "wsgi.websocket" not in server.seen[-1].raw


# ------------------------------------------------------------------ P2-8: early hints


def test_early_hints_are_suppressed_and_the_request_still_succeeds(ring: Keyring) -> None:
    sealed = sealed_get(ring)
    seen_extensions: list[Any] = []

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        seen_extensions.append(dict(scope["extensions"]))
        await send({"type": "http.response.early_hint", "links": [b"</style.css>; rel=preload"]})
        await send(
            {"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]}
        )
        await send({"type": "http.response.body", "body": b"hello"})

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/echo",
        "raw_path": b"/echo",
        "headers": [(k.lower().encode(), v.encode()) for k, v in sealed.headers.items()],
        "extensions": {"http.response.early_hint": {}, "keep": {}},
    }
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(AsgiMiddleware(app, ring)(scope, receive, send))
    assert seen_extensions == [{"keep": {}}]  # the server's capability is not offered to the app
    assert [m["type"] for m in sent] == ["http.response.start", "http.response.body"]
    assert sent[0]["status"] == 200 and sealed.open_response(200, sent[1]["body"])[1] == b"hello"


# ------------------------------------------------------------------ P2-3: max_response_bytes


@pytest.mark.parametrize("limit", [1, 7, 4096])
def test_a_response_of_exactly_the_limit_is_sealed_and_one_byte_more_is_not(
    make: Callable[..., Driver], ring: Keyring, limit: int
) -> None:
    for size, ok in ((limit, True), (limit + 1, False)):
        server = make(
            lambda seen, size=size: Answer(200, [("content-type", "text/plain")], b"x" * size),
            max_response_bytes=limit,
        )
        sealed = sealed_get(ring)
        out = server.send("GET", "/echo", sealed.headers)
        if ok:
            assert out.status == 200 and opened(out, sealed)[1] == b"x" * size
        else:
            assert out.status == 500 and out.body == REJECTION_BODY.encode()
            assert out.header("content-type") != _native.MEDIA_TYPE


def test_the_default_response_limit_is_16_mib(ring: Keyring) -> None:
    from xwing_hpke._server import DEFAULT_MAX_RESPONSE_BYTES

    assert DEFAULT_MAX_RESPONSE_BYTES == 16 * 1024 * 1024
    assert AsgiMiddleware(lambda *a: None, ring).options.max_response_bytes == 16 * 1024 * 1024


def test_a_streamed_asgi_response_is_cut_off_at_the_limit(ring: Keyring) -> None:
    sealed = sealed_get(ring)
    produced: list[int] = []

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        for i in range(10):
            produced.append(i)
            await send({"type": "http.response.body", "body": b"abcd", "more_body": i < 9})

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/echo",
        "raw_path": b"/echo",
        "headers": [(k.lower().encode(), v.encode()) for k, v in sealed.headers.items()],
    }
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(AsgiMiddleware(app, ring, max_response_bytes=10)(scope, receive, send))
    assert [m["type"] for m in sent] == ["http.response.start", "http.response.body"]  # one reply, no more
    assert sent[0]["status"] == 500 and sent[1]["body"] == REJECTION_BODY.encode()


class Chunks:
    """A WSGI response iterable that records how far it was read and whether it was closed."""

    def __init__(self, count: int, size: int) -> None:
        self.count, self.size, self.read, self.closed = count, size, 0, False

    def __iter__(self) -> Iterator[bytes]:
        for _ in range(self.count):
            self.read += 1
            yield b"x" * self.size

    def close(self) -> None:
        self.closed = True


def run_wsgi(middleware: Any, sealed: Any) -> tuple[str, bytes]:
    environ = {
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/echo",
        "RAW_URI": "/echo",
        "QUERY_STRING": "",
        "wsgi.input": io.BytesIO(b""),
        "CONTENT_LENGTH": "0",
        **{"HTTP_" + k.upper().replace("-", "_"): v for k, v in sealed.headers.items()},
    }
    status: list[str] = []
    body = b"".join(middleware(environ, lambda line, headers, exc_info=None: status.append(line)))
    return status[0], body


def test_a_streamed_wsgi_response_is_cut_off_at_the_limit_and_closed(ring: Keyring) -> None:
    chunks = Chunks(count=100, size=4)

    def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> Chunks:
        start_response("200 OK", [])
        return chunks

    status, body = run_wsgi(WsgiMiddleware(app, ring, max_response_bytes=10), sealed_get(ring))
    assert status.startswith("500") and body == REJECTION_BODY.encode()
    assert chunks.read == 3 and chunks.closed  # stopped as soon as 12 > 10, not after all 100


def test_bytes_sent_through_the_wsgi_write_callable_count_too(ring: Keyring) -> None:
    def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
        start_response("200 OK", [])(b"y" * 11)
        return []

    status, body = run_wsgi(WsgiMiddleware(app, ring, max_response_bytes=10), sealed_get(ring))
    assert status.startswith("500") and body == REJECTION_BODY.encode()
    sealed = sealed_get(ring)
    status, body = run_wsgi(WsgiMiddleware(app, ring, max_response_bytes=11), sealed)
    assert status.startswith("200") and sealed.open_response(200, body)[1] == b"y" * 11


# ------------------------------------------------------------------ P2-9: the exact size boundary


def test_max_body_bytes_boundary_for_a_declared_body(make: Callable[..., Driver], ring: Keyring) -> None:
    sealed = sealed_post(ring, b"boundary")
    size = len(sealed.body)
    assert make(max_body_bytes=size).send("POST", "/echo", sealed.headers, sealed.body).status == 200
    again = sealed_post(ring, b"boundary")
    assert make(max_body_bytes=size - 1).send("POST", "/echo", again.headers, again.body).status == 413


def test_max_body_bytes_boundary_for_a_streamed_body(ring: Keyring) -> None:
    for limit_offset, status in ((0, 200), (-1, 413)):
        sealed = sealed_post(ring, b"boundary")
        limit = len(sealed.body) + limit_offset
        asgi = DRIVERS["asgi"](ring, default_handler, max_body_bytes=limit)
        # no content-length: the size is only known by counting what arrives
        assert (
            asgi.send(
                "POST",
                "/echo",
                sealed.headers,
                sealed.body,
                extra={"headers": [(k.lower().encode(), v.encode()) for k, v in sealed.headers.items()]},
            ).status
            == status
        )
        again = sealed_post(ring, b"boundary")
        wsgi = DRIVERS["wsgi"](ring, default_handler, max_body_bytes=limit)
        out = wsgi.send(
            "POST",
            "/echo",
            again.headers,
            again.body,
            extra={"CONTENT_LENGTH": "", "wsgi.input_terminated": True},
        )
        assert out.status == status


def test_max_body_bytes_boundary_for_the_pqe_request_header(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    sealed = sealed_get(ring)
    size = len(sealed.headers["PQE-Request"])
    assert make(max_body_bytes=size).send("GET", "/echo", sealed.headers).status == 200
    again = sealed_get(ring)
    assert make(max_body_bytes=size - 1).send("GET", "/echo", again.headers).status == 413


# ------------------------------------------------------------------ P2-9: plaintext 3xx is a downgrade


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_a_forged_plaintext_redirect_is_refused_by_the_client(
    ring: Keyring, status: int, method: str
) -> None:
    app = Flask(__name__)  # no middleware: a man in the middle answering in plaintext

    @app.route("/x", methods=["GET", "POST"])
    def forged() -> FlaskResponse:
        return FlaskResponse(status=status, headers={"Location": "https://evil.example/steal"})

    transport = XWingHPKETransport(ring.primary_public_key, httpx.WSGITransport(app=app))
    with (
        httpx.Client(transport=transport, base_url="http://test") as client,
        pytest.raises(InvalidFormatError),
    ):
        client.request(method, "/x", content=b"secret" if method == "POST" else None)


def test_seal_request_is_deterministic_in_length(ring: Keyring) -> None:
    a, b = sealed_post(ring, b"same"), sealed_post(ring, b"same")
    assert len(a.body) == len(b.body)  # what the boundary tests above rely on
    assert seal_request(ring.primary_public_key, "GET", "/x").headers["PQE-Request"]


def test_every_generated_reply_carries_the_rejection_body_except_503(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    class Broken:
        def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
            raise ConnectionError("down")

    generic = REJECTION_BODY.encode()
    server = make(serve_public_keys=True, max_body_bytes=8)
    replies = {
        400: server.send("GET", "/plain"),  # plaintext refused
        405: server.send("POST", _native.WELL_KNOWN_PATH),
        413: server.send("POST", "/echo", sealed_post(ring).headers, sealed_post(ring).body),
    }
    upgrade = sealed_get(ring)
    replies[500] = make().send("GET", "/echo", {**upgrade.headers, "upgrade": "x"})
    sealed = sealed_post(ring)
    unavailable = make(replay_store=Broken()).send("POST", "/echo", sealed.headers, sealed.body)
    for status, out in replies.items():
        assert (out.status, out.body) == (status, generic) and out.header("cache-control") == "no-store"
    assert (unavailable.status, unavailable.body) == (503, b"service unavailable")
    assert unavailable.header("cache-control") == "no-store"
