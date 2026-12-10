"""Stage 2 rules for the ASGI and WSGI middleware, asserted on both adapters.

Each test is written to fail if the behaviour it names is broken (see the mutant list in the
review work order): target binding, exempt paths, header stripping in both directions, response
wrapping, sendfile, compression, sealing failures, replay TTL and fail-closed replay errors.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

import pytest
from xwing_hpke import (
    InvalidArgumentError,
    Keyring,
    MemoryReplayStore,
    RandomnessError,
    ReplayError,
    SecretKey,
    _native,
)
from xwing_hpke._native import REJECTION_BODY
from xwing_hpke.http import MEDIA_TYPE, SealedRequest, seal_request

from .drivers import DRIVERS, Answer, Driver, Out, Seen, default_handler


def sealed_post(ring: Keyring, body: bytes = b"hi", target: str = "/echo", **kw: Any) -> SealedRequest:
    return seal_request(ring.primary_public_key, "POST", target, body, "text/plain", **kw)  # type: ignore[arg-type]


def sealed_get(ring: Keyring, target: str = "/echo", method: str = "GET") -> SealedRequest:
    return seal_request(ring.primary_public_key, method, target)  # type: ignore[arg-type]


def opened(out: Out, sealed: SealedRequest) -> tuple[str, bytes]:
    return sealed.open_response(out.status, out.body)


# ---------------------------------------------------------------------------------- target binding


def test_the_target_is_the_raw_path_the_client_sent(make: Callable[..., Driver], ring: Keyring) -> None:
    server = make()
    sealed = sealed_post(ring, target="/a%2Fb?x=1")
    out = server.send("POST", "/a/b", sealed.headers, sealed.body, query="x=1", raw_path="/a%2Fb")
    assert out.status == 200 and server.seen[-1].path == "/a/b"
    # The decoded path is a different target: with the raw path in place of it, binding fails.
    sealed = sealed_post(ring, target="/a/b?x=1")
    out = server.send("POST", "/a/b", sealed.headers, sealed.body, query="x=1", raw_path="/a%2Fb")
    assert out.status == 400
    # A different query is a different target.
    sealed = sealed_post(ring, target="/a%2Fb?x=1")
    assert (
        server.send("POST", "/a/b", sealed.headers, sealed.body, query="x=2", raw_path="/a%2Fb").status == 400
    )


def test_without_a_raw_path_the_decoded_path_is_quoted_again(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    server = make()
    sealed = sealed_post(ring, target="/a%20b?q=1")
    out = server.send("POST", "/a b", sealed.headers, sealed.body, query="q=1", raw_path="")
    assert out.status == 200
    sealed = sealed_post(ring, target="/echo")
    assert server.send("POST", "/echo", sealed.headers, sealed.body, raw_path="").status == 200


def test_wsgi_prefers_raw_uri_then_request_uri(ring: Keyring) -> None:
    server = DRIVERS["wsgi"](ring, default_handler)
    sealed = sealed_post(ring, target="/a%2Fb?x=1")
    only_request_uri = {"RAW_URI": "", "REQUEST_URI": "/a%2Fb?x=1"}
    out = server.send("POST", "/a/b", sealed.headers, sealed.body, query="x=1", extra=only_request_uri)
    assert out.status == 200
    wrong = sealed_post(ring, target="/a/b?x=1")  # what quoting PATH_INFO would give
    out = server.send("POST", "/a/b", wrong.headers, wrong.body, query="x=1", extra=only_request_uri)
    assert out.status == 400
    both = {"RAW_URI": "/a%2Fb?x=1", "REQUEST_URI": "/other"}
    sealed = sealed_post(ring, target="/a%2Fb?x=1")
    assert server.send("POST", "/a/b", sealed.headers, sealed.body, query="x=1", extra=both).status == 200


# ---------------------------------------------------------------------------------- exempt paths


def test_exempt_paths_match_on_segment_boundaries_only(make: Callable[..., Driver]) -> None:
    server = make(exempt_paths=["/health"])
    for path in ("/health", "/health/", "/health/deep/er"):
        assert server.send("GET", path).status == 200, path
    assert server.send("GET", "/health", extra=None).header("cache-control") is None  # plain pass-through
    for path in ("/healthcare", "/healthy", "/other", "/"):
        out = server.send("POST", path, {"content-type": "text/plain"}, b"x")
        assert (out.status, out.body) == (400, REJECTION_BODY.encode()), path


@pytest.mark.parametrize(
    "raw",
    [
        "/health/../admin",
        "/health/./x",
        "/health/%2e%2e/admin",
        "/health/%2E/x",
        "/health%2fx",
        "/health%2Fx",
        "/health%5cx",
        "/health%5Cx",
        "/health\\x",
        "/health%252fx",
        "/health/..;x=1/admin",
        "health",
        "/health/café",
    ],
)
def test_paths_that_could_escape_are_never_exempt(make: Callable[..., Driver], raw: str) -> None:
    server = make(exempt_paths=["/health"])
    decoded = raw.replace("%2e", ".").replace("%2E", ".").replace("%2f", "/").replace("%2F", "/")
    out = server.send("GET", decoded, raw_path=raw)
    assert out.status == 400 and server.seen == []


def test_an_encrypted_request_to_an_exempt_path_is_still_decrypted(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    server = make(exempt_paths=["/health"])
    sealed = sealed_post(ring, b"secret", target="/health/check")
    out = server.send("POST", "/health/check", sealed.headers, sealed.body)
    assert server.seen[-1].body == b"secret" and server.seen[-1].headers["content-type"] == "text/plain"
    assert out.header("content-type") == MEDIA_TYPE
    assert opened(out, sealed) == ("text/plain", b"re:secret")
    bare = sealed_get(ring, "/health")
    out = server.send("GET", "/health", bare.headers)
    assert out.header("content-type") == MEDIA_TYPE and opened(out, bare)[1] == b"re:"


def test_plaintext_exempt_requests_are_passed_untouched(make: Callable[..., Driver]) -> None:
    server = make(exempt_paths=["/health"])
    out = server.send("GET", "/health", {"accept-encoding": "gzip", "x-http-method-override": "PUT"})
    assert out.status == 200 and out.header("content-type") == "text/plain"
    assert server.seen[-1].headers["accept-encoding"] == "gzip"  # stripping is for encrypted requests only
    assert out.header("cache-control") is None


# ---------------------------------------------------------------------------------- request headers


def test_the_core_header_lists_are_the_contract_a10_lists() -> None:
    assert set(_native.STRIPPED_REQUEST_HEADERS) == {
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
        "accept-encoding",
        "range",
        "if-range",
        "x-original-url",
        "x-rewrite-url",
        "if-none-match",
        "if-modified-since",
        "if-match",
        "if-unmodified-since",
        "pqe-request",
    }
    assert {"etag", "last-modified", "content-md5", "content-encoding", "digest", "repr-digest"} <= set(
        _native.STRIPPED_RESPONSE_HEADERS
    )
    assert set(_native.SENDFILE_HEADERS) == {
        "x-sendfile",
        "x-sendfile2",
        "x-sendfile-temporary",
        "x-accel-redirect",
        "x-lighttpd-send-file",
    }


# PQE-Request is the envelope itself: tests/test_escape_hatches.py covers that it is hidden from the app.
@pytest.mark.parametrize("header", sorted(set(_native.STRIPPED_REQUEST_HEADERS) - {"pqe-request"}))
def test_every_stripped_request_header_is_removed_from_an_encrypted_request(
    make: Callable[..., Driver], ring: Keyring, header: str
) -> None:
    server = make()
    sealed = sealed_post(ring)
    headers = {**sealed.headers, header: "DELETE", "x-keep": "1"}
    assert server.send("POST", "/echo", headers, sealed.body).status == 200
    seen = server.seen[-1]
    assert header not in seen.headers and seen.headers["x-keep"] == "1"
    assert "pqe-request" not in seen.headers
    bare = sealed_get(ring)
    assert server.send("GET", "/echo", {**bare.headers, header: "x"}).status == 200
    assert header not in server.seen[-1].headers


def test_override_range_and_accept_encoding_are_gone_together(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    server = make()
    sealed = sealed_post(ring)
    extra = {"x-http-method-override": "DELETE", "accept-encoding": "gzip", "range": "bytes=0-1"}
    server.send("POST", "/echo", {**sealed.headers, **extra}, sealed.body)
    assert not {"x-http-method-override", "accept-encoding", "range"} & set(server.seen[-1].headers)
    assert server.seen[-1].method == "POST"


# ---------------------------------------------------------------------------------- responses

PLAINTEXT_DESCRIBERS = [
    ("etag", '"abc"'),
    ("content-md5", "zzz"),
    ("last-modified", "Wed, 21 Oct 2015 07:28:00 GMT"),
    ("content-encoding", "identity"),
    ("digest", "sha-256=abc"),
    ("repr-digest", "sha-256=:abc:"),
    ("content-digest", "sha-256=:abc:"),
    ("accept-ranges", "bytes"),
    ("content-range", "bytes 0-1/2"),
    ("trailer", "x-t"),
    ("transfer-encoding", "chunked"),
]


def describing(status: int = 200, body: bytes = b"plaintext body") -> Callable[[Seen], Answer]:
    def handler(seen: Seen) -> Answer:
        headers = [
            ("content-type", "text/plain"),
            ("content-length", str(len(body))),
            ("cache-control", "public, max-age=600"),
            ("x-keep", "1"),
            ("Set-Cookie", "a=1"),
            *PLAINTEXT_DESCRIBERS,
        ]
        return Answer(status, headers, body)

    return handler


def test_a_wrapped_response_loses_the_plaintext_describers_and_is_never_cached(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    server = make(describing())
    sealed = sealed_post(ring)
    out = server.send("POST", "/echo", sealed.headers, sealed.body)
    removed = {name for name, _ in PLAINTEXT_DESCRIBERS} - {"transfer-encoding"}
    assert not removed & out.names() and "transfer-encoding" not in out.names()
    assert out.header("content-type") == MEDIA_TYPE
    assert out.header("content-length") == str(len(out.body)) and out.body != b"plaintext body"
    assert [v for k, v in out.headers if k.lower() == "cache-control"] == ["no-store"]
    assert out.header("x-keep") == "1" and out.header("set-cookie") == "a=1"
    assert opened(out, sealed) == ("text/plain", b"plaintext body")


@pytest.mark.parametrize(
    ("method", "status"), [("HEAD", 200), ("POST", 204), ("POST", 205), ("GET", 304), ("HEAD", 304)]
)
def test_an_unwrapped_response_is_stripped_too_and_carries_no_body(
    make: Callable[..., Driver], ring: Keyring, method: str, status: int
) -> None:
    server = make(describing(status))
    if method == "POST":
        sealed = sealed_post(ring)
        out = server.send("POST", "/echo", sealed.headers, sealed.body)
    else:
        sealed = sealed_get(ring, method=method)
        out = server.send(method, "/echo", sealed.headers)
    assert out.status == status and out.body == b""  # a 304 is never wrapped
    assert not {name for name, _ in PLAINTEXT_DESCRIBERS} & out.names()
    assert [v for k, v in out.headers if k.lower() == "cache-control"] == ["no-store"]
    assert out.header("x-keep") == "1"
    assert sealed.open_response(out.status, out.body) == ("", b"")


def test_a_101_answer_to_an_encrypted_request_is_refused(
    make: Callable[..., Driver], ring: Keyring, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="xwing_hpke")
    server = make(lambda seen: Answer(101, [("upgrade", "websocket"), ("connection", "upgrade")]))
    sealed = sealed_get(ring)
    out = server.send("GET", "/echo", sealed.headers)
    assert (out.status, out.body) == (500, REJECTION_BODY.encode()) and "upgrade" not in out.names()
    assert "protocol_upgrade" in caplog.text


@pytest.mark.parametrize("header", sorted(_native.SENDFILE_HEADERS))
def test_a_sendfile_header_turns_the_response_into_a_500(
    make: Callable[..., Driver], ring: Keyring, header: str, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="xwing_hpke")
    spelling = "-".join(part.capitalize() for part in header.split("-"))  # headers are case-insensitive

    def app(seen: Seen) -> Answer:
        return Answer(
            200, [("content-type", "application/pdf"), (spelling, "/srv/secret.pdf")], b"%PDF plaintext"
        )

    server = make(app)
    sealed = sealed_get(ring, "/file")
    out = server.send("GET", "/file", sealed.headers)
    assert (out.status, out.body) == (500, REJECTION_BODY.encode())
    assert header not in out.names() and out.header("content-type") == "text/plain; charset=utf-8"
    assert out.header("cache-control") == "no-store"
    assert "sendfile_header" in caplog.text
    head = sealed_get(ring, "/file", "HEAD")  # unwrapped responses are checked as well
    assert server.send("HEAD", "/file", head.headers).status == 500


def test_a_compressed_response_is_never_sealed(
    make: Callable[..., Driver], ring: Keyring, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="xwing_hpke")
    server = make(
        lambda seen: Answer(200, [("Content-Encoding", "gzip"), ("content-type", "text/plain")], b"\x1f\x8b")
    )
    sealed = sealed_get(ring)
    out = server.send("GET", "/echo", sealed.headers)
    assert (out.status, out.body) == (500, REJECTION_BODY.encode()) and "content_encoding" in caplog.text
    identity = make(
        lambda seen: Answer(200, [("Content-Encoding", " Identity "), ("content-type", "text/plain")], b"ok")
    )
    out = identity.send("GET", "/echo", sealed_get(ring).headers)
    assert out.status == 200 and "content-encoding" not in out.names()


@pytest.mark.parametrize(
    "answer",
    [
        Answer(200, [("content-type", "x\x01y")], b"data"),  # invalid inner content type
        Answer(99999, [("content-type", "text/plain")], b"data"),  # status that does not fit in u16
    ],
)
def test_sealing_failures_are_a_plaintext_500_with_the_rejection_body(
    make: Callable[..., Driver], ring: Keyring, answer: Answer, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="xwing_hpke")
    server = make(lambda seen: answer)
    sealed = sealed_post(ring)
    out = server.send("POST", "/echo", sealed.headers, sealed.body)
    assert (out.status, out.body) == (500, REJECTION_BODY.encode())
    assert b"data" not in out.body and "could not seal a response" in caplog.text


def test_a_non_numeric_wsgi_status_line_is_a_500(ring: Keyring) -> None:
    def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
        start_response("OK fine", [("content-type", "text/plain")])
        return [b"data"]

    from xwing_hpke.wsgi import XWingHPKEMiddleware

    captured: list[Any] = []
    sealed = sealed_get(ring)
    environ = {
        "REQUEST_METHOD": "GET",
        "PATH_INFO": "/echo",
        "HTTP_PQE_REQUEST": sealed.headers["PQE-Request"],
    }
    body = b"".join(
        XWingHPKEMiddleware(app, ring)(
            environ, lambda status, headers, exc=None: captured.extend([status, headers])
        )
    )
    assert captured[0].startswith("500 ") and body == REJECTION_BODY.encode()


def test_application_exceptions_are_not_masked(make: Callable[..., Driver], ring: Keyring) -> None:
    def boom(seen: Seen) -> Answer:
        raise RuntimeError("application bug")

    sealed = sealed_post(ring)
    with pytest.raises(RuntimeError, match="application bug"):
        make(boom).send("POST", "/echo", sealed.headers, sealed.body)


def test_rejections_are_never_cacheable(make: Callable[..., Driver]) -> None:
    out = make().send("POST", "/echo", {"content-type": "text/plain"}, b"x")
    assert out.status == 400 and out.header("cache-control") == "no-store"
    assert out.header("content-length") == str(len(out.body))


# ---------------------------------------------------------------------------------- replay


class Recording:
    def __init__(self, answer: Any = True) -> None:
        self.answer = answer
        self.calls: list[tuple[bytes, int, int]] = []

    def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> Any:
        self.calls.append((request_id, ttl_seconds, now))
        if isinstance(self.answer, BaseException):
            raise self.answer
        return self.answer


@pytest.mark.parametrize("window", [1, 7, 300])  # not 0: a zero window flakes at a second boundary
def test_the_replay_ttl_is_twice_the_window_plus_one(
    make: Callable[..., Driver], ring: Keyring, window: int
) -> None:
    store = Recording()
    server = make(window_seconds=window, replay_store=store)
    sealed = sealed_post(ring)
    assert server.send("POST", "/echo", sealed.headers, sealed.body).status == 200
    ((request_id, ttl, now),) = store.calls
    assert (len(request_id), ttl) == (16, 2 * window + 1) and abs(now - _native.now_unix()) <= 2


def test_the_replay_store_is_only_asked_after_authentication(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    store = Recording()
    server = make(replay_store=store)
    sealed = sealed_post(ring)
    tampered = sealed.body[:-1] + bytes([sealed.body[-1] ^ 0x01])
    assert server.send("POST", "/echo", sealed.headers, tampered).status == 400
    assert store.calls == []
    stranger = seal_request(SecretKey.generate().public_key, "POST", "/echo", b"x", "text/plain")
    assert server.send("POST", "/echo", stranger.headers, stranger.body).status == 400 and store.calls == []


@pytest.mark.parametrize(
    ("answer", "status"),
    [
        (False, 400),  # a replay
        (ConnectionError("redis down"), 503),
        (InvalidArgumentError("not mine"), 503),  # an xwing-hpke error raised by a store is still the store's
        (ReplayError("full", "replay_store_full"), 503),
        (ValueError("bad"), 503),
        ("yes", 503),  # not a bool
        (RandomnessError("no entropy"), 500),
        (0, 503),  # not a bool: a broken store is not an answer
        (None, 503),
        (1, 503),
    ],
)
def test_replay_store_outcomes_fail_closed(
    make: Callable[..., Driver], ring: Keyring, answer: Any, status: int, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="xwing_hpke")
    store = Recording(answer)
    server = make(replay_store=store)
    sealed = sealed_post(ring)
    out = server.send("POST", "/echo", sealed.headers, sealed.body)
    assert out.status == status and server.seen == []  # the app never ran
    assert b"redis" not in out.body and "redis" not in caplog.text and "secret" not in caplog.text
    assert out.body == (b"service unavailable" if status == 503 else REJECTION_BODY.encode())
    assert out.header("cache-control") == "no-store"


def test_a_replayed_request_is_refused_by_the_default_store(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    server = make()
    sealed = sealed_post(ring)
    assert server.send("POST", "/echo", sealed.headers, sealed.body).status == 200
    assert server.send("POST", "/echo", sealed.headers, sealed.body).status == 400
    assert len(server.seen) == 1


# ---------------------------------------------------------------------------------- misc


def test_a_non_ascii_digit_content_length_does_not_crash_the_asgi_middleware(ring: Keyring) -> None:
    server = DRIVERS["asgi"](ring, default_handler)
    sealed = sealed_post(ring)
    out = server.send("POST", "/echo", {**sealed.headers, "content-length": "²"}, sealed.body)
    assert out.status == 200  # no declared size to check; the stream is bounded while it is read


def test_wsgi_socket_handles_are_hidden_from_encrypted_requests(ring: Keyring) -> None:
    server = DRIVERS["wsgi"](ring, default_handler, exempt_paths=["/open"])
    handles = {"gunicorn.socket": object(), "werkzeug.socket": object(), "wsgi.keep": 1}
    sealed = sealed_post(ring)
    assert server.send("POST", "/echo", sealed.headers, sealed.body, extra=handles).status == 200
    environ = server.seen[-1].raw
    assert "gunicorn.socket" not in environ and "werkzeug.socket" not in environ and environ["wsgi.keep"] == 1
    assert server.send("GET", "/open", extra=handles).status == 200
    assert "gunicorn.socket" in server.seen[-1].raw  # plaintext requests keep the server's environ


def test_websocket_exemption_uses_the_raw_path(ring: Keyring) -> None:
    import asyncio

    from xwing_hpke.asgi import XWingHPKEMiddleware

    reached: list[str] = []

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        reached.append(scope["path"])

    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "websocket.connect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    middleware = XWingHPKEMiddleware(app, ring, exempt_paths=["/ws"])

    def connect(path: str, raw: bytes) -> None:
        asyncio.run(middleware({"type": "websocket", "path": path, "raw_path": raw}, receive, send))

    connect("/ws/chat", b"/ws/chat")
    assert reached == ["/ws/chat"] and sent == []
    connect("/ws/chat", b"/ws%2Fchat")  # decoded it looks exempt; as sent it is not
    assert reached == ["/ws/chat"] and sent == [{"type": "websocket.close", "code": 1008}]


def test_downgrade_responses_without_a_body_are_accepted_only_when_empty(ring: Keyring) -> None:
    from xwing_hpke import InvalidFormatError

    for status in (204, 205, 304):
        sealed = sealed_post(ring)
        assert sealed.open_response(status, b"") == ("", b"")
        with pytest.raises(InvalidFormatError):
            sealed_post(ring).open_response(status, b"plaintext")
    with pytest.raises(InvalidFormatError):
        sealed_post(ring).open_response(200, b"plaintext")  # a wrapped status must be sealed
    assert sealed_get(ring, method="HEAD").open_response(200, b"") == ("", b"")


def test_every_status_is_judged_by_the_core(ring: Keyring) -> None:
    for status in (100, 101, 199, 204, 205, 304):
        assert not _native.wraps_response("GET", status)
    for status in (200, 201, 206, 301, 307, 400, 404, 500):
        assert _native.wraps_response("GET", status)
    assert not _native.wraps_response("head", 200)


def test_memory_store_capacity_is_a_503(make: Callable[..., Driver], ring: Keyring) -> None:
    server = make(replay_store=MemoryReplayStore(capacity=1))
    statuses = []
    for _ in range(2):
        sealed = sealed_post(ring)
        statuses.append(server.send("POST", "/echo", sealed.headers, sealed.body).status)
    assert statuses == [200, 503]


def test_wsgi_status_lines_name_known_and_unknown_statuses() -> None:
    from xwing_hpke._server import status_line

    assert status_line(404).startswith("404 ") and status_line(599) == "599 Unknown"
