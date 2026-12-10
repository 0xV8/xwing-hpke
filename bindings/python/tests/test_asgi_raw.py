"""The ASGI middleware driven directly with ASGI messages (edge cases a test client hides)."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import quote

import pytest
from xwing_hpke import InvalidArgumentError, Keyring, MemoryReplayStore, RandomnessError, ReplayError
from xwing_hpke._native import REJECTION_BODY, WELL_KNOWN_PATH, public_keys_document
from xwing_hpke.asgi import XWingHPKEMiddleware
from xwing_hpke.http import MEDIA_TYPE, REQUEST_HEADER, SealedRequest, seal_request

Messages = list[dict[str, Any]]


async def echo_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
    if scope["type"] != "http":
        scope.setdefault("seen", []).append("passed")
        return
    body = b""
    while True:
        message = await receive()
        body += message.get("body", b"")
        if not message.get("more_body"):
            break
    scope["captured"].update(
        body=body,
        headers=dict(scope["headers"]),
        extensions=scope.get("extensions"),
        path=scope["path"],
    )
    await send(
        {
            "type": "http.response.start",
            "status": 200,
            "headers": [(b"content-type", b"text/plain"), (b"set-cookie", b"a=1"), (b"set-cookie", b"b=2")],
        }
    )
    await send({"type": "http.response.body", "body": b"re:" + body, "more_body": True})
    await send({"type": "http.response.body", "body": b"!"})


def run(
    middleware: Any,
    *,
    method: str = "POST",
    path: str = "/echo",
    query: bytes = b"",
    headers: list[tuple[bytes, bytes]] | None = None,
    body: bytes | list[bytes] = b"",
    raw_path: bool = True,
    extensions: dict[str, Any] | None = None,
    after_body: Callable[[], Awaitable[dict[str, Any]]] | None = None,
) -> tuple[Messages, dict[str, Any]]:
    chunks = [body] if isinstance(body, bytes) else body
    captured: dict[str, Any] = {}
    scope: dict[str, Any] = {
        "type": "http",
        "method": method,
        "path": path,
        "query_string": query,
        "headers": headers or [],
        "captured": captured,
    }
    if raw_path:
        scope["raw_path"] = quote(path).encode()
    if extensions is not None:
        scope["extensions"] = extensions
    sent: Messages = []
    queue = list(chunks)

    async def receive() -> dict[str, Any]:
        if queue:
            chunk = queue.pop(0)
            return {"type": "http.request", "body": chunk, "more_body": bool(queue)}
        if after_body is not None:
            return await after_body()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(middleware(scope, receive, send))
    return sent, captured


def status_of(sent: Messages) -> int:
    return int(sent[0]["status"])


def body_of(sent: Messages) -> bytes:
    return b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")


def post(ring: Keyring, body: bytes = b"hi", target: str = "/echo", **kw: Any) -> SealedRequest:
    return seal_request(ring.primary_public_key, "POST", target, body, "text/plain", **kw)  # type: ignore[arg-type]


def wrapped_headers(sealed: SealedRequest) -> list[tuple[bytes, bytes]]:
    return [(k.lower().encode(), v.encode()) for k, v in sealed.headers.items()]


def make(ring: Keyring, **options: Any) -> XWingHPKEMiddleware:
    return XWingHPKEMiddleware(echo_app, ring, **options)


def test_decrypted_request_and_buffered_response(ring: Keyring) -> None:
    sealed = post(ring)
    headers = [
        *wrapped_headers(sealed),
        (b"content-length", str(len(sealed.body)).encode()),
        (b"x-keep", b"1"),
    ]
    sent, seen = run(make(ring), headers=headers, body=[sealed.body[:100], sealed.body[100:]], query=b"")
    assert status_of(sent) == 200
    assert seen["body"] == b"hi"
    assert seen["headers"][b"content-type"] == b"text/plain"
    assert seen["headers"][b"content-length"] == b"2" and seen["headers"][b"x-keep"] == b"1"
    assert REQUEST_HEADER.lower().encode() not in seen["headers"]
    out_headers = [(k, v) for k, v in sent[0]["headers"]]
    assert (b"content-type", MEDIA_TYPE.encode()) in out_headers
    assert [v for k, v in out_headers if k == b"set-cookie"] == [b"a=1", b"b=2"]
    assert sealed.open_response(200, body_of(sent)) == ("text/plain", b"re:hi!")


def test_content_type_parameters_and_case_are_ignored(ring: Keyring) -> None:
    sealed = post(ring)
    headers = [(b"content-type", b"Application/VND.xwing-hpke; charset=binary")]
    sent, seen = run(make(ring), headers=headers, body=sealed.body)
    assert status_of(sent) == 200 and seen["body"] == b"hi"


def test_target_uses_the_raw_path_and_query(ring: Keyring) -> None:
    sealed = post(ring, target="/a%20b?x=1&y=%2F")
    sent, _ = run(
        make(ring), path="/a b", query=b"x=1&y=%2F", headers=wrapped_headers(sealed), body=sealed.body
    )
    assert status_of(sent) == 200  # raw_path is not available here: quote(path) reproduces it
    sealed = post(ring, target="/a%20b")
    sent, _ = run(make(ring), path="/a b", raw_path=False, headers=wrapped_headers(sealed), body=sealed.body)
    assert status_of(sent) == 200
    sealed = post(ring, target="/echo?q=1")
    sent, _ = run(make(ring), query=b"q=1", headers=wrapped_headers(sealed), body=sealed.body)
    assert status_of(sent) == 200


def test_lifespan_and_websocket_scopes(ring: Keyring) -> None:
    scope: dict[str, Any] = {"type": "lifespan"}

    async def receive() -> dict[str, Any]:
        return {"type": "websocket.connect"}

    sent: Messages = []

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    asyncio.run(make(ring)(scope, receive, send))
    assert scope["seen"] == ["passed"]
    ws: dict[str, Any] = {"type": "websocket", "path": "/ws"}
    asyncio.run(make(ring)(ws, receive, send))
    assert sent == [{"type": "websocket.close", "code": 1008}]  # refused where encryption is required
    for options in ({"exempt_paths": ["/ws"]}, {"require_encryption": False}):
        ws = {"type": "websocket", "path": "/ws"}
        asyncio.run(make(ring, **options)(ws, receive, send))
        assert ws["seen"] == ["passed"]


def test_rejections_are_logged_without_secrets(ring: Keyring, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING, logger="xwing_hpke")
    sent, _ = run(make(ring), headers=[(b"content-type", b"text/plain")], body=b"plain")
    assert (status_of(sent), body_of(sent)) == (400, REJECTION_BODY.encode())
    sealed = post(ring)
    run(make(ring), headers=wrapped_headers(sealed), body=sealed.body[:-1] + bytes([sealed.body[-1] ^ 0x01]))
    reasons = " ".join(r.getMessage() for r in caplog.records)
    assert "plaintext_request" in reasons and "decryption_failed" in reasons
    assert all(r.levelno == logging.WARNING for r in caplog.records)


def test_disconnect_and_oversized_streaming_bodies(ring: Keyring) -> None:
    sealed = post(ring)
    sent, _ = run(make(ring), headers=wrapped_headers(sealed), body=[])  # disconnect before any body
    assert status_of(sent) == 400
    sent, _ = run(
        make(ring, max_body_bytes=500), headers=wrapped_headers(sealed), body=[b"a" * 300, b"b" * 300]
    )
    assert status_of(sent) == 413  # no content-length: the limit applies while streaming
    headers = [*wrapped_headers(sealed), (b"content-length", b"not-a-number")]
    sent, _ = run(make(ring), headers=headers, body=sealed.body)
    assert status_of(sent) == 200


def test_header_form_must_not_carry_a_body(ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "GET", "/echo")
    base = wrapped_headers(sealed)
    assert status_of(run(make(ring), method="GET", headers=base)[0]) == 200
    assert status_of(run(make(ring), method="GET", headers=[*base, (b"content-length", b"0")])[0]) == 200
    assert (
        status_of(run(make(ring), method="GET", headers=[*base, (b"content-length", b"5")], body=b"smugl")[0])
        == 400
    )
    assert (
        status_of(run(make(ring), method="GET", headers=[*base, (b"transfer-encoding", b"chunked")])[0])
        == 400
    )


def test_application_can_read_after_the_body(ring: Keyring) -> None:
    sealed = post(ring)
    disconnected: list[bool] = []

    async def after_body() -> dict[str, Any]:
        disconnected.append(True)
        return {"type": "http.disconnect"}

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        assert (await receive())["body"] == b"hi"
        assert (await receive())["type"] == "http.disconnect"  # then the real receive
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body"})

    sent, _ = run(
        XWingHPKEMiddleware(app, ring),
        headers=wrapped_headers(sealed),
        body=sealed.body,
        after_body=after_body,
    )
    assert disconnected and status_of(sent) == 200
    assert sealed.open_response(200, body_of(sent)) == ("", b"")  # no content type, empty body


def test_extensions_that_bypass_buffering_are_removed(ring: Keyring) -> None:
    sealed = post(ring)
    offered = {"http.response.pathsend": {}, "http.response.debug": {}, "custom.extension": {"x": 1}}
    _, seen = run(make(ring), headers=wrapped_headers(sealed), body=sealed.body, extensions=offered)
    assert seen["extensions"] == {"custom.extension": {"x": 1}}
    sealed = post(ring)
    _, seen = run(make(ring), headers=wrapped_headers(sealed), body=sealed.body)
    assert seen["extensions"] == {}


def test_unsupported_response_messages_fail_closed(ring: Keyring) -> None:
    async def pathsend(scope: dict[str, Any], receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.pathsend", "path": "/etc/passwd"})

    async def body_first(scope: dict[str, Any], receive: Any, send: Any) -> None:
        await send({"type": "http.response.body", "body": b"x"})

    for app in (pathsend, body_first):
        sealed = post(ring)
        with pytest.raises(RuntimeError, match="unsupported ASGI message"):
            run(XWingHPKEMiddleware(app, ring), headers=wrapped_headers(sealed), body=sealed.body)


def test_head_and_no_content_responses_are_not_wrapped(ring: Keyring) -> None:
    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        status = 204 if scope["method"] == "POST" else 200
        await send({"type": "http.response.start", "status": status, "headers": [(b"content-length", b"1")]})
        await send({"type": "http.response.body", "body": b"x" if status == 200 else b""})

    sealed = seal_request(ring.primary_public_key, "HEAD", "/echo")
    sent, _ = run(XWingHPKEMiddleware(app, ring), method="HEAD", headers=wrapped_headers(sealed))
    assert status_of(sent) == 200 and body_of(sent) == b""
    assert sent[0]["headers"] == [(b"cache-control", b"no-store")]  # content-length (the plaintext's) is gone
    sealed = post(ring)
    sent, _ = run(XWingHPKEMiddleware(app, ring), headers=wrapped_headers(sealed), body=sealed.body)
    assert status_of(sent) == 204 and body_of(sent) == b""


def test_an_unsealable_response_is_a_500(ring: Keyring) -> None:
    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"x\x01y")]})
        await send({"type": "http.response.body", "body": b"data"})

    sealed = post(ring)
    sent, _ = run(XWingHPKEMiddleware(app, ring), headers=wrapped_headers(sealed), body=sealed.body)
    assert (status_of(sent), body_of(sent)) == (500, REJECTION_BODY.encode())


def test_replay_store_failures_map_to_503_and_500(ring: Keyring) -> None:
    full = make(ring, replay_store=MemoryReplayStore(capacity=1))
    for expected in (200, 503):
        sealed = post(ring)
        sent, _ = run(full, headers=wrapped_headers(sealed), body=sealed.body)
        assert status_of(sent) == expected
    assert body_of(sent) == b"service unavailable"

    class NoEntropy:
        def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
            raise RandomnessError("rng_failure")

    sealed = post(ring)
    sent, _ = run(make(ring, replay_store=NoEntropy()), headers=wrapped_headers(sealed), body=sealed.body)
    assert (status_of(sent), body_of(sent)) == (500, REJECTION_BODY.encode())

    class Fails:
        def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
            raise ReplayError("replay_store_full", "replay_store_full")

    sealed = post(ring)
    sent, _ = run(make(ring, replay_store=Fails()), headers=wrapped_headers(sealed), body=sealed.body)
    assert status_of(sent) == 503


def test_public_key_endpoint_answers_get_and_head_and_refuses_other_methods(ring: Keyring) -> None:
    middleware = make(ring, serve_public_keys=True)
    path = WELL_KNOWN_PATH
    sent, seen = run(middleware, method="GET", path=path)
    assert status_of(sent) == 200 and json.loads(body_of(sent)) == json.loads(public_keys_document(ring._h))
    assert body_of(sent) == public_keys_document(ring._h).encode() and not seen
    sent, seen = run(middleware, method="HEAD", path=path)
    assert (status_of(sent), body_of(sent), seen) == (200, b"", {})
    for method in ("POST", "PUT", "DELETE"):
        sent, seen = run(middleware, method=method, path=path)
        assert (status_of(sent), seen) == (405, {})  # never forwarded to the app
        assert (b"allow", b"GET, HEAD") in sent[0]["headers"]
    sent, _ = run(make(ring), method="POST", path=path, headers=[(b"content-type", b"text/plain")])
    assert status_of(sent) == 400  # the option is off: an ordinary, protected path


def test_options_are_validated(ring: Keyring) -> None:
    for bad in (
        {"keyring": "nope"},
        {"keyring": ring, "exempt_paths": "/open"},
        {"keyring": ring, "window_seconds": -1},
        {"keyring": ring, "max_body_bytes": 0},
    ):
        with pytest.raises(InvalidArgumentError):
            XWingHPKEMiddleware(echo_app, **bad)  # type: ignore[arg-type]
    middleware = make(ring)
    assert middleware.options.window_seconds == 300 and middleware.options.max_body_bytes == 16 * 1024 * 1024
    assert middleware.options.require_encryption and middleware.options.bind_target
    assert not middleware.options.serve_public_keys and middleware.options.exempt_paths == []


def test_keys_document_of_an_empty_keyring() -> None:
    assert json.loads(public_keys_document(Keyring()._h)) == {"primary": None, "keys": []}
