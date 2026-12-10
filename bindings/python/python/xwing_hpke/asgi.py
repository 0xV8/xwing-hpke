"""ASGI middleware (FastAPI, Starlette and any ASGI framework)."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterable, MutableMapping
from typing import Any
from urllib.parse import quote

from . import _native
from ._native import REQUEST_HEADER, MemoryReplayStore
from ._server import (
    BODY,
    DEFAULT_MAX_RESPONSE_BYTES,
    HEADER,
    KEYS,
    Options,
    Rejection,
    Reply,
    drops_request_header,
    plain_reply,
    reject,
)
from ._types import ReplayStore
from .http import OpenedRequest
from .keyring import Keyring

Message = MutableMapping[str, Any]
Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]
Headers = list[tuple[bytes, bytes]]

# Response extensions that would bypass the buffered, encrypted response path.
_UNBUFFERED_EXTENSIONS = (
    "http.response.pathsend",
    "http.response.zerocopysend",
    "http.response.trailers",
    "http.response.push",
    "http.response.early_hint",
    "http.response.debug",
)
_PQE_HEADER = REQUEST_HEADER.lower().encode()


def _first(headers: Headers, name: bytes) -> str | None:
    return next((v.decode("latin-1") for k, v in headers if k.lower() == name), None)


def _raw_path(scope: Scope) -> str:
    """The path as the client sent it (not percent-decoded): ASGI ``raw_path`` where the server
    provides it, else the decoded path quoted again (lossy for some paths; see the README)."""
    raw = scope.get("raw_path")
    return raw.decode("latin-1") if raw else quote(scope["path"])


def _target(scope: Scope) -> str:
    """The request target as the client sent it: raw path plus ``?query``."""
    query = scope.get("query_string", b"")
    return f"{_raw_path(scope)}?{query.decode('latin-1')}" if query else _raw_path(scope)


async def _send_reply(send: Send, reply: Reply) -> None:
    headers = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in reply.headers]
    await send({"type": "http.response.start", "status": reply.status, "headers": headers})
    await send({"type": "http.response.body", "body": reply.body})


class _ResponseBuffer:
    """Collects the application's response so it can be encrypted as one object."""

    def __init__(self, options: Options, opened: OpenedRequest, method: str, send: Send) -> None:
        self._options = options
        self._opened = opened
        self._method = method
        self._send = send
        self._start: Message | None = None
        self._chunks: list[bytes] = []
        self._size = 0
        self._refused = False

    async def __call__(self, message: Message) -> None:
        kind = message["type"]
        if kind == "http.response.start":
            self._start = message
        elif kind == "http.response.early_hint":
            return  # interim responses carry headers; they are suppressed, the request goes on
        elif kind == "http.response.body" and self._start is not None:
            if self._refused:
                return
            # Nothing is sent for HEAD, so what an app emits for it is neither kept nor counted.
            chunk = b"" if self._method.upper() == "HEAD" else message.get("body", b"")
            self._size += len(chunk)
            if self._options.response_too_large(self._size):
                self._refused = True
                self._chunks.clear()
                await _send_reply(self._send, self._options.respond_failed("response_too_large"))
                return
            self._chunks.append(chunk)
            if not message.get("more_body", False):
                await self._finish(self._start)
        else:
            raise RuntimeError(f"unsupported ASGI message {kind!r} on an encrypted request")

    async def _finish(self, start: Message) -> None:
        headers = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in start.get("headers", [])]
        reply = self._options.respond(
            self._opened, self._method, start["status"], headers, b"".join(self._chunks)
        )
        await _send_reply(self._send, reply)


class XWingHPKEMiddleware:
    """Decrypts requests and encrypts responses for any ASGI application.

    See Contract 02 section A for the options. Unencrypted pass-through is limited to exempt
    paths (and every path when ``require_encryption`` is false).
    """

    def __init__(
        self,
        app: ASGIApp,
        keyring: Keyring,
        *,
        require_encryption: bool = True,
        exempt_paths: Iterable[str] = (),
        window_seconds: int = _native.DEFAULT_WINDOW_SECONDS,
        replay_store: ReplayStore | MemoryReplayStore | None = None,
        bind_target: bool = True,
        max_body_bytes: int = _native.DEFAULT_MAX_BODY_BYTES,
        serve_public_keys: bool = False,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ) -> None:
        self.app = app
        self.options = Options(
            keyring,
            require_encryption=require_encryption,
            exempt_paths=exempt_paths,
            window_seconds=window_seconds,
            replay_store=replay_store,
            bind_target=bind_target,
            max_body_bytes=max_body_bytes,
            serve_public_keys=serve_public_keys,
            max_response_bytes=max_response_bytes,
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            await self._http(scope, receive, send)
        elif scope["type"] == "websocket" and self._refuses_websocket(_raw_path(scope)):
            await receive()
            await send({"type": "websocket.close", "code": 1008})
        else:
            await self.app(scope, receive, send)

    def _refuses_websocket(self, raw_path: str) -> bool:
        """WebSockets cannot be wrapped, so they are refused where encryption is required."""
        return self.options.require_encryption and not self.options.is_exempt(raw_path)

    async def _http(self, scope: Scope, receive: Receive, send: Send) -> None:
        options = self.options
        headers: Headers = list(scope.get("headers", []))
        method: str = scope["method"]
        try:
            plan = options.classify(
                method,
                _raw_path(scope),
                _first(headers, b"content-type"),
                _first(headers, _PQE_HEADER),
            )
            if plan == KEYS:
                await _send_reply(send, options.keys_reply(method))
                return
            if plan not in (BODY, HEADER):
                await self.app(scope, receive, send)
                return
            options.refuse_upgrade(_first(headers, b"upgrade"), _first(headers, b"connection"))
            opened = options.open(method, _target(scope), await self._wrapped(plan, headers, receive))
        except Rejection as rejection:
            await _send_reply(send, plain_reply(rejection.status, rejection.body, rejection.headers))
            return
        await self.app(
            self._decrypted_scope(scope, headers, opened),
            self._decrypted_receive(opened.body, receive),
            _ResponseBuffer(options, opened, method, send),
        )

    async def _wrapped(self, plan: str, headers: Headers, receive: Receive) -> bytes | str:
        """The wrapped request: the PQE-Request header value or the (size-limited) body."""
        options = self.options
        declared = _first(headers, b"content-length")
        if plan == HEADER:
            header = _first(headers, _PQE_HEADER) or ""
            options.check_size(len(header), "PQE-Request header")
            if declared not in (None, "0") or _first(headers, b"transfer-encoding") is not None:
                raise reject(400, "request body with a PQE-Request header")
            return header
        if declared is not None and declared.isascii() and declared.isdigit():
            options.check_size(int(declared), "request body")
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] != "http.request":
                break
            body += message.get("body", b"")
            options.check_size(len(body), "request body")
            if not message.get("more_body", False):
                break
        return bytes(body)

    def _decrypted_scope(self, scope: Scope, headers: Headers, opened: OpenedRequest) -> Scope:
        """The request as the application sees it: decrypted body and inner content type."""
        kept = [(k, v) for k, v in headers if not drops_request_header(k.decode("latin-1"))]
        if opened.content_type:
            kept.append((b"content-type", opened.content_type.encode("latin-1")))
        kept.append((b"content-length", str(len(opened.body)).encode()))
        extensions = {k: v for k, v in scope.get("extensions", {}).items() if k not in _UNBUFFERED_EXTENSIONS}
        return {**scope, "headers": kept, "extensions": extensions}

    def _decrypted_receive(self, body: bytes, receive: Receive) -> Receive:
        delivered = False

        async def deliver() -> Message:
            nonlocal delivered
            if delivered:
                return await receive()
            delivered = True
            return {"type": "http.request", "body": body, "more_body": False}

        return deliver


__all__ = ["XWingHPKEMiddleware"]
