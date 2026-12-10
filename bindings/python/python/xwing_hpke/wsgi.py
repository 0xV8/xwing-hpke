"""WSGI middleware (Flask, Django-WSGI and any WSGI framework)."""

from __future__ import annotations

import io
from collections.abc import Callable, Iterable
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
    status_line,
)
from ._types import ReplayStore
from .http import OpenedRequest
from .keyring import Keyring

Environ = dict[str, Any]
Headers = list[tuple[str, str]]
StartResponse = Callable[..., Callable[[bytes], object]]
WSGIApp = Callable[[Environ, StartResponse], Iterable[bytes]]


def _environ_key(header: str) -> str:
    return "HTTP_" + header.upper().replace("-", "_")


_HEADER_KEY = _environ_key(REQUEST_HEADER)


def _dropped(key: str) -> bool:
    """Whether an environ key is a request header the application must not see."""
    if key in ("CONTENT_TYPE", "CONTENT_LENGTH"):
        return True
    return key.startswith("HTTP_") and drops_request_header(key[5:])


# Server socket handles are the WSGI equivalent of rack.hijack: an app holding one could answer
# an encrypted request in plaintext.
_SOCKET_HANDLES = ("gunicorn.socket", "werkzeug.socket", "wsgi.websocket")
_READ_CHUNK = 64 * 1024


def _raw_path(environ: Environ) -> str:
    """The path as the client sent it (not percent-decoded): ``RAW_URI`` or ``REQUEST_URI`` where
    the server provides one, else the decoded path quoted again (lossy; see the README)."""
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if raw:
        return str(raw).split("?", 1)[0]
    return quote(environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", ""))


def _target(environ: Environ) -> str:
    """The request target as the client sent it, as precisely as the server tells us."""
    raw = environ.get("RAW_URI") or environ.get("REQUEST_URI")
    if raw:
        return str(raw)
    query = environ.get("QUERY_STRING", "")
    return f"{_raw_path(environ)}?{query}" if query else _raw_path(environ)


def _send(start_response: StartResponse, reply: Reply) -> list[bytes]:
    start_response(status_line(reply.status), reply.headers)
    return [reply.body]


class _ResponseTooLarge(Exception):  # noqa: N818 - internal: aborts a response over the limit
    """Raised inside ``write()`` and the response iteration; never leaves the middleware."""


class XWingHPKEMiddleware:
    """Decrypts requests and encrypts responses for any WSGI application.

    See Contract 02 section A for the options.
    """

    def __init__(
        self,
        app: WSGIApp,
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

    def __call__(self, environ: Environ, start_response: StartResponse) -> Iterable[bytes]:
        options = self.options
        method: str = environ["REQUEST_METHOD"]
        header: str | None = environ.get(_HEADER_KEY)
        try:
            plan = options.classify(
                method,
                _raw_path(environ),
                environ.get("CONTENT_TYPE"),
                header,
            )
            if plan == KEYS:
                return _send(start_response, options.keys_reply(method))
            if plan not in (BODY, HEADER):
                return self.app(environ, start_response)
            wrapped = self._wrapped(plan, environ, header)
            options.refuse_upgrade(environ.get("HTTP_UPGRADE"), environ.get("HTTP_CONNECTION"))
            opened = options.open(method, _target(environ), wrapped)
        except Rejection as rejection:
            return _send(start_response, plain_reply(rejection.status, rejection.body, rejection.headers))
        return self._respond(self._decrypted_environ(environ, opened), start_response, opened, method)

    def _wrapped(self, plan: str, environ: Environ, header: str | None) -> bytes | str:
        """The wrapped request: the PQE-Request header value or the (size-limited) body."""
        options = self.options
        declared = environ.get("CONTENT_LENGTH") or None
        if plan == HEADER:
            options.check_size(len(header or ""), "PQE-Request header")
            if declared not in (None, "0") or environ.get("HTTP_TRANSFER_ENCODING"):
                raise reject(400, "request body with a PQE-Request header")
            return header or ""
        stream = environ["wsgi.input"]
        if declared is not None:
            if not (declared.isascii() and declared.isdigit()):
                raise reject(400, "invalid content-length")
            options.check_size(int(declared), "request body")
            body: bytes = stream.read(int(declared))
            return body
        if not environ.get("wsgi.input_terminated"):
            # Per PEP 3333 an unterminated stream must not be read without a length.
            raise reject(400, "length_required")
        received = bytearray()
        while chunk := stream.read(_READ_CHUNK):
            received += chunk
            options.check_size(len(received), "request body")
        return bytes(received)

    def _decrypted_environ(self, environ: Environ, opened: OpenedRequest) -> Environ:
        """The request as the application sees it: decrypted body and inner content type."""
        out = {k: v for k, v in environ.items() if not _dropped(k) and k not in _SOCKET_HANDLES}
        if opened.content_type:
            out["CONTENT_TYPE"] = opened.content_type
        out["CONTENT_LENGTH"] = str(len(opened.body))
        out["wsgi.input"] = io.BytesIO(opened.body)
        return out

    def _respond(
        self, environ: Environ, start_response: StartResponse, opened: OpenedRequest, method: str
    ) -> Iterable[bytes]:
        captured: list[Any] = []
        chunks: list[bytes] = []
        size = 0
        head = method.upper() == "HEAD"  # the body of a HEAD answer is never sent, so never kept

        def take(chunk: bytes) -> None:
            """Keeps a body chunk; the first one that passes the limit aborts the response."""
            nonlocal size
            if head:
                return
            size += len(chunk)
            if self.options.response_too_large(size):
                raise _ResponseTooLarge
            chunks.append(chunk)

        def capture(status: str, headers: Headers, exc_info: Any = None) -> Callable[[bytes], None]:
            captured[:] = [status, headers]
            return take

        def too_large() -> Reply:
            return self.options.respond_failed("response_too_large")  # logs, so built only when used

        try:
            result = self.app(environ, capture)
        except _ResponseTooLarge:  # raised by write(): PEP 3333 lets it raise, and memory stays bounded
            return _send(start_response, too_large())
        try:
            for chunk in result:
                take(chunk)
        except _ResponseTooLarge:
            return _send(start_response, too_large())
        finally:
            close = getattr(result, "close", None)
            if close is not None:
                close()
        if self.options.response_too_large(size):  # an app that swallowed the exception from write()
            return _send(start_response, too_large())
        line, headers = captured
        try:
            status = int(line.split(" ", 1)[0])
        except ValueError:
            return _send(start_response, self.options.respond_failed("invalid_status_line"))
        reply = self.options.respond(opened, method, status, headers, b"".join(chunks))
        return _send(start_response, reply)


__all__ = ["XWingHPKEMiddleware"]
