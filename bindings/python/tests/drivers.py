"""One neutral way to drive the ASGI and WSGI middleware with raw requests.

A test describes the application once (``handler``: what it saw -> what it answers) and the
driver runs it behind either middleware, so every hardening rule is asserted on both adapters.
"""

from __future__ import annotations

import asyncio
import io
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from xwing_hpke import Keyring
from xwing_hpke.asgi import XWingHPKEMiddleware as AsgiMiddleware
from xwing_hpke.http import SealedRequest
from xwing_hpke.wsgi import XWingHPKEMiddleware as WsgiMiddleware


@dataclass
class Seen:
    """What the application received."""

    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    raw: Any  # the ASGI scope or the WSGI environ


@dataclass
class Answer:
    """What the application answers."""

    status: int = 200
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""


@dataclass
class Out:
    """What the client receives."""

    status: int
    headers: list[tuple[str, str]]
    body: bytes

    def names(self) -> set[str]:
        return {k.lower() for k, _ in self.headers}

    def header(self, name: str) -> str | None:
        return next((v for k, v in self.headers if k.lower() == name), None)


Handler = Callable[[Seen], Answer]


def default_handler(seen: Seen) -> Answer:
    return Answer(200, [("content-type", "text/plain"), ("x-keep", "1")], b"re:" + seen.body)


def headers_of(sealed: SealedRequest) -> dict[str, str]:
    return dict(sealed.headers)


class Driver:
    """``send`` one raw request through the middleware around ``handler``."""

    kind = ""

    def __init__(self, ring: Keyring, handler: Handler, **options: Any) -> None:
        self.ring = ring
        self.handler = handler
        self.options = options
        self.seen: list[Seen] = []
        self._middleware: Any = None  # built on first use, then shared: a replay store must persist

    def send(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        *,
        query: str = "",
        raw_path: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Out:
        raise NotImplementedError


class AsgiDriver(Driver):
    kind = "asgi"

    def send(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        *,
        query: str = "",
        raw_path: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Out:
        async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            data = b""
            while True:
                message = await receive()
                data += message.get("body", b"")
                if not message.get("more_body"):
                    break
            seen = Seen(
                scope["method"],
                scope["path"],
                {k.decode("latin-1"): v.decode("latin-1") for k, v in scope["headers"]},
                data,
                scope,
            )
            self.seen.append(seen)
            answer = self.handler(seen)
            out = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in answer.headers]
            await send({"type": "http.response.start", "status": answer.status, "headers": out})
            await send({"type": "http.response.body", "body": answer.body})

        scope: dict[str, Any] = {
            "type": "http",
            "method": method,
            "path": path,
            "raw_path": (raw_path if raw_path is not None else quote(path)).encode("latin-1"),
            "query_string": query.encode("latin-1"),
            "headers": [
                (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()
            ],
            **(extra or {}),
        }
        if body:
            scope["headers"].append((b"content-length", str(len(body)).encode()))
        sent: list[dict[str, Any]] = []
        queue = [body]

        async def receive() -> dict[str, Any]:
            if queue:
                return {"type": "http.request", "body": queue.pop(), "more_body": False}
            return {"type": "http.disconnect"}

        async def send_(message: dict[str, Any]) -> None:
            sent.append(message)

        if self._middleware is None:
            self._middleware = AsgiMiddleware(app, self.ring, **self.options)
        asyncio.run(self._middleware(scope, receive, send_))
        start = sent[0]
        return Out(
            start["status"],
            [(k.decode("latin-1"), v.decode("latin-1")) for k, v in start["headers"]],
            b"".join(m.get("body", b"") for m in sent[1:]),
        )


class WsgiDriver(Driver):
    kind = "wsgi"

    def send(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        *,
        query: str = "",
        raw_path: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Out:
        def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
            seen = Seen(
                environ["REQUEST_METHOD"],
                environ["PATH_INFO"],
                {k[5:].lower().replace("_", "-"): v for k, v in environ.items() if k.startswith("HTTP_")}
                | ({"content-type": environ["CONTENT_TYPE"]} if "CONTENT_TYPE" in environ else {}),
                environ["wsgi.input"].read(),
                environ,
            )
            self.seen.append(seen)
            answer = self.handler(seen)
            start_response(f"{answer.status} X", answer.headers)
            return [answer.body]

        environ: dict[str, Any] = {
            "REQUEST_METHOD": method,
            "SCRIPT_NAME": "",
            "PATH_INFO": path,
            "QUERY_STRING": query,
            "RAW_URI": ""
            if raw_path == ""
            else (raw_path if raw_path is not None else quote(path)) + (f"?{query}" if query else ""),
            "CONTENT_LENGTH": str(len(body)),
            "wsgi.input": io.BytesIO(body),
        }
        for name, value in (headers or {}).items():
            if name.lower() == "content-type":
                environ["CONTENT_TYPE"] = value
            else:
                environ["HTTP_" + name.upper().replace("-", "_")] = value
        environ.update(extra or {})
        captured: list[Any] = []

        def start_response(status: str, response_headers: list[tuple[str, str]], exc_info: Any = None) -> Any:
            captured[:] = [status, response_headers]
            return lambda data: None

        if self._middleware is None:
            self._middleware = WsgiMiddleware(app, self.ring, **self.options)
        result = self._middleware(environ, start_response)
        return Out(int(captured[0].split(" ", 1)[0]), captured[1], b"".join(result))


DRIVERS: dict[str, type[Driver]] = {"asgi": AsgiDriver, "wsgi": WsgiDriver}
