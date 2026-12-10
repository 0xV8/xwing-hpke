"""The same small application on FastAPI, Starlette and Flask, behind the xwing-hpke middleware.

Each factory returns a ``Server`` whose ``send`` talks to the app through the framework's own
test client, so the HTTP acceptance tests run unchanged against every adapter.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import StreamingResponse
from flask import Flask
from flask import Response as FlaskResponse
from flask import request as flask_request
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.responses import Response as StarletteResponse
from starlette.routing import Route
from starlette.testclient import TestClient
from xwing_hpke import Keyring
from xwing_hpke.asgi import XWingHPKEMiddleware as AsgiMiddleware
from xwing_hpke.wsgi import XWingHPKEMiddleware as WsgiMiddleware


@dataclass
class Reply:
    status: int
    headers: dict[str, str]
    body: bytes


Send = Callable[[str, str, dict[str, str], bytes], Reply]


@dataclass
class Server:
    send: Send
    seen: list[dict[str, Any]]  # what the application received, in order


def _reply(r: Any) -> Reply:
    body = r.get_data() if hasattr(r, "get_data") else r.content
    return Reply(r.status_code, {k.lower(): v for k, v in r.headers.items()}, body)


def fastapi_server(ring: Keyring, **options: Any) -> Server:
    app = FastAPI()
    seen: list[dict[str, Any]] = []

    @app.post("/echo")
    async def echo(request: Request) -> Response:
        body = await request.body()
        seen.append({"body": body, "content_type": request.headers.get("content-type")})
        return Response(body, media_type=request.headers.get("content-type"), headers={"X-Echo": "1"})

    @app.get("/hello")
    async def hello(request: Request) -> dict[str, Any]:
        seen.append({"body": b"", "content_type": request.headers.get("content-type")})
        return {"hello": "world"}

    @app.get("/open")
    async def open_path() -> Response:
        return Response("public", media_type="text/plain")

    @app.get("/stream")
    async def stream() -> StreamingResponse:
        async def chunks() -> Any:
            for part in (b"one,", b"two,", b"three"):
                yield part

        return StreamingResponse(chunks(), media_type="text/plain")

    @app.get("/nobody")
    async def nobody() -> Response:
        return Response(status_code=204)

    @app.post("/boom")
    async def boom() -> Response:
        return Response("teapot", status_code=418, media_type="text/plain")

    app.add_middleware(AsgiMiddleware, keyring=ring, **options)
    client = TestClient(app)
    return Server(lambda m, t, h, b: _reply(client.request(m, t, headers=h, content=b)), seen)


def starlette_server(ring: Keyring, **options: Any) -> Server:
    seen: list[dict[str, Any]] = []

    async def echo(request: Any) -> StarletteResponse:
        body = await request.body()
        seen.append({"body": body, "content_type": request.headers.get("content-type")})
        return StarletteResponse(
            body, media_type=request.headers.get("content-type"), headers={"X-Echo": "1"}
        )

    async def hello(request: Any) -> JSONResponse:
        seen.append({"body": b"", "content_type": request.headers.get("content-type")})
        return JSONResponse({"hello": "world"})

    async def open_path(request: Any) -> PlainTextResponse:
        return PlainTextResponse("public")

    async def stream(request: Any) -> StreamingResponse:
        async def chunks() -> Any:
            for part in (b"one,", b"two,", b"three"):
                yield part

        return StreamingResponse(chunks(), media_type="text/plain")

    async def nobody(request: Any) -> StarletteResponse:
        return StarletteResponse(status_code=204)

    async def boom(request: Any) -> PlainTextResponse:
        return PlainTextResponse("teapot", status_code=418)

    app = Starlette(
        routes=[
            Route("/echo", echo, methods=["POST"]),
            Route("/hello", hello),
            Route("/open", open_path),
            Route("/stream", stream),
            Route("/nobody", nobody),
            Route("/boom", boom, methods=["POST"]),
        ],
        middleware=[Middleware(AsgiMiddleware, keyring=ring, **options)],
    )
    client = TestClient(app)
    return Server(lambda m, t, h, b: _reply(client.request(m, t, headers=h, content=b)), seen)


def flask_server(ring: Keyring, **options: Any) -> Server:
    app = Flask(__name__)
    seen: list[dict[str, Any]] = []

    @app.post("/echo")
    def echo() -> FlaskResponse:
        body = flask_request.get_data()
        seen.append({"body": body, "content_type": flask_request.content_type})
        return FlaskResponse(body, content_type=flask_request.content_type, headers={"X-Echo": "1"})

    @app.get("/hello")
    def hello() -> FlaskResponse:
        seen.append({"body": b"", "content_type": flask_request.content_type})
        return FlaskResponse(json.dumps({"hello": "world"}), content_type="application/json")

    @app.get("/open")
    def open_path() -> str:
        return "public"

    @app.get("/stream")
    def stream() -> FlaskResponse:
        return FlaskResponse((p for p in (b"one,", b"two,", b"three")), content_type="text/plain")

    @app.get("/nobody")
    def nobody() -> FlaskResponse:
        return FlaskResponse(status=204)

    @app.post("/boom")
    def boom() -> FlaskResponse:
        return FlaskResponse("teapot", status=418, content_type="text/plain")

    app.wsgi_app = WsgiMiddleware(app.wsgi_app, keyring=ring, **options)  # type: ignore[method-assign]
    client = app.test_client()
    return Server(lambda m, t, h, b: _reply(client.open(t, method=m, headers=h, data=b)), seen)


FACTORIES: dict[str, Callable[..., Server]] = {
    "fastapi": fastapi_server,
    "starlette": starlette_server,
    "flask": flask_server,
}
