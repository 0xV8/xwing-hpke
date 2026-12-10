"""``xwing_hpke.httpx``: sync and async transports against real apps and a live uvicorn server."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI, Request, Response
from flask import Flask
from flask import Response as FlaskResponse
from flask import request as flask_request
from xwing_hpke import InvalidArgumentError, InvalidFormatError, Keyring, SecretKey
from xwing_hpke.asgi import XWingHPKEMiddleware as AsgiMiddleware
from xwing_hpke.httpx import XWingHPKETransport
from xwing_hpke.wsgi import XWingHPKEMiddleware as WsgiMiddleware


def fastapi_app(ring: Keyring, **options: Any) -> FastAPI:
    app = FastAPI()

    @app.post("/echo")
    async def echo(request: Request) -> Response:
        return Response(
            await request.body(),
            media_type=request.headers["content-type"],
            headers={"X-Seen-Query": request.url.query, "Set-Cookie": "sid=1"},
        )

    @app.get("/hello")
    async def hello() -> dict[str, str]:
        return {"hello": "world"}

    @app.get("/gone")
    async def gone() -> Response:
        return Response(status_code=204)

    @app.get("/plain")
    async def plain() -> Response:
        return Response("unprotected", media_type="text/plain")

    @app.get("/redirect")
    async def redirect() -> Response:
        return Response(status_code=307, headers={"Location": "/hello"})

    app.add_middleware(AsgiMiddleware, keyring=ring, exempt_paths=["/plain"], **options)
    return app


def test_async_client_against_the_asgi_app(ring: Keyring) -> None:
    async def scenario() -> None:
        transport = XWingHPKETransport(ring.primary_public_key, httpx.ASGITransport(app=fastapi_app(ring)))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            posted = await client.post("/echo?x=1", json={"a": "café"})
            assert posted.status_code == 200 and posted.json() == {"a": "café"}
            assert posted.headers["content-type"] == "application/json"
            assert posted.headers["x-seen-query"] == "x=1" and posted.cookies["sid"] == "1"
            got = await client.get("/hello")
            assert got.json() == {"hello": "world"}
            assert (await client.get("/gone")).status_code == 204
            assert (await client.head("/hello")).status_code in (200, 405)
            redirected = await client.get("/redirect", follow_redirects=True)  # never followed
            assert redirected.status_code == 307 and "location" not in redirected.headers
            assert redirected.extensions["xwing_hpke_location"] == "/hello"
            exempt = await client.get("/plain")  # exempt only allows plaintext: this was encrypted
            assert exempt.text == "unprotected"

    asyncio.run(scenario())


def test_an_unencrypted_200_to_an_encrypted_request_is_refused(ring: Keyring) -> None:
    async def bare(scope: dict[str, Any], receive: Any, send: Any) -> None:  # no middleware at all
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"plaintext"})

    async def scenario() -> None:
        transport = XWingHPKETransport(ring.primary_public_key, httpx.ASGITransport(app=bare))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            with pytest.raises(InvalidFormatError):
                await client.get("/hello")

    asyncio.run(scenario())


def test_async_transport_passes_server_errors_through(ring: Keyring) -> None:
    async def scenario() -> None:
        # Wrong key: the server answers 400 in plain text; the client must see that error, not crash.
        other = SecretKey.generate().public_key
        transport = XWingHPKETransport(other, httpx.ASGITransport(app=fastapi_app(ring)))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            response = await client.post("/echo", content=b"x")
            assert (response.status_code, response.text) == (400, "invalid encrypted request")
            assert response.headers["content-type"].startswith("text/plain")

    asyncio.run(scenario())


def flask_app(ring: Keyring) -> Flask:
    app = Flask(__name__)

    @app.post("/echo")
    def echo() -> FlaskResponse:
        return FlaskResponse(flask_request.get_data(), content_type=flask_request.content_type)

    @app.get("/hello")
    def hello() -> dict[str, str]:
        return {"hello": "world"}

    app.wsgi_app = WsgiMiddleware(app.wsgi_app, keyring=ring)  # type: ignore[method-assign]
    return app


def test_sync_client_against_a_wsgi_app(ring: Keyring) -> None:
    transport = XWingHPKETransport(ring.primary_public_key, httpx.WSGITransport(app=flask_app(ring)))
    with httpx.Client(transport=transport, base_url="http://test") as client:
        assert client.post("/echo", content=b"raw", headers={"content-type": "text/plain"}).content == b"raw"
        assert client.post("/echo", content=b"").status_code == 200  # default content type
        assert client.get("/hello").json() == {"hello": "world"}
        assert client.get("/hello").status_code == 200


def test_bind_target_must_match_the_server(ring: Keyring) -> None:
    transport = XWingHPKETransport(
        ring.primary_public_key, httpx.WSGITransport(app=flask_app(ring)), bind_target=False
    )
    with httpx.Client(transport=transport, base_url="http://test") as client:
        assert client.post("/echo", content=b"x").status_code == 400  # server binds the target
    app = flask_app(ring)
    app.wsgi_app = WsgiMiddleware(app.wsgi_app.app, keyring=ring, bind_target=False)  # type: ignore[attr-defined, method-assign]
    transport = XWingHPKETransport(ring.primary_public_key, httpx.WSGITransport(app=app), bind_target=False)
    with httpx.Client(transport=transport, base_url="http://test") as client:
        assert client.post("/echo", content=b"x").content == b"x"


def test_transport_kind_must_match_the_call(ring: Keyring) -> None:
    sync_only = XWingHPKETransport(ring.primary_public_key, httpx.WSGITransport(app=flask_app(ring)))
    with pytest.raises(InvalidArgumentError):
        asyncio.run(httpx.AsyncClient(transport=sync_only, base_url="http://t").get("/hello"))
    async_only = XWingHPKETransport(ring.primary_public_key, httpx.ASGITransport(app=fastapi_app(ring)))
    with pytest.raises(InvalidArgumentError):
        httpx.Client(transport=async_only, base_url="http://t").get("/hello")
    sync_only.close()  # closing a transport of the other kind is a no-op, not an error
    asyncio.run(sync_only.aclose())
    async_only.close()


@pytest.fixture
def live_server(ring: Keyring) -> Iterator[str]:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    config = uvicorn.Config(fastapi_app(ring), host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.02)
    assert server.started
    yield f"http://127.0.0.1:{port}"
    server.should_exit = True
    thread.join(timeout=10)


def test_sync_and_async_clients_against_live_uvicorn(ring: Keyring, live_server: str) -> None:
    transport = XWingHPKETransport(ring.primary_public_key)  # default HTTPTransport
    with httpx.Client(transport=transport, base_url=live_server) as client:
        assert client.post("/echo?a=b", json={"live": True}).json() == {"live": True}
        assert client.get("/hello").json() == {"hello": "world"}
        assert client.get("/gone").status_code == 204

    async def scenario() -> None:
        async_transport = XWingHPKETransport(ring.primary_public_key)  # default AsyncHTTPTransport
        async with httpx.AsyncClient(transport=async_transport, base_url=live_server) as client:
            assert (await client.post("/echo", json={"n": 2})).json() == {"n": 2}
            assert (await client.get("/hello")).json() == {"hello": "world"}

    asyncio.run(scenario())


class CountingTransport(httpx.BaseTransport):
    """A real transport (httpx's WSGI one) that counts the requests that reach it."""

    def __init__(self, app: Any) -> None:
        self.inner = httpx.WSGITransport(app=app)
        self.requests: list[str] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request.url.path)
        return self.inner.handle_request(request)


def redirecting_app(ring: Keyring) -> Flask:
    app = Flask(__name__)

    @app.get("/old")
    def old() -> FlaskResponse:
        return FlaskResponse(status=302, headers={"Location": "http://elsewhere.invalid/new"})

    @app.get("/multiple")
    def multiple() -> FlaskResponse:
        return FlaskResponse("choose", status=300, content_type="text/plain")

    @app.get("/new")
    def new() -> str:
        return "arrived"

    app.wsgi_app = WsgiMiddleware(app.wsgi_app, keyring=ring)  # type: ignore[method-assign]
    return app


def test_redirects_are_never_followed_even_when_the_client_asks(ring: Keyring) -> None:
    inner = CountingTransport(redirecting_app(ring))
    transport = XWingHPKETransport(ring.primary_public_key, inner)
    with httpx.Client(transport=transport, base_url="http://test", follow_redirects=True) as client:
        response = client.get("/old")
        assert response.status_code == 302 and response.has_redirect_location is False
        assert "location" not in response.headers and response.next_request is None
        assert response.extensions["xwing_hpke_location"] == "http://elsewhere.invalid/new"
        assert inner.requests == ["/old"]  # exactly one request reached the server
        assert client.get("/multiple", follow_redirects=True).extensions["xwing_hpke_location"] is None
        assert (
            client.get("/new").text == "arrived"
            and "xwing_hpke_location" not in client.get("/new").extensions
        )
    assert inner.requests == ["/old", "/multiple", "/new", "/new"]


def test_a_plaintext_205_is_accepted_only_without_a_body(ring: Keyring) -> None:
    app = Flask(__name__)

    @app.post("/reset")
    def reset() -> FlaskResponse:
        return FlaskResponse(status=205)

    app.wsgi_app = WsgiMiddleware(app.wsgi_app, keyring=ring)  # type: ignore[method-assign]
    transport = XWingHPKETransport(ring.primary_public_key, httpx.WSGITransport(app=app))
    with httpx.Client(transport=transport, base_url="http://test") as client:
        response = client.post("/reset", content=b"x")
        assert response.status_code == 205 and response.content == b""
