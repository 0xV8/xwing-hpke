"""Compression layers inside the middleware must not corrupt responses (P8).

The client advertises ``Accept-Encoding: gzip`` (httpx's default); the middleware removes it from
the decrypted request, so GZip middleware sitting inside leaves the response alone.
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
import pytest
from django.core.wsgi import get_wsgi_application
from django.test.utils import override_settings
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.gzip import GZipMiddleware
from starlette.responses import JSONResponse
from starlette.routing import Route
from xwing_hpke import Keyring
from xwing_hpke.asgi import XWingHPKEMiddleware as AsgiMiddleware
from xwing_hpke.httpx import XWingHPKETransport
from xwing_hpke.wsgi import XWingHPKEMiddleware as WsgiMiddleware

PAYLOAD = {"data": "x" * 5000, "n": 1}


async def big(request: Any) -> JSONResponse:
    return JSONResponse(PAYLOAD)


def starlette_app(ring: Keyring, *, gzip_inside: bool) -> Starlette:
    inner = [Middleware(GZipMiddleware, minimum_size=0)] if gzip_inside else []
    return Starlette(
        routes=[Route("/big", big)], middleware=[Middleware(AsgiMiddleware, keyring=ring), *inner]
    )


def test_starlette_gzip_inside_the_middleware(ring: Keyring) -> None:
    app = starlette_app(ring, gzip_inside=True)

    async def scenario() -> None:
        transport = XWingHPKETransport(ring.primary_public_key, httpx.ASGITransport(app=app))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert client.headers["accept-encoding"]  # httpx advertises gzip by default
            for _ in range(2):
                response = await client.get("/big")
                assert response.status_code == 200 and response.json() == PAYLOAD
            assert "content-encoding" not in response.headers

    asyncio.run(scenario())


def test_the_gzip_middleware_really_does_compress_without_the_fix_in_place(ring: Keyring) -> None:
    """Guards the test above against passing vacuously: with no xwing-hpke layer, gzip compresses."""
    plain = Starlette(routes=[Route("/big", big)], middleware=[Middleware(GZipMiddleware, minimum_size=0)])

    async def scenario() -> None:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=plain), base_url="http://test"
        ) as client:
            response = await client.get("/big", headers={"accept-encoding": "gzip"})
            assert response.headers["content-encoding"] == "gzip"

    asyncio.run(scenario())


def test_django_gzip_inside_the_wsgi_middleware(ring: Keyring) -> None:
    with override_settings(MIDDLEWARE=["django.middleware.gzip.GZipMiddleware"], XWING_HPKE_KEYRING=ring):
        django_app = get_wsgi_application()
        with httpx.Client(transport=httpx.WSGITransport(app=django_app), base_url="http://test") as plain:
            assert (
                plain.get("/big/", headers={"accept-encoding": "gzip"}).headers["content-encoding"] == "gzip"
            )
        wrapped = WsgiMiddleware(django_app, ring)
        transport = XWingHPKETransport(ring.primary_public_key, httpx.WSGITransport(app=wrapped))
        with httpx.Client(transport=transport, base_url="http://test") as client:
            response = client.get("/big/")
            assert response.status_code == 200 and response.json() == PAYLOAD
            assert "content-encoding" not in response.headers


@pytest.mark.parametrize("kind", ["asgi", "wsgi"])
def test_an_app_that_compresses_unconditionally_is_refused_not_corrupted(ring: Keyring, kind: str) -> None:
    import gzip

    body = gzip.compress(b"{}")
    if kind == "asgi":

        async def app(scope: Any, receive: Any, send: Any) -> None:
            await send(
                {"type": "http.response.start", "status": 200, "headers": [(b"content-encoding", b"gzip")]}
            )
            await send({"type": "http.response.body", "body": body})

        transport: Any = httpx.ASGITransport(app=AsgiMiddleware(app, ring))
    else:

        def wsgi_app(environ: Any, start_response: Any) -> list[bytes]:
            start_response("200 OK", [("Content-Encoding", "gzip")])
            return [body]

        transport = httpx.WSGITransport(app=WsgiMiddleware(wsgi_app, ring))
    client_transport = XWingHPKETransport(ring.primary_public_key, transport)

    async def scenario() -> httpx.Response:
        async with httpx.AsyncClient(transport=client_transport, base_url="http://test") as client:
            return await client.get("/")

    if kind == "asgi":
        response = asyncio.run(scenario())
    else:
        with httpx.Client(transport=client_transport, base_url="http://test") as client:
            response = client.get("/")
    assert response.status_code == 500 and response.text == "invalid encrypted request"
