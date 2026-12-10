"""The WSGI middleware behind a real, threaded HTTP server (werkzeug), over a real socket.

A test client builds the environ itself, so it cannot show what a server does with a chunked
request body ("streamed bodies alike") or which socket handles it leaves in the environ.
"""

from __future__ import annotations

import http.client
import json
import threading
from collections.abc import Iterator
from typing import Any

import pytest
from werkzeug.serving import make_server
from xwing_hpke import Keyring
from xwing_hpke._native import REJECTION_BODY
from xwing_hpke.http import MEDIA_TYPE, SealedRequest, seal_request
from xwing_hpke.wsgi import XWingHPKEMiddleware


def app(environ: dict[str, Any], start_response: Any) -> list[bytes]:
    body = environ["wsgi.input"].read(int(environ.get("CONTENT_LENGTH") or 0))
    seen = {
        "body": body.decode(),
        "content_type": environ.get("CONTENT_TYPE"),
        "socket_handle": "werkzeug.socket" in environ,
    }
    start_response("200 OK", [("Content-Type", "application/json")])
    return [json.dumps(seen).encode()]


@pytest.fixture
def server(ring: Keyring) -> Iterator[tuple[str, int]]:
    middleware = XWingHPKEMiddleware(app, ring, max_body_bytes=4000, exempt_paths=["/open"])
    httpd = make_server("127.0.0.1", 0, middleware, threaded=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield "127.0.0.1", httpd.server_port
    finally:
        httpd.shutdown()
        thread.join()
        httpd.server_close()


def chunked_post(
    address: tuple[str, int], sealed: SealedRequest, *, path: str = "/echo"
) -> http.client.HTTPResponse:
    connection = http.client.HTTPConnection(*address, timeout=20)
    chunks = [sealed.body[i : i + 97] for i in range(0, len(sealed.body), 97)]
    connection.request("POST", path, body=iter(chunks), headers=sealed.headers, encode_chunked=True)
    return connection.getresponse()


def test_a_chunked_encrypted_post_is_decrypted(server: tuple[str, int], ring: Keyring) -> None:
    sealed = seal_request(
        ring.primary_public_key, "POST", "/echo", b'{"hello":"chunked"}', "application/json"
    )  # type: ignore[arg-type]
    response = chunked_post(server, sealed)
    assert response.status == 200 and response.getheader("Content-Type") == MEDIA_TYPE
    content_type, body = sealed.open_response(200, response.read())
    seen = json.loads(body)
    assert content_type == "application/json"
    assert seen["body"] == '{"hello":"chunked"}' and seen["content_type"] == "application/json"
    assert seen["socket_handle"] is False  # the server's socket is never handed to the app


def test_an_oversized_chunked_post_is_a_413(server: tuple[str, int], ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/echo", b"x" * 9000, "text/plain")  # type: ignore[arg-type]
    response = chunked_post(server, sealed)
    assert response.status == 413 and response.read() == REJECTION_BODY.encode()


def test_a_content_length_post_and_plaintext_paths_still_work(server: tuple[str, int], ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/echo", b"plain length", "text/plain")  # type: ignore[arg-type]
    connection = http.client.HTTPConnection(*server, timeout=20)
    connection.request("POST", "/echo", body=sealed.body, headers=sealed.headers)
    response = connection.getresponse()
    assert (
        response.status == 200
        and json.loads(sealed.open_response(200, response.read())[1])["body"] == "plain length"
    )
    connection = http.client.HTTPConnection(*server, timeout=20)
    connection.request("GET", "/open")  # exempt: plaintext passes, and keeps the server's own environ
    response = connection.getresponse()
    assert response.status == 200 and json.loads(response.read())["socket_handle"] is True
    connection = http.client.HTTPConnection(*server, timeout=20)
    connection.request("GET", "/echo")
    assert connection.getresponse().status == 400
