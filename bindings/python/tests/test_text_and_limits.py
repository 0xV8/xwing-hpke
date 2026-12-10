"""Round-3 rules: text that is not valid UTF-8 never ends up in an error, bounded WSGI write(),
HEAD bodies, the framing-header spellings and the SQLAlchemy bind-phase hook."""

from __future__ import annotations

import contextlib
import logging
import pickle
from collections.abc import Callable
from typing import Any

import pytest
from xwing_hpke import InvalidArgumentError, Keyring, SecretKey, inspect
from xwing_hpke._native import REJECTION_BODY, decode_header
from xwing_hpke.http import seal_request
from xwing_hpke.keys import PublicKey
from xwing_hpke.wsgi import XWingHPKEMiddleware as WsgiMiddleware

from .drivers import DRIVERS, Answer, Driver, default_handler
from .test_escape_hatches import run_wsgi
from .test_hardening import sealed_get, sealed_post

SECRET = "SECRETMATERIAL"
BAD = SECRET + "\ud800"  # a lone surrogate: not encodable as UTF-8


def entry_points(ring: Keyring) -> dict[str, Callable[[], object]]:
    secret_key = SecretKey.generate()
    return {
        "Keyring(str)": lambda: Keyring(BAD),
        "Keyring([str])": lambda: Keyring([BAD]),
        "Keyring.from_text": lambda: Keyring.from_text(BAD),
        "Keyring.add_text": lambda: Keyring().add_text(BAD),
        "SecretKey.from_text": lambda: SecretKey.from_text(BAD),
        "PublicKey.from_text": lambda: PublicKey.from_text(BAD),
        "SecretKey.open_text": lambda: secret_key.open_text(BAD),
        "Keyring.decrypt_text": lambda: ring.decrypt_text(BAD),
        "Keyring.decrypt_json (text)": lambda: ring.decrypt_json(BAD),
        "Keyring.encrypt_json": lambda: ring.encrypt_json({"k": BAD}),
        "aad text": lambda: ring.encrypt(b"x", aad=BAD),
        "aad list item": lambda: ring.encrypt(b"x", aad=["a", BAD]),
        "context text": lambda: ring.seal(b"x", context=BAD),
        "inspect": lambda: inspect(BAD),
        "decode_header": lambda: decode_header(BAD),
    }


@pytest.mark.parametrize("name", sorted(entry_points(Keyring())))
def test_text_that_is_not_utf8_is_an_invalid_argument_that_never_carries_the_input(
    ring: Keyring, name: str
) -> None:
    with pytest.raises(InvalidArgumentError) as caught:
        entry_points(ring)[name]()
    error = caught.value
    shown = [str(error), repr(error), str(error.args), repr(pickle.dumps(error)), repr(vars(error))]
    assert not any(SECRET in text for text in shown), shown
    assert error.__cause__ is None and error.__context__ is None
    assert error.code == "invalid_argument"
    assert "UTF-8" in str(error)


def test_a_non_str_key_item_is_still_a_type_error() -> None:
    with pytest.raises(TypeError):
        Keyring([5])  # type: ignore[list-item]


# ------------------------------------------------------------------ P3-2: write() is bounded


def test_wsgi_write_stops_the_app_at_the_limit_not_after_it_returns(ring: Keyring) -> None:
    completed: list[int] = []
    one_mib = 1024 * 1024

    def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
        write = start_response("200 OK", [])
        for i in range(64):
            write(b"x" * one_mib)
            completed.append(i)
        return []

    status, body = run_wsgi(WsgiMiddleware(app, ring, max_response_bytes=one_mib), sealed_get(ring))
    assert status.startswith("500") and body == REJECTION_BODY.encode()
    assert completed == [0]  # the second write() raised: memory never held more than limit + one chunk


def test_an_app_that_swallows_the_write_error_still_gets_a_500(ring: Keyring) -> None:
    def app(environ: dict[str, Any], start_response: Callable[..., Any]) -> list[bytes]:
        write = start_response("200 OK", [])
        with contextlib.suppress(Exception):
            write(b"x" * 20)
        return []

    status, _ = run_wsgi(WsgiMiddleware(app, ring, max_response_bytes=10), sealed_get(ring))
    assert status.startswith("500")


# ------------------------------------------------------------------ P3-7: HEAD bodies are not counted


def test_an_encrypted_head_ignores_the_body_the_app_emits(make: Callable[..., Driver], ring: Keyring) -> None:
    server = make(
        lambda seen: Answer(200, [("content-type", "text/plain")], b"x" * 100), max_response_bytes=10
    )
    sealed = seal_request(ring.primary_public_key, "HEAD", "/echo")
    out = server.send("HEAD", "/echo", sealed.headers)
    assert out.status == 200 and out.body == b"" and out.header("cache-control") == "no-store"
    get = sealed_get(ring)  # the same response to a GET is over the limit
    assert server.send("GET", "/echo", get.headers).status == 500


# ------------------------------------------------------------------ P3-4: framing header spellings


def test_underscore_spellings_of_the_framing_headers_are_removed(
    make: Callable[..., Driver], ring: Keyring
) -> None:
    server = make()
    sealed = sealed_post(ring)
    hostile = {"content_type": "text/evil", "content_length": "1", "transfer_encoding": "chunked"}
    assert server.send("POST", "/echo", {**sealed.headers, **hostile}, sealed.body).status == 200
    seen = server.seen[-1]
    if server.kind == "asgi":
        assert not any("_" in name for name in seen.headers), seen.headers
    else:
        leaked = {"HTTP_CONTENT_TYPE", "HTTP_CONTENT_LENGTH", "HTTP_TRANSFER_ENCODING"} & set(seen.raw)
        assert leaked == set()
    assert seen.body == b"hi"


def test_a_wsgi_request_without_an_inner_content_type_does_not_expose_the_envelope_type(
    ring: Keyring,
) -> None:
    server = DRIVERS["wsgi"](ring, default_handler)
    sealed = seal_request(ring.primary_public_key, "POST", "/echo", b"hi", "")
    assert server.send("POST", "/echo", sealed.headers, sealed.body).status == 200
    assert "CONTENT_TYPE" not in server.seen[-1].raw


def test_the_http_helpers_reject_text_that_is_not_utf8_the_same_way(ring: Keyring) -> None:
    from xwing_hpke import _native

    bad = "GET\ud800"
    calls: list[Callable[[], object]] = [
        lambda: _native.is_bodyless(bad),
        lambda: _native.is_stripped_request_header(bad),
        lambda: _native.is_exempt_path(bad, []),
        lambda: _native.is_exempt_path("/x", [bad]),
        lambda: _native.wraps_response(bad, 200),
        lambda: _native.is_media_type(bad),
        lambda: _native.is_encrypted_request(bad),
        lambda: _native.is_encrypted_request("GET", bad, None),
        lambda: _native.is_encrypted_request("GET", None, bad),
        lambda: seal_request(ring.primary_public_key, bad, "/x"),
        lambda: seal_request(ring.primary_public_key, "GET", bad),
        lambda: seal_request(ring.primary_public_key, "POST", "/x", b"", bad),
    ]
    for call in calls:
        with pytest.raises(InvalidArgumentError) as caught:
            call()
        assert "GET\ud800" not in repr(caught.value) + str(caught.value.args)
        assert caught.value.__cause__ is None


# ---------------------------------------- P4-1: a failure is logged only when it happens


def xwing_hpke_warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "xwing_hpke" and r.levelno >= logging.WARNING]


def test_a_successful_encrypted_request_logs_nothing(
    make: Callable[..., Driver], ring: Keyring, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="xwing_hpke")
    sealed = sealed_post(ring)
    assert make().send("POST", "/echo", sealed.headers, sealed.body).status == 200
    assert xwing_hpke_warnings(caplog) == []


def test_an_over_limit_response_logs_exactly_once(
    make: Callable[..., Driver], ring: Keyring, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="xwing_hpke")
    server = make(lambda seen: Answer(200, [], b"x" * 50), max_response_bytes=10)
    sealed = sealed_get(ring)
    assert server.send("GET", "/echo", sealed.headers).status == 500
    assert [m for m in xwing_hpke_warnings(caplog) if "response_too_large" in m] != []
    assert len(xwing_hpke_warnings(caplog)) == 1


def test_an_unsealable_response_logs_exactly_once(
    make: Callable[..., Driver], ring: Keyring, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger="xwing_hpke")
    server = make(lambda seen: Answer(200, [("x-sendfile", "/etc/passwd")], b"x"))
    sealed = sealed_get(ring)
    assert server.send("GET", "/echo", sealed.headers).status == 500
    assert len(xwing_hpke_warnings(caplog)) == 1 and "sendfile_header" in xwing_hpke_warnings(caplog)[0]


JSON_VALUES = [
    {"a": ["\ud800" + SECRET]},
    {"k" + SECRET + "\udcff": 1},
    "\ud800" + SECRET,
    [[["\udfff" + SECRET]]],
]


@pytest.mark.parametrize("value", JSON_VALUES, ids=["nested-list", "dict-key", "scalar", "deep"])
def test_json_values_holding_a_lone_surrogate_are_refused_without_echoing_them(
    ring: Keyring, value: object
) -> None:
    with pytest.raises(InvalidArgumentError) as caught:
        ring.encrypt_json(value)
    error = caught.value
    shown = [str(error), repr(error), str(error.args), repr(pickle.dumps(error))]
    assert not any(SECRET in text for text in shown)
    assert error.__cause__ is None and error.__context__ is None
