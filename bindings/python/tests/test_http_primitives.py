"""``xwing_hpke.http``: client helpers, the server primitive and the replay stores."""

from __future__ import annotations

import threading
import time

import pytest
from xwing_hpke import (
    DecryptionError,
    InvalidArgumentError,
    InvalidFormatError,
    Keyring,
    MemoryReplayStore,
    RandomnessError,
    ReplayError,
    SecretKey,
)
from xwing_hpke import http as pqe_http
from xwing_hpke.http import (
    MEDIA_TYPE,
    REQUEST_HEADER,
    decode_header,
    encode_header,
    is_bodyless,
    open_request,
    seal_request,
)


def test_constants() -> None:
    assert MEDIA_TYPE == "application/vnd.xwing-hpke" and REQUEST_HEADER == "PQE-Request"
    assert pqe_http.DEFAULT_WINDOW_SECONDS == 300 and pqe_http.DEFAULT_MAX_BODY_BYTES == 16 * 1024 * 1024


@pytest.mark.parametrize("method", ["GET", "get", "HEAD", "DELETE", "OPTIONS"])
def test_bodyless_methods_use_the_header(ring: Keyring, method: str) -> None:
    sealed = seal_request(ring.primary_public_key, method, "/x")  # type: ignore[arg-type]
    assert is_bodyless(method) and sealed.body == b"" and list(sealed.headers) == ["PQE-Request"]
    opened = open_request(ring, method, "/x", sealed.headers["PQE-Request"])
    assert (opened.content_type, opened.body) == ("", b"")


@pytest.mark.parametrize("method", ["POST", "put", "PATCH"])
def test_body_methods_use_the_media_type(ring: Keyring, method: str) -> None:
    sealed = seal_request(ring.primary_public_key, method, "/x", b"data", "text/plain")  # type: ignore[arg-type]
    assert not is_bodyless(method) and sealed.headers == {"Content-Type": MEDIA_TYPE}
    opened = open_request(ring, method, "/x", sealed.body)
    assert (opened.content_type, opened.body) == ("text/plain", b"data")
    assert len(opened.request_id) == 16 and abs(opened.timestamp - time.time()) < 5


def test_default_content_type_and_bytearray_body(ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/x", bytearray(b"d"))  # type: ignore[arg-type]
    opened = open_request(ring, "POST", "/x", bytearray(sealed.body))
    assert opened.content_type == "application/octet-stream" and opened.body == b"d"


def test_bodyless_method_with_a_body_is_rejected(ring: Keyring) -> None:
    with pytest.raises(InvalidArgumentError):
        seal_request(ring.primary_public_key, "GET", "/x", b"nope")  # type: ignore[arg-type]


def test_response_round_trip_and_single_use(ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q", "text/plain")  # type: ignore[arg-type]
    opened = open_request(ring, "POST", "/x", sealed.body)
    response = opened.seal_response(201, "application/json", b'{"ok":true}')
    assert sealed.open_response(201, response) == ("application/json", b'{"ok":true}')
    with pytest.raises(InvalidArgumentError):  # the opener is single use
        sealed.open_response(201, response)
    with pytest.raises(InvalidArgumentError):  # so is the sealer
        opened.seal_response(201, "text/plain", b"again")


def test_response_status_is_authenticated(ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q", "text/plain")  # type: ignore[arg-type]
    response = open_request(ring, "POST", "/x", sealed.body).seal_response(200, "text/plain", b"ok")
    with pytest.raises(DecryptionError):
        sealed.open_response(500, response)


@pytest.mark.parametrize("status", [204, 304])
def test_unwrapped_statuses_have_no_body(ring: Keyring, status: int) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q", "text/plain")  # type: ignore[arg-type]
    assert sealed.open_response(status, b"") == ("", b"")
    with pytest.raises(InvalidFormatError):
        sealed.open_response(status, b"unexpected")


def test_head_responses_have_no_body(ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "HEAD", "/x")  # type: ignore[arg-type]
    assert sealed.open_response(200, b"") == ("", b"")


def test_invalid_content_types_are_invalid_arguments(ring: Keyring) -> None:
    for bad in ("text/plain\r\nX: y", "x" * 256, "café"):
        with pytest.raises(InvalidArgumentError):
            seal_request(ring.primary_public_key, "POST", "/x", b"", bad)  # type: ignore[arg-type]
    opened = open_request(
        ring,
        "POST",
        "/x",
        seal_request(ring.primary_public_key, "POST", "/x", b"").body,  # type: ignore[arg-type]
    )
    with pytest.raises(InvalidArgumentError):
        opened.seal_response(200, "bad\ntype", b"")


def test_header_codec() -> None:
    assert decode_header(encode_header(b"\xff\x00abc")) == b"\xff\x00abc"
    for bad in ("not base64!", "AA==", "AAA="):  # strict: padding is rejected
        with pytest.raises(InvalidFormatError):
            decode_header(bad)
    with pytest.raises(InvalidFormatError):
        open_request(Keyring(), "GET", "/", "%%%")


def test_open_request_uses_a_default_shared_store(ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q")  # type: ignore[arg-type]
    open_request(ring, "POST", "/x", sealed.body)
    with pytest.raises(ReplayError):
        open_request(ring, "POST", "/x", sealed.body)


def test_open_request_clock_and_window(ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q", now=1000)  # type: ignore[arg-type]
    edge = open_request(
        ring, "POST", "/x", sealed.body, now=1300, window=300, replay_store=MemoryReplayStore()
    )
    assert edge.timestamp == 1000
    with pytest.raises(ReplayError):
        open_request(ring, "POST", "/x", sealed.body, now=1301, window=300, replay_store=MemoryReplayStore())


def test_opened_request_repr_never_shows_the_body(ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"TOPSECRET", "text/plain")  # type: ignore[arg-type]
    opened = open_request(ring, "POST", "/x", sealed.body)
    assert "TOPSECRET" not in repr(opened) and "body_len=9" in repr(opened)


def test_memory_replay_store_semantics() -> None:
    store = MemoryReplayStore(capacity=2)
    a, b, c = (bytes([i]) * 16 for i in (1, 2, 3))
    assert store.check_and_store(a, 10, 100) is True
    assert store.check_and_store(a, 10, 109) is False  # live while now < t + ttl
    assert store.check_and_store(a, 10, 110) is True  # expired exactly at t + ttl
    assert store.check_and_store(b, 10, 110) is True
    with pytest.raises(ReplayError) as full:
        store.check_and_store(c, 10, 110)
    assert full.value.code == "replay_store_full"
    assert store.check_and_store(c, 10, 120) is True  # expired entries are purged first
    with pytest.raises(InvalidArgumentError):
        store.check_and_store(b"short", 10, 100)
    assert MemoryReplayStore().check_and_store(bytearray(16), 1, 1) is True


class DictStore:
    """A custom replay store written in Python, like a Redis-backed one."""

    def __init__(self) -> None:
        self.calls: list[tuple[bytes, int, int]] = []
        self.seen: set[bytes] = set()
        self.lock = threading.Lock()

    def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
        with self.lock:
            self.calls.append((request_id, ttl_seconds, now))
            fresh = request_id not in self.seen
            self.seen.add(request_id)
            return fresh


def test_custom_replay_store(ring: Keyring) -> None:
    store = DictStore()
    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q")  # type: ignore[arg-type]
    opened = open_request(ring, "POST", "/x", sealed.body, window=60, replay_store=store)
    assert store.calls == [(opened.request_id, 121, store.calls[0][2])]  # ttl = 2 * window + 1
    with pytest.raises(ReplayError) as replay:
        open_request(ring, "POST", "/x", sealed.body, window=60, replay_store=store)
    assert replay.value.code == "replay_detected"


def test_custom_store_is_only_called_after_authentication(ring: Keyring) -> None:
    store = DictStore()
    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q")  # type: ignore[arg-type]
    bad = bytearray(sealed.body)
    bad[-1] ^= 1
    with pytest.raises(DecryptionError):
        open_request(ring, "POST", "/x", bytes(bad), replay_store=store)
    with pytest.raises(DecryptionError):  # wrong target
        open_request(ring, "POST", "/y", sealed.body, replay_store=store)
    with pytest.raises(ReplayError):  # expired
        open_request(ring, "POST", "/x", sealed.body, now=1, replay_store=store)
    other = SecretKey.generate()
    with pytest.raises(Exception, match="unknown_key"):
        open_request(Keyring([other]), "POST", "/x", sealed.body, replay_store=store)
    assert store.calls == []


def test_custom_store_exceptions_propagate_unchanged(ring: Keyring) -> None:
    class Broken:
        def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
            raise ConnectionError("redis is down")

    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q")  # type: ignore[arg-type]
    with pytest.raises(ConnectionError, match="redis is down"):
        open_request(ring, "POST", "/x", sealed.body, replay_store=Broken())  # type: ignore[arg-type]

    class Fails:
        def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
            raise RandomnessError("no entropy")

    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q")  # type: ignore[arg-type]
    with pytest.raises(RandomnessError):
        open_request(ring, "POST", "/x", sealed.body, replay_store=Fails())  # type: ignore[arg-type]


def test_custom_store_must_return_a_bool(ring: Keyring) -> None:
    class Sloppy:
        def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> object:
            return 1

    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        open_request(ring, "POST", "/x", sealed.body, replay_store=Sloppy())  # type: ignore[arg-type]

    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q")  # type: ignore[arg-type]
    with pytest.raises(AttributeError):  # not a store at all
        open_request(ring, "POST", "/x", sealed.body, replay_store=object())  # type: ignore[arg-type]
