"""HTTP client helpers and the server primitive (Contract 00 section 8)."""

from __future__ import annotations

from . import _native
from ._native import (
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_WINDOW_SECONDS,
    MEDIA_TYPE,
    REQUEST_HEADER,
    MemoryReplayStore,
    decode_header,
    encode_header,
    is_bodyless,
    wraps_response,
)
from ._types import ReplayStore
from .errors import InvalidArgumentError, InvalidFormatError
from .keyring import Keyring
from .keys import PublicKey, handle_of

_DEFAULT_STORE = MemoryReplayStore()


class SealedRequest:
    """An encrypted request ready to send, and the means to open its response."""

    def __init__(
        self,
        headers: dict[str, str],
        body: bytes,
        method: str,
        opener: _native.ResponseOpenerHandle,
    ) -> None:
        self.headers = headers
        self.body = body
        self._method = method.upper()
        self._opener = opener

    def open_response(self, status: int, body: bytes | bytearray) -> tuple[str, bytes]:
        """Decrypts the response; returns ``(content_type, body)``. Usable once.

        Responses that are never wrapped (HEAD, 1xx, 204, 205 and 304; the core's
        ``wraps_response`` decides) must have an empty body and return ``("", b"")``.
        """
        if not wraps_response(self._method, status):
            if body:
                raise InvalidFormatError("unexpected body in an unwrapped response")
            return "", b""
        return _native.response_open(self._opener, status, body)


class OpenedRequest:
    """A decrypted request plus the means to answer it. Shows only lengths, never the body."""

    __slots__ = ("_sealer", "body", "content_type", "request_id", "timestamp")

    def __init__(
        self,
        content_type: str,
        body: bytes,
        request_id: bytes,
        timestamp: int,
        sealer: _native.ResponseSealerHandle,
    ) -> None:
        self.content_type = content_type
        self.body = body
        self.request_id = request_id
        self.timestamp = timestamp
        self._sealer = sealer

    def seal_response(self, status: int, content_type: str, body: bytes | bytearray) -> bytes:
        """Encrypts the response to this request. Can be called once."""
        return _native.response_seal(self._sealer, status, content_type, body)

    def __repr__(self) -> str:
        return f"OpenedRequest(content_type={self.content_type!r}, body_len={len(self.body)})"


def seal_request(
    public_key: PublicKey,
    method: str,
    target: str,
    body: bytes | bytearray = b"",
    content_type: str = "application/octet-stream",
    *,
    now: int | None = None,
) -> SealedRequest:
    """Encrypts a request to ``public_key``.

    ``target`` is the request target as sent (path plus ``?query``), or ``""`` when the server
    runs with ``bind_target=False``. Bodyless methods (GET, HEAD, DELETE, OPTIONS) carry the
    request in the ``PQE-Request`` header and must not have a body.
    """
    when = _native.now_unix() if now is None else now
    key = handle_of(public_key, PublicKey)
    if is_bodyless(method):
        if body:
            raise InvalidArgumentError(f"{method.upper()} requests cannot carry a body")
        q, opener = _native.seal_request(key, method, target, "", b"", when)
        return SealedRequest({REQUEST_HEADER: encode_header(q)}, b"", method, opener)
    q, opener = _native.seal_request(key, method, target, content_type, body, when)
    return SealedRequest({"Content-Type": MEDIA_TYPE}, q, method, opener)


def open_request(
    keyring: Keyring,
    method: str,
    target: str,
    body_or_header: bytes | bytearray | str,
    now: int | None = None,
    window: int = DEFAULT_WINDOW_SECONDS,
    replay_store: ReplayStore | MemoryReplayStore | None = None,
) -> OpenedRequest:
    """Server steps 1 to 5: parse, window, key lookup, decrypt, then the replay check.

    ``body_or_header`` is the request body (bytes) or the ``PQE-Request`` header value (str).
    Without ``replay_store`` a process-wide :class:`MemoryReplayStore` is used.
    """
    q = decode_header(body_or_header) if isinstance(body_or_header, str) else body_or_header
    content_type, body, request_id, timestamp, sealer = _native.open_request(
        handle_of(keyring, Keyring),
        method,
        target,
        q,
        _native.now_unix() if now is None else now,
        window,
        _DEFAULT_STORE if replay_store is None else replay_store,
    )
    return OpenedRequest(content_type, body, request_id, timestamp, sealer)


__all__ = [
    "DEFAULT_MAX_BODY_BYTES",
    "DEFAULT_WINDOW_SECONDS",
    "MEDIA_TYPE",
    "REQUEST_HEADER",
    "Keyring",
    "MemoryReplayStore",
    "OpenedRequest",
    "ReplayStore",
    "SealedRequest",
    "decode_header",
    "encode_header",
    "is_bodyless",
    "open_request",
    "seal_request",
]
