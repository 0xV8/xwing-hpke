"""Framework-neutral server logic shared by the ASGI and WSGI middleware.

Every policy decision (which paths are exempt, which requests are encrypted, which responses are
wrapped, which headers are stripped, which status a failure gets) is made by the Rust core and
reached through ``_native``; this module only arranges those answers for the two adapters.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass
from http import HTTPStatus

from . import _native
from ._native import (
    MEDIA_TYPE,
    REJECTION_BODY,
    WELL_KNOWN_PATH,
    MemoryReplayStore,
    error_http_status,
    is_bodyless,
    is_encrypted_request,
    is_exempt_path,
    is_stripped_request_header,
    public_keys_document,
    wraps_response,
)
from ._types import ReplayStore
from .errors import InvalidArgumentError, XWingHPKEError
from .http import OpenedRequest, open_request
from .keyring import Keyring

LOG = logging.getLogger("xwing_hpke")

REQUEST_HEADER = _native.REQUEST_HEADER

# Plain-text replies. The reason is only logged, never sent (Contract 00 section 8).
BAD_REQUEST = REJECTION_BODY.encode()
UNAVAILABLE = b"service unavailable"

HeaderPairs = list[tuple[str, str]]

# Lower-case header names the core says to remove (Contract 01 A10), plus the message framing the
# middleware replaces itself.
STRIPPED_REQUEST_HEADERS = frozenset(_native.STRIPPED_REQUEST_HEADERS)
STRIPPED_RESPONSE_HEADERS = frozenset(_native.STRIPPED_RESPONSE_HEADERS)
SENDFILE_HEADERS = frozenset(_native.SENDFILE_HEADERS)
REQUEST_HEADERS_REPLACED = frozenset({"content-type", "content-length", "transfer-encoding"})
DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_FRAMING_HEADERS = REQUEST_HEADERS_REPLACED  # PQE-Request is in the core list


def drops_request_header(name: str) -> bool:
    """Whether a request header must not reach the application of an encrypted request.

    The core decides for its A10 list (case-insensitive, ``_`` equal to ``-``: CGI-style servers
    and bridges conflate them); the framing headers are replaced by the middleware itself.
    """
    return name.lower().replace("_", "-") in _FRAMING_HEADERS or is_stripped_request_header(name)


def asks_for_upgrade(upgrade: str | None, connection: str | None) -> bool:
    """Whether the request asks to switch protocols (``Upgrade`` header or ``Connection: upgrade``)."""
    tokens = (t.strip().lower() for t in (connection or "").split(","))
    return bool(upgrade) or "upgrade" in tokens


_DROPPED_RESPONSE_HEADERS = STRIPPED_RESPONSE_HEADERS | {"cache-control"}

# What `Options.classify` decides for a request.
PASS, KEYS, BODY, HEADER = "pass", "keys", "body", "header"

_U64_MAX = 2**64 - 1


class Rejection(Exception):  # noqa: N818 - a control-flow signal, not an error type
    """A request the middleware answers itself with a plain-text status."""

    def __init__(self, status: int, headers: HeaderPairs | None = None) -> None:
        super().__init__(status)
        self.status = status
        self.body = reply_body(status)
        self.headers = headers or []


def reply_body(status: int) -> bytes:
    """The body of a reply the middleware generates (Contract 02): 503 is ``service unavailable``,
    every other status carries ``REJECTION_BODY``, so no reply says why it was refused."""
    return UNAVAILABLE if status == 503 else BAD_REQUEST


def reject(status: int, reason: str, headers: HeaderPairs | None = None) -> Rejection:
    """Logs ``reason`` (it is never sent) and builds the rejection."""
    LOG.warning("xwing-hpke rejected a request (%d): %s", status, reason)
    return Rejection(status, headers)


@dataclass(frozen=True)
class Reply:
    """A complete response the adapter sends: status, headers (``str`` pairs) and body."""

    status: int
    headers: HeaderPairs
    body: bytes


def plain_reply(status: int, body: bytes, extra: HeaderPairs | None = None) -> Reply:
    """A plain-text reply that no cache may keep."""
    headers = [
        ("content-type", "text/plain; charset=utf-8"),
        ("content-length", str(len(body))),
        ("cache-control", "no-store"),
        *(extra or []),
    ]
    return Reply(status, headers, body)


def status_line(status: int) -> str:
    """``"200 OK"``-style WSGI status text."""
    try:
        return f"{status} {HTTPStatus(status).phrase}"
    except ValueError:
        return f"{status} Unknown"


class _Unsealable(Exception):  # noqa: N818 - internal: a response that must not be sent as it is
    """The reason (the first argument) is logged; nothing about the response is."""


class _StoreFailure(Exception):  # noqa: N818 - marks a replay store failure, not an error type
    """Raised by `_GuardedStore` for anything a custom replay store raised."""


class _GuardedStore:
    """Wraps a custom replay store so every failure of it is recognisable as the store's.

    Without this a store raising an `XWingHPKEError` would be mapped by that error's code (400),
    but Contract 02 says every store exception (except ``rng_failure``) is a 503.
    """

    def __init__(self, store: ReplayStore) -> None:
        self._store = store

    def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
        try:
            return self._store.check_and_store(request_id, ttl_seconds, now)
        except Exception as error:
            if isinstance(error, XWingHPKEError) and error.code == "rng_failure":
                raise
            raise _StoreFailure(type(error).__name__) from error


def _integer(value: object, name: str, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= _U64_MAX:
        raise InvalidArgumentError(f"{name} must be an integer from {minimum} to 2**64 - 1")
    return value


def _flag(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise InvalidArgumentError(f"{name} must be a bool")
    return value


class Options:
    """Validated middleware options (Contract 02 section A). A bad option raises at construction."""

    def __init__(
        self,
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
        if not isinstance(keyring, Keyring):
            raise InvalidArgumentError("keyring must be an xwing_hpke.Keyring")
        if isinstance(exempt_paths, str | bytes):
            raise InvalidArgumentError("exempt_paths must be a list of path prefixes")
        paths = list(exempt_paths)
        if not all(isinstance(p, str) and p.startswith("/") for p in paths):
            raise InvalidArgumentError("exempt_paths entries must be strings starting with '/'")
        if any("//" in p or "#" in p or "?" in p for p in paths):
            # Under Contract 01 A9 such an entry can never match, so it would silently do nothing.
            raise InvalidArgumentError("exempt_paths entries must not contain '//', '#' or '?'")
        if replay_store is not None and not (
            isinstance(replay_store, MemoryReplayStore)
            or callable(getattr(replay_store, "check_and_store", None))
        ):
            raise InvalidArgumentError("replay_store must be a MemoryReplayStore or have check_and_store()")
        self.keyring = keyring
        self.require_encryption = _flag(require_encryption, "require_encryption")
        self.exempt_paths = paths
        self.window_seconds = _integer(window_seconds, "window_seconds", 0)
        self.replay_store = MemoryReplayStore() if replay_store is None else replay_store
        self.bind_target = _flag(bind_target, "bind_target")
        self.max_body_bytes = _integer(max_body_bytes, "max_body_bytes", 1)
        self.serve_public_keys = _flag(serve_public_keys, "serve_public_keys")
        self.max_response_bytes = _integer(max_response_bytes, "max_response_bytes", 1)
        self._store: ReplayStore | MemoryReplayStore = (
            self.replay_store
            if isinstance(self.replay_store, MemoryReplayStore)
            else _GuardedStore(self.replay_store)
        )

    def is_exempt(self, raw_path: str) -> bool:
        """Whether the raw (not percent-decoded) path may be served unencrypted."""
        return is_exempt_path(raw_path, self.exempt_paths)

    def classify(self, method: str, raw_path: str, content_type: str | None, pqe_header: str | None) -> str:
        """Decides how to treat a request: PASS, KEYS, BODY or HEADER, or raises Rejection.

        Exemption only allows plaintext: an encrypted request is opened even on an exempt path.
        """
        if self.serve_public_keys and raw_path == WELL_KNOWN_PATH:
            if method.upper() in ("GET", "HEAD"):
                return KEYS
            raise reject(405, "public_keys_method", [("allow", "GET, HEAD")])
        if is_encrypted_request(method, content_type, pqe_header):
            return HEADER if is_bodyless(method) else BODY
        if self.require_encryption and not self.is_exempt(raw_path):
            raise reject(400, "plaintext_request")
        return PASS

    def check_size(self, length: int, what: str) -> None:
        if length > self.max_body_bytes:
            raise reject(413, f"{what} exceeds max_body_bytes")

    def refuse_upgrade(self, upgrade: str | None, connection: str | None) -> None:
        """Protocol upgrades give the application a raw channel, so an encrypted request may not ask."""
        if asks_for_upgrade(upgrade, connection):
            raise reject(500, "protocol_upgrade_requested")

    def response_too_large(self, size: int) -> bool:
        """Whether a buffered response body is over ``max_response_bytes`` (it is then not sealed)."""
        return size > self.max_response_bytes

    def keys_reply(self, method: str) -> Reply:
        """The well-known public-keys document (no body for HEAD)."""
        document = public_keys_document(self.keyring._h).encode()
        headers = [("content-type", "application/json"), ("content-length", str(len(document)))]
        return Reply(200, headers, b"" if method.upper() == "HEAD" else document)

    def open(self, method: str, target: str, wrapped: bytes | str) -> OpenedRequest:
        """Server steps 1 to 5; a failure becomes a Rejection (400, 503 or 500)."""
        try:
            return open_request(
                self.keyring,
                method,
                target if self.bind_target else "",
                wrapped,
                window=self.window_seconds,
                replay_store=self._store,
            )
        except XWingHPKEError as error:
            status = error_http_status(error.code)
            if status == 503:
                raise reject(503, error.code) from None
            if status == 500:
                raise reject(500, error.code) from None
            raise reject(400, error.code) from None
        except Exception as error:  # a replay store failed: fail closed, never "not a replay"
            name = type(error.__cause__ or error).__name__
            raise reject(503, f"replay_store_error:{name}") from None

    def respond(
        self, opened: OpenedRequest, method: str, status: int, headers: HeaderPairs, body: bytes
    ) -> Reply:
        """The response to an encrypted request, from the application's response.

        Every response to an encrypted request loses the headers that describe the plaintext and
        gets ``Cache-Control: no-store``; ``wraps_response`` decides whether the body is sealed. A
        response that cannot be sealed safely becomes a plaintext 500 (never the app's plaintext).
        """
        try:
            return self._respond(opened, method, status, headers, body)
        except Exception as error:
            if isinstance(error, _Unsealable):
                return self.respond_failed(str(error))
            return self.respond_failed(
                error.code if isinstance(error, XWingHPKEError) else type(error).__name__
            )

    def respond_failed(self, reason: str) -> Reply:
        """The plaintext 500 for a response that could not be sealed; only ``reason`` is logged."""
        LOG.warning("xwing-hpke could not seal a response: %s", reason)
        return plain_reply(500, BAD_REQUEST)

    def _respond(
        self, opened: OpenedRequest, method: str, status: int, headers: HeaderPairs, body: bytes
    ) -> Reply:
        names = {name.lower() for name, _ in headers}
        if names & SENDFILE_HEADERS:
            raise _Unsealable("sendfile_header")
        if status == 101:
            raise _Unsealable("protocol_upgrade")
        kept = [(k, v) for k, v in headers if k.lower() not in _DROPPED_RESPONSE_HEADERS]
        if not wraps_response(method, status):
            return Reply(status, [*kept, ("cache-control", "no-store")], b"")
        if any(
            k.lower() == "content-encoding" and v.strip().lower() not in ("", "identity") for k, v in headers
        ):
            raise _Unsealable("content_encoding")
        content_type = next((v for k, v in headers if k.lower() == "content-type"), "")
        sealed = opened.seal_response(status, content_type, body)
        kept = [(k, v) for k, v in kept if k.lower() != "content-type"]
        kept += [
            ("content-type", MEDIA_TYPE),
            ("content-length", str(len(sealed))),
            ("cache-control", "no-store"),
        ]
        return Reply(status, kept, sealed)
