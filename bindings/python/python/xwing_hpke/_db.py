"""Shared database-adapter logic (Contract 02, database adapters)."""

from __future__ import annotations

import os
from collections.abc import Callable, Sequence
from typing import Any

from . import _json
from .errors import InvalidArgumentError, InvalidFormatError, XWingHPKEError
from .keyring import Keyring

DB_CONTEXT = "xwing-hpke:db"

AadPart = str | bytes | int
KeyringSource = Keyring | Callable[[], Keyring] | None

_env_cache: tuple[str, Keyring] | None = None


def db_aad(table: str, column: str, extra: Sequence[AadPart] = ()) -> list[AadPart]:
    """The aad parts ``[table, column, *extra]``."""
    return [table, column, *extra]


def resolve_keyring(source: KeyringSource) -> Keyring:
    """A Keyring, a callable returning one, or (``None``) the ``XWING_HPKE_KEYS`` variable."""
    if source is None:
        return _env_keyring()
    try:
        keyring = source if isinstance(source, Keyring) else source()
    except XWingHPKEError:
        raise
    except Exception as error:  # only the class is reported: the message could carry anything
        raise InvalidArgumentError(f"the keyring callable raised {type(error).__name__}") from error
    if not isinstance(keyring, Keyring):
        raise InvalidArgumentError("the keyring source must provide an xwing_hpke.Keyring")
    return keyring


def _env_keyring() -> Keyring:
    """``Keyring.from_env()``, parsed again only when the variable's text changes."""
    global _env_cache
    text = os.environ.get("XWING_HPKE_KEYS", "")
    if _env_cache is None or _env_cache[0] != text:
        _env_cache = (text, Keyring.from_env())
    return _env_cache[1]


def _utf8(plain: bytes) -> str:
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        pass  # raised below, outside the handler: the error holds the whole plaintext
    raise InvalidFormatError("stored value is not UTF-8 text")


def _require(value: object, kind: type | tuple[type, ...], name: str) -> None:
    if not isinstance(value, kind):
        raise InvalidArgumentError(f"expected {name}, got {type(value).__name__}")


def encrypt_text(keyring: Keyring, value: str, aad: Sequence[AadPart]) -> str:
    _require(value, str, "str")
    try:
        plain = value.encode("utf-8")
    except UnicodeEncodeError:
        pass  # raised below, outside the handler: the error holds the whole document
    else:
        return keyring.encrypt_text(plain, list(aad), DB_CONTEXT)
    raise InvalidArgumentError("text is not encodable as UTF-8")


def decrypt_text(keyring: Keyring, token: str, aad: Sequence[AadPart]) -> str:
    return _utf8(keyring.decrypt_text(token, list(aad), DB_CONTEXT))


def encrypt_bytes(keyring: Keyring, value: bytes | bytearray | memoryview, aad: Sequence[AadPart]) -> bytes:
    _require(value, (bytes, bytearray, memoryview), "bytes")
    return keyring.encrypt(bytes(value), list(aad), DB_CONTEXT)


def decrypt_bytes(
    keyring: Keyring, blob: bytes | bytearray | memoryview | str, aad: Sequence[AadPart]
) -> bytes:
    if isinstance(blob, str):  # a text value in a binary column (SQLite allows it)
        raise InvalidFormatError("stored value is not binary")
    return keyring.decrypt(bytes(blob), list(aad), DB_CONTEXT)


def encrypt_json(keyring: Keyring, value: Any, aad: Sequence[AadPart]) -> str:
    """Serializes ``value`` as JSON (the shared profile), then stores it as encrypted text."""
    return keyring.encrypt_text(_json.dumps(value), list(aad), DB_CONTEXT)


def decrypt_json(keyring: Keyring, token: str, aad: Sequence[AadPart]) -> Any:
    return _json.loads(keyring.decrypt_text(token, list(aad), DB_CONTEXT))
