"""``Keyring``: a set of keys with primary-key rotation semantics (Contract 00 section 11)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from . import _json, _native
from ._types import Aad
from .keys import DataKey, PublicKey, SecretKey, handle_of

KeyLike = SecretKey | PublicKey | DataKey | str


def _native_item(item: KeyLike) -> object:
    """A key object's native handle; key text passes through for the native side to parse."""
    return item._h if isinstance(item, SecretKey | PublicKey | DataKey) else item


class Keyring:
    """Keys for encrypting and decrypting. Safe to share across threads.

    The first public (or secret) key is the primary public key and the first data key is the
    primary data key; later keys only decrypt, which is how rotation works.
    """

    __slots__ = ("_h",)
    _h: _native.KeyringHandle

    def __init__(self, keys: Iterable[KeyLike] | str | None = None) -> None:
        """``keys``: key objects and/or ``pqe1sk:``/``pqe1pk:``/``pqe1wk:`` tokens, in order."""
        items = keys if keys is None or isinstance(keys, str) else [_native_item(k) for k in keys]
        self._h = _native.keyring_new(items)

    @classmethod
    def _wrap(cls, handle: _native.KeyringHandle) -> Keyring:
        ring = object.__new__(cls)
        ring._h = handle
        return ring

    @classmethod
    def from_text(cls, text: str) -> Keyring:
        """Parses tokens separated by commas or whitespace; ``pqe1wk:`` tokens come last."""
        return cls._wrap(_native.keyring_from_text(text))

    @classmethod
    def from_env(cls, var: str = "XWING_HPKE_KEYS") -> Keyring:
        return cls._wrap(_native.keyring_from_env(var))

    def add_secret_key(self, key: SecretKey) -> None:
        _native.keyring_add_secret_key(self._h, handle_of(key, SecretKey))

    def add_public_key(self, key: PublicKey) -> None:
        _native.keyring_add_public_key(self._h, handle_of(key, PublicKey))

    def add_data_key(self, key: DataKey) -> None:
        _native.keyring_add_data_key(self._h, handle_of(key, DataKey))

    def add_wrapped_data_key(self, wrapped: bytes | bytearray) -> None:
        """Adds a wrapped data key (a ``W`` object); its secret key must already be in the ring."""
        _native.keyring_add_wrapped_data_key(self._h, wrapped)

    def add_text(self, text: str) -> None:
        """Adds key tokens in text form."""
        _native.keyring_add_text(self._h, text)

    @property
    def primary_public_key(self) -> PublicKey | None:
        handle = _native.keyring_primary_public_key(self._h)
        return None if handle is None else PublicKey._wrap(handle)

    @property
    def public_keys(self) -> list[PublicKey]:
        return [PublicKey._wrap(h) for h in _native.keyring_public_keys(self._h)]

    def encrypt(self, plaintext: bytes | bytearray, aad: Aad = None, context: Aad = None) -> bytes:
        """Encrypts with the primary data key if there is one, else to the primary public key."""
        return _native.keyring_encrypt(self._h, plaintext, aad, context)

    def decrypt(self, message: bytes | bytearray, aad: Aad = None, context: Aad = None) -> bytes:
        return _native.keyring_decrypt(self._h, message, aad, context)

    def encrypt_text(self, plaintext: bytes | bytearray, aad: Aad = None, context: Aad = None) -> str:
        """Like :meth:`encrypt`, as ``pqe1f:`` or ``pqe1m:`` text."""
        return _native.keyring_encrypt_text(self._h, plaintext, aad, context)

    def decrypt_text(self, text: str, aad: Aad = None, context: Aad = None) -> bytes:
        return _native.keyring_decrypt_text(self._h, text, aad, context)

    def seal(self, plaintext: bytes | bytearray, aad: Aad = None, context: Aad = None) -> bytes:
        """Always encrypts to the primary public key (kind ``M``)."""
        return _native.keyring_seal(self._h, plaintext, aad, context)

    def open(self, message: bytes | bytearray, aad: Aad = None, context: Aad = None) -> bytes:
        """Decrypts a kind ``M`` object only."""
        return _native.keyring_open(self._h, message, aad, context)

    def encrypt_json(self, value: Any, aad: Aad = None, context: Aad = None) -> str:
        """Compact UTF-8 JSON (no NaN, nesting at most 512), then :meth:`encrypt_text`."""
        return self.encrypt_text(_json.dumps(value), aad, context)

    def decrypt_json(self, message: str | bytes | bytearray, aad: Aad = None, context: Aad = None) -> Any:
        """Decrypts bytes or ``pqe1…`` text and parses the plaintext (nesting at most 512)."""
        plain = (
            self.decrypt_text(message, aad, context)
            if isinstance(message, str)
            else self.decrypt(message, aad, context)
        )
        return _json.loads(plain)

    def __repr__(self) -> str:
        ids = ", ".join(key.id for key in self.public_keys)
        return f"Keyring(public_key_ids=[{ids}])"
