"""Key types: thin Python classes over the native key handles."""

from __future__ import annotations

from typing import Any, TypeVar

from . import _native
from ._types import Aad

_T = TypeVar("_T")


def handle_of(obj: object, kind: type[_T]) -> Any:
    """The native handle of a key object, or a TypeError for anything else."""
    if not isinstance(obj, kind):
        raise TypeError(f"expected {kind.__name__}, got {type(obj).__name__}")
    return obj._h  # type: ignore[attr-defined]


class PublicKey:
    """A public key: encrypts, cannot decrypt."""

    __slots__ = ("_h",)
    _h: _native.PublicKeyHandle

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise TypeError("use PublicKey.from_text() or PublicKey.from_bytes()")

    @classmethod
    def _wrap(cls, handle: _native.PublicKeyHandle) -> PublicKey:
        key = object.__new__(cls)
        key._h = handle
        return key

    @classmethod
    def from_text(cls, text: str) -> PublicKey:
        return cls._wrap(_native.public_key_from_text(text))

    @classmethod
    def from_bytes(cls, data: bytes | bytearray) -> PublicKey:
        return cls._wrap(_native.public_key_from_bytes(data))

    def to_text(self) -> str:
        return _native.public_key_to_text(self._h)

    def to_bytes(self) -> bytes:
        return _native.public_key_to_bytes(self._h)

    @property
    def id(self) -> str:
        """The 32-hex-digit key id."""
        return _native.public_key_id(self._h)

    def seal(self, plaintext: bytes | bytearray, aad: Aad = None, context: Aad = None) -> bytes:
        """Encrypts to this key (kind ``M``)."""
        return _native.public_key_seal(self._h, plaintext, aad, context)

    def seal_text(self, plaintext: bytes | bytearray, aad: Aad = None, context: Aad = None) -> str:
        """Encrypts to this key (kind ``M``) and returns the ``pqe1m:`` armored text."""
        return _native.public_key_seal_text(self._h, plaintext, aad, context)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, PublicKey) and self.id == other.id

    def __hash__(self) -> int:
        return hash(self.id)

    def __repr__(self) -> str:
        return f"PublicKey(id={self.id})"


class SecretKey:
    """A secret key. Printing or inspecting it shows only its id."""

    __slots__ = ("_h",)
    _h: _native.SecretKeyHandle

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise TypeError("use SecretKey.generate(), SecretKey.from_text() or SecretKey.from_bytes()")

    @classmethod
    def _wrap(cls, handle: _native.SecretKeyHandle) -> SecretKey:
        key = object.__new__(cls)
        key._h = handle
        return key

    @classmethod
    def generate(cls) -> SecretKey:
        return cls._wrap(_native.secret_key_generate())

    @classmethod
    def from_text(cls, text: str) -> SecretKey:
        return cls._wrap(_native.secret_key_from_text(text))

    @classmethod
    def from_bytes(cls, data: bytes | bytearray) -> SecretKey:
        return cls._wrap(_native.secret_key_from_bytes(data))

    def to_text(self) -> str:
        return _native.secret_key_to_text(self._h)

    def to_bytes(self) -> bytes:
        return _native.secret_key_to_bytes(self._h)

    @property
    def public_key(self) -> PublicKey:
        return PublicKey._wrap(_native.secret_key_public(self._h))

    @property
    def id(self) -> str:
        """The 32-hex-digit key id (the same as its public key's)."""
        return _native.secret_key_id(self._h)

    def open(self, message: bytes | bytearray, aad: Aad = None, context: Aad = None) -> bytes:
        """Decrypts a kind ``M`` object sealed to this key's public key."""
        return _native.secret_key_open(self._h, message, aad, context)

    def open_text(self, text: str, aad: Aad = None, context: Aad = None) -> bytes:
        """Decrypts the ``pqe1m:`` armored text sealed to this key's public key."""
        return _native.secret_key_open_text(self._h, text, aad, context)

    def __repr__(self) -> str:
        return f"SecretKey(id={self.id})"


class DataKey:
    """A symmetric data key for field encryption. Printing shows only its id."""

    __slots__ = ("_h",)
    _h: _native.DataKeyHandle

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise TypeError("use DataKey.generate() or DataKey.unwrap()")

    @classmethod
    def _wrap(cls, handle: _native.DataKeyHandle) -> DataKey:
        key = object.__new__(cls)
        key._h = handle
        return key

    @classmethod
    def generate(cls) -> DataKey:
        return cls._wrap(_native.data_key_generate())

    @property
    def id(self) -> str:
        return _native.data_key_id(self._h)

    def wrap(self, public_key: PublicKey) -> bytes:
        """The data key encrypted to ``public_key`` (a ``W`` object)."""
        return _native.data_key_wrap(self._h, handle_of(public_key, PublicKey))

    def wrap_text(self, public_key: PublicKey) -> str:
        """Like :meth:`wrap`, as ``pqe1wk:`` text."""
        return _native.data_key_wrap_text(self._h, handle_of(public_key, PublicKey))

    @classmethod
    def unwrap(cls, wrapped: bytes | bytearray | str, secret_key: SecretKey) -> DataKey:
        """Recovers a wrapped data key (bytes or ``pqe1wk:`` text) with its secret key."""
        return cls._wrap(_native.data_key_unwrap(wrapped, handle_of(secret_key, SecretKey)))

    def encrypt(self, plaintext: bytes | bytearray, aad: Aad = None, context: Aad = None) -> bytes:
        return _native.data_key_encrypt(self._h, plaintext, aad, context)

    def decrypt(self, message: bytes | bytearray, aad: Aad = None, context: Aad = None) -> bytes:
        return _native.data_key_decrypt(self._h, message, aad, context)

    def __repr__(self) -> str:
        return f"DataKey(id={self.id})"
