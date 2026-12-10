"""xwing-hpke: post-quantum hybrid encryption (X-Wing = X25519 + ML-KEM-768 inside HPKE).

Source-available; see the LICENSE file shipped with the package.
"""

from __future__ import annotations

from typing import NamedTuple

from . import _native
from ._native import MemoryReplayStore, encode_aad
from .errors import (
    DecryptionError,
    InvalidArgumentError,
    InvalidFormatError,
    InvalidKeyError,
    RandomnessError,
    ReplayError,
    UnknownKeyError,
    XWingHPKEError,
)
from .keyring import Keyring
from .keys import DataKey, PublicKey, SecretKey

__version__: str = _native.__version__


class Inspection(NamedTuple):
    """Non-secret description of an object (see :func:`inspect`)."""

    kind: str
    version: int
    suite: int
    key_id: str | None
    length: int


def inspect(data: bytes | bytearray | str) -> Inspection:
    """Describes bytes or armored text: kind, version, suite, key id and length. No secrets."""
    return Inspection(**_native.inspect(data))


__all__ = [
    "DataKey",
    "DecryptionError",
    "Inspection",
    "InvalidArgumentError",
    "InvalidFormatError",
    "InvalidKeyError",
    "Keyring",
    "MemoryReplayStore",
    "PublicKey",
    "RandomnessError",
    "ReplayError",
    "SecretKey",
    "UnknownKeyError",
    "XWingHPKEError",
    "__version__",
    "encode_aad",
    "inspect",
]
