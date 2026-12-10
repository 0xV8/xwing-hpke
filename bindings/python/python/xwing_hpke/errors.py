"""Exception hierarchy. Every exception carries ``.code``, a Contract 00 section 12 string."""

from __future__ import annotations


class XWingHPKEError(Exception):
    """Base class of every xwing-hpke error."""

    default_code = "unknown"

    def __init__(self, message: str | None = None, code: str | None = None) -> None:
        self.code: str = code or self.default_code
        super().__init__(message or self.code)


class InvalidFormatError(XWingHPKEError):
    """Malformed input: codes ``invalid_format``, ``unsupported_version``, ``unsupported_suite``."""

    default_code = "invalid_format"


class InvalidKeyError(XWingHPKEError):
    """Key bytes fail validation."""

    default_code = "invalid_key"


class UnknownKeyError(XWingHPKEError):
    """The key id is not in the keyring."""

    default_code = "unknown_key"


class DecryptionError(XWingHPKEError):
    """Authentication or decryption failed (deliberately undifferentiated)."""

    default_code = "decryption_failed"


class ReplayError(XWingHPKEError):
    """HTTP freshness failure: ``request_expired``, ``replay_detected``, ``replay_store_full``."""

    default_code = "replay_detected"


class InvalidArgumentError(XWingHPKEError, ValueError):
    """Bad caller input."""

    default_code = "invalid_argument"


class RandomnessError(XWingHPKEError):
    """The operating system random number generator failed."""

    default_code = "rng_failure"


_BY_CODE: dict[str, type[XWingHPKEError]] = {
    "invalid_format": InvalidFormatError,
    "unsupported_version": InvalidFormatError,
    "unsupported_suite": InvalidFormatError,
    "invalid_key": InvalidKeyError,
    "unknown_key": UnknownKeyError,
    "decryption_failed": DecryptionError,
    "request_expired": ReplayError,
    "replay_detected": ReplayError,
    "replay_store_full": ReplayError,
    "invalid_argument": InvalidArgumentError,
    "rng_failure": RandomnessError,
}


def error_from_code(code: str, message: str) -> XWingHPKEError:
    """Builds the exception for a core error code (called by the native extension)."""
    return _BY_CODE.get(code, XWingHPKEError)(message, code)


__all__ = [
    "DecryptionError",
    "InvalidArgumentError",
    "InvalidFormatError",
    "InvalidKeyError",
    "RandomnessError",
    "ReplayError",
    "UnknownKeyError",
    "XWingHPKEError",
    "error_from_code",
]
