"""Contract 02 acceptance check 3: one test per error code (class and ``.code``)."""

from __future__ import annotations

import pytest
from xwing_hpke import (
    DataKey,
    DecryptionError,
    InvalidArgumentError,
    InvalidFormatError,
    InvalidKeyError,
    Keyring,
    MemoryReplayStore,
    PublicKey,
    RandomnessError,
    ReplayError,
    SecretKey,
    UnknownKeyError,
    XWingHPKEError,
    errors,
)
from xwing_hpke.http import open_request, seal_request

CLASS_FOR_CODE: dict[str, type[XWingHPKEError]] = {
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

# A public key whose coefficient is not reduced (test-vectors/v1.json, keyring_public_key_*).
UNREDUCED_PK_PREFIX = "pqe1pk:UFFFUAEB_18JigoOZBFGYUtpYLpg2GA9Y"


def raised(code: str, cls: type[XWingHPKEError], error: XWingHPKEError) -> None:
    assert error.code == code
    assert type(error) is cls
    assert isinstance(error, XWingHPKEError)


def test_invalid_format(ring: Keyring) -> None:
    with pytest.raises(InvalidFormatError) as e:
        ring.decrypt(b"not an object")
    raised("invalid_format", InvalidFormatError, e.value)


def test_unsupported_version(ring: Keyring) -> None:
    msg = bytearray(ring.encrypt(b"x"))
    msg[4] = 2
    with pytest.raises(InvalidFormatError) as e:
        ring.decrypt(bytes(msg))
    raised("unsupported_version", InvalidFormatError, e.value)


def test_unsupported_suite(ring: Keyring) -> None:
    msg = bytearray(ring.encrypt(b"x"))
    msg[5] = 9
    with pytest.raises(InvalidFormatError) as e:
        ring.decrypt(bytes(msg))
    raised("unsupported_suite", InvalidFormatError, e.value)


def test_invalid_key(vectors: dict[str, object]) -> None:
    token = next(
        v["keyring_text"] for v in vectors["vectors"] if v["name"].startswith("keyring_public_key_coef")
    )  # type: ignore[index, attr-defined]
    with pytest.raises(InvalidKeyError) as e:
        PublicKey.from_text(token)
    raised("invalid_key", InvalidKeyError, e.value)


def test_unknown_key(ring: Keyring) -> None:
    msg = Keyring([SecretKey.generate()]).encrypt(b"x")
    with pytest.raises(UnknownKeyError) as e:
        ring.decrypt(msg)
    raised("unknown_key", UnknownKeyError, e.value)


def test_decryption_failed(ring: Keyring) -> None:
    msg = ring.encrypt(b"x", aad=b"a")
    with pytest.raises(DecryptionError) as e:
        ring.decrypt(msg, aad=b"b")
    raised("decryption_failed", DecryptionError, e.value)


def test_request_expired(ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/", b"x", now=1)
    with pytest.raises(ReplayError) as e:
        open_request(ring, "POST", "/", sealed.body, now=1000, replay_store=MemoryReplayStore())
    raised("request_expired", ReplayError, e.value)


def test_replay_detected(ring: Keyring) -> None:
    sealed = seal_request(ring.primary_public_key, "POST", "/", b"x")
    store = MemoryReplayStore()
    open_request(ring, "POST", "/", sealed.body, replay_store=store)
    with pytest.raises(ReplayError) as e:
        open_request(ring, "POST", "/", sealed.body, replay_store=store)
    raised("replay_detected", ReplayError, e.value)


def test_replay_store_full(ring: Keyring) -> None:
    store = MemoryReplayStore(capacity=1)
    for index in range(2):
        sealed = seal_request(ring.primary_public_key, "POST", "/", b"x")
        if index == 0:
            open_request(ring, "POST", "/", sealed.body, replay_store=store)
        else:
            with pytest.raises(ReplayError) as e:
                open_request(ring, "POST", "/", sealed.body, replay_store=store)
            raised("replay_store_full", ReplayError, e.value)


def test_invalid_argument() -> None:
    with pytest.raises(InvalidArgumentError) as e:
        Keyring().encrypt(b"x")
    raised("invalid_argument", InvalidArgumentError, e.value)
    assert isinstance(e.value, ValueError)  # the Python convention for bad arguments


def test_rng_failure_class() -> None:
    # The OS RNG cannot be made to fail in a test; this proves the code maps to its class.
    error = errors.error_from_code(
        "rng_failure", "rng_failure: operating system random number generator failed"
    )
    raised("rng_failure", RandomnessError, error)  # type: ignore[arg-type]


def test_unknown_code_falls_back_to_the_base_class() -> None:
    error = errors.error_from_code("something_new", "x")
    assert type(error) is XWingHPKEError and error.code == "something_new"


def test_exception_defaults() -> None:
    assert XWingHPKEError().code == "unknown"
    assert str(UnknownKeyError()) == "unknown_key"
    custom = DecryptionError("boom", "decryption_failed")
    assert (str(custom), custom.code) == ("boom", "decryption_failed")


def test_every_code_has_exactly_one_class() -> None:
    assert errors._BY_CODE == CLASS_FOR_CODE  # the package's own table, not this test's copy
    assert len(errors._BY_CODE) == 11
    assert all(issubclass(cls, XWingHPKEError) for cls in errors._BY_CODE.values())


def test_http_status_per_code_comes_from_the_core() -> None:
    from xwing_hpke._native import error_http_status

    assert error_http_status("replay_store_full") == 503 and error_http_status("rng_failure") == 500
    assert {
        code: error_http_status(code)
        for code in CLASS_FOR_CODE
        if code not in {"replay_store_full", "rng_failure"}
    } == {code: 400 for code in CLASS_FOR_CODE if code not in {"replay_store_full", "rng_failure"}}
    assert error_http_status("not_a_code") == 500  # an unknown code is a server fault


def test_messages_never_reveal_secrets(secret_key: SecretKey) -> None:
    secret_text = secret_key.to_text()
    with pytest.raises(XWingHPKEError) as e:
        DataKey.unwrap(b"junk", secret_key)
    assert secret_text not in str(e.value) and secret_text not in repr(e.value)
