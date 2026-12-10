"""Keyring text loading goes through the core (A2): order, atomicity and `open` (A1)."""

from __future__ import annotations

import pytest
from xwing_hpke import (
    DataKey,
    DecryptionError,
    InvalidArgumentError,
    InvalidFormatError,
    Keyring,
    SecretKey,
    UnknownKeyError,
    encode_aad,
)

from .test_vectors import LOADERS


def wrapped_before_its_key(secret: SecretKey) -> str:
    """A ``pqe1wk:`` token ahead of the ``pqe1sk:`` token that unwraps it (Contract 00 section 11)."""
    return f"{DataKey.generate().wrap_text(secret.public_key)} {secret.to_text()}"


@pytest.mark.parametrize("load", LOADERS, ids=["from_text", "constructor", "add_text", "list_of_text"])
def test_wrapped_keys_are_processed_after_every_secret_key(load) -> None:  # type: ignore[no-untyped-def]
    secret = SecretKey.generate()
    ring = load(wrapped_before_its_key(secret))
    assert [k.id for k in ring.public_keys] == [secret.id]
    token = ring.encrypt(b"x")  # the data key (kind F) is the primary
    assert ring.decrypt(token) == b"x"


def test_a_failed_add_text_leaves_the_keyring_unchanged() -> None:
    first = SecretKey.generate()
    ring = Keyring([first])
    for bad in (
        f"{SecretKey.generate().to_text()} pqe1sk:garbage",
        f"{SecretKey.generate().to_text()} nonsense",
    ):
        with pytest.raises((InvalidFormatError, InvalidArgumentError)):
            ring.add_text(bad)
        assert [k.id for k in ring.public_keys] == [first.id]
    duplicate = f"{SecretKey.generate().to_text()} {first.to_text()}"
    with pytest.raises(InvalidArgumentError):
        ring.add_text(duplicate)
    assert [k.id for k in ring.public_keys] == [first.id]
    stranger = DataKey.generate().wrap_text(SecretKey.generate().public_key)
    with pytest.raises(UnknownKeyError):
        ring.add_text(f"{SecretKey.generate().to_text()} {stranger}")
    assert len(ring.public_keys) == 1


def test_a_wrapped_token_among_key_objects_is_processed_after_them() -> None:
    secret, other = SecretKey.generate(), SecretKey.generate()
    wrapped = DataKey.generate().wrap_text(secret.public_key)
    ring = Keyring([wrapped, secret, other.public_key.to_text()])  # a wk token before its key object
    assert [k.id for k in ring.public_keys] == [secret.id, other.public_key.id]
    both_texts = Keyring([wrapped, secret.to_text()])  # all text items are one add_text call
    assert [k.id for k in both_texts.public_keys] == [secret.id]
    with pytest.raises(UnknownKeyError):
        Keyring([DataKey.generate().wrap_text(SecretKey.generate().public_key)])


def test_open_decrypts_kind_m_only_and_picks_the_right_secret_key() -> None:
    first, second = SecretKey.generate(), SecretKey.generate()
    ring = Keyring([first, second])
    for key in (first, second):
        sealed = key.public_key.seal(b"m", b"a", b"c")
        assert ring.open(sealed, b"a", b"c") == b"m"
    with pytest.raises(UnknownKeyError):
        Keyring([first]).open(second.public_key.seal(b"m"))
    with pytest.raises(UnknownKeyError):  # the public half alone cannot open
        Keyring([first.public_key]).open(first.public_key.seal(b"m"))
    with_data_key = Keyring([first, DataKey.generate()])
    with pytest.raises(InvalidFormatError):  # an F object is not an M object
        with_data_key.open(with_data_key.encrypt(b"x"))
    with pytest.raises(InvalidFormatError):
        ring.open(b"not an object")


class Color(int):
    """An int subclass whose ``str`` is not its decimal value."""

    def __str__(self) -> str:
        return "Color.RED"


def test_int_subclasses_in_an_aad_list_encode_as_plain_decimal() -> None:
    import enum

    class Number(enum.IntEnum):
        ONE = 1

    class Flag(int, enum.Enum):
        RED = 7

    assert encode_aad([Number.ONE]) == encode_aad([1])
    assert encode_aad([Flag.RED]) == encode_aad([7])
    assert encode_aad([Color(42)]) == encode_aad([42]) == encode_aad(["42"])
    assert encode_aad([2**70]) == encode_aad([str(2**70)])
    with pytest.raises(TypeError):
        encode_aad([True])  # bool stays refused


def test_the_constructor_keeps_argument_order() -> None:
    a, b, c = SecretKey.generate(), SecretKey.generate(), SecretKey.generate()
    mixed = Keyring([a.to_text(), b, c.public_key.to_text()])  # text first: A is primary
    assert [k.id for k in mixed.public_keys] == [a.id, b.id, c.id]
    assert mixed.primary_public_key.id == a.id
    flipped = Keyring([b, a.to_text()])
    assert [k.id for k in flipped.public_keys] == [b.id, a.id] and flipped.primary_public_key.id == b.id
    public_first = Keyring([c.public_key, a])
    assert [k.id for k in public_first.public_keys] == [c.id, a.id]


def test_data_keys_are_added_after_everything_else_and_the_constructor_is_atomic() -> None:
    secret, data_key = SecretKey.generate(), DataKey.generate()
    other = SecretKey.generate()
    ring = Keyring([data_key, secret.to_text(), other])  # the data key is first in the list, added last
    assert [k.id for k in ring.public_keys] == [secret.id, other.id]
    assert ring.decrypt(data_key.encrypt(b"x")) == b"x"  # the data key is in the ring
    assert ring.primary_public_key.id == secret.id
    assert secret.open(ring.seal(b"y")) == b"y"  # the primary is the secret key, not the data key
    with pytest.raises(InvalidArgumentError):
        Keyring([secret, secret.to_text()])  # a duplicate: nothing is built
    with pytest.raises(TypeError):
        Keyring([secret, 5])  # type: ignore[list-item]


def test_seal_text_and_open_text_round_trip_and_bind_aad() -> None:
    secret = SecretKey.generate()
    text = secret.public_key.seal_text(b"hello", ["a", 1], "ctx")
    assert text.startswith("pqe1m:") and secret.open_text(text, ["a", 1], "ctx") == b"hello"
    assert secret.open(secret.public_key.seal(b"bin")) == b"bin"
    with pytest.raises(DecryptionError):
        secret.open_text(text, ["a", 2], "ctx")
    with pytest.raises(InvalidFormatError):
        secret.open_text("pqe1m:!!!")
