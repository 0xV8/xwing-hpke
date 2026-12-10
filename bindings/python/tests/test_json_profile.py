"""Contract 02 section A, "One JSON profile for every binding": the Keyring helpers."""

from __future__ import annotations

import pickle
from typing import Any

import pytest
from xwing_hpke import InvalidArgumentError, InvalidFormatError, Keyring
from xwing_hpke._json import MAX_DEPTH, too_deep

SECRET = "SECRETMATERIAL"


def nested(depth: int, leaf: Any = None) -> Any:
    """``depth`` arrays inside each other, built without recursion."""
    value: Any = [leaf]
    for _ in range(depth - 1):
        value = [value]
    return value


def nested_text(depth: int, inner: str = "null") -> bytes:
    return ("[" * depth + inner + "]" * depth).encode()


def depth_of(value: Any) -> int:
    depth = 0
    while isinstance(value, list):
        value = value[0]
        depth += 1
    return depth


def assert_clean(error: BaseException) -> None:
    shown = [str(error), repr(error), str(error.args), repr(pickle.dumps(error))]
    assert not any(SECRET in text for text in shown)
    assert error.__cause__ is None and error.__context__ is None


def test_the_limit_is_512() -> None:
    assert MAX_DEPTH == 512


def test_depth_512_round_trips(ring: Keyring) -> None:
    value = nested(512, SECRET)
    assert depth_of(ring.decrypt_json(ring.encrypt_json(value))) == 512
    assert not too_deep(value) and too_deep(nested(513))


def test_depth_512_round_trips_through_objects_and_tuples(ring: Keyring) -> None:
    value: Any = {"k": SECRET}
    for _ in range(255):
        value = {"a": (value,)}  # 255 objects and 255 arrays around the first object: depth 511
    value = [value]  # 512
    assert ring.decrypt_json(ring.encrypt_json(value)) is not None
    with pytest.raises(InvalidArgumentError):
        ring.encrypt_json([value])  # 513


def test_depth_513_is_refused_on_write_without_echoing_the_input(ring: Keyring) -> None:
    with pytest.raises(InvalidArgumentError) as caught:
        ring.encrypt_json(nested(513, SECRET))
    assert_clean(caught.value)


@pytest.mark.parametrize("depth", [513, 1_001, 100_000])
def test_a_value_deeper_than_the_recursion_limit_is_refused_on_write(ring: Keyring, depth: int) -> None:
    with pytest.raises(InvalidArgumentError) as caught:
        ring.encrypt_json(nested(depth, SECRET))
    assert_clean(caught.value)


def test_a_cyclic_value_is_refused_on_write(ring: Keyring) -> None:
    loop: list[Any] = []
    loop.append(loop)
    with pytest.raises(InvalidArgumentError) as caught:
        ring.encrypt_json(loop)
    assert_clean(caught.value)


def test_depth_513_is_refused_on_read(ring: Keyring) -> None:
    ok = ring.encrypt_text(nested_text(512, f'"{SECRET}"'))
    assert depth_of(ring.decrypt_json(ok)) == 512
    token = ring.encrypt_text(nested_text(513, f'"{SECRET}"'))
    with pytest.raises(InvalidFormatError) as caught:
        ring.decrypt_json(token)
    assert_clean(caught.value)


def test_depth_513_is_refused_on_read_from_binary_too(ring: Keyring) -> None:
    with pytest.raises(InvalidFormatError):
        ring.decrypt_json(ring.encrypt(nested_text(513)))


@pytest.mark.parametrize("depth", [1_000, 100_000, 3_000_000])
def test_a_huge_hostile_document_is_refused_not_a_recursion_error(ring: Keyring, depth: int) -> None:
    for text in (nested_text(depth, f'"{SECRET}"'), b"[" * depth, b'{"a":' * depth):
        with pytest.raises(InvalidFormatError) as caught:
            ring.decrypt_json(ring.encrypt_text(text))
        assert_clean(caught.value)


def test_a_wide_document_is_not_a_depth_problem(ring: Keyring) -> None:
    value = [[i] for i in range(5_000)]
    assert ring.decrypt_json(ring.encrypt_json(value)) == value


def test_the_last_duplicate_key_wins(ring: Keyring) -> None:
    token = ring.encrypt_text(b'{"k":"first","k":"last"}')
    assert ring.decrypt_json(token) == {"k": "last"}


@pytest.mark.parametrize("text", [b"NaN", b"Infinity", b"-Infinity", b'[1,{"a":NaN}]'])
def test_nan_and_infinity_are_refused_on_read(ring: Keyring, text: bytes) -> None:
    with pytest.raises(InvalidFormatError) as caught:
        ring.decrypt_json(ring.encrypt_text(text))
    assert_clean(caught.value)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), [float("-inf")]])
def test_nan_and_infinity_are_refused_on_write(ring: Keyring, value: Any) -> None:
    with pytest.raises(InvalidArgumentError) as caught:
        ring.encrypt_json(value)
    assert_clean(caught.value)


def test_malformed_json_and_bad_utf8_never_echo_the_document(ring: Keyring) -> None:
    for plain in (f"{{{SECRET}".encode(), SECRET.encode() + b"\xff", b"1" * 5_000 + SECRET.encode()):
        with pytest.raises(InvalidFormatError) as caught:
            ring.decrypt_json(ring.encrypt_text(plain))
        assert_clean(caught.value)


def test_unserialisable_values_never_echo_or_chain(ring: Keyring) -> None:
    class Odd:
        def __repr__(self) -> str:
            return SECRET

    for value in ({"k": Odd()}, {1, 2}, {("a", SECRET): 1}):
        with pytest.raises(InvalidArgumentError) as caught:
            ring.encrypt_json(value)
        assert_clean(caught.value)
