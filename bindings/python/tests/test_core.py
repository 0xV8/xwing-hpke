"""Core surface: keys, keyring, aad/context coercion, inspect, JSON."""

from __future__ import annotations

import json
import os
from typing import Any

import pytest
import xwing_hpke
from xwing_hpke import (
    DataKey,
    DecryptionError,
    InvalidArgumentError,
    InvalidFormatError,
    Keyring,
    PublicKey,
    SecretKey,
    UnknownKeyError,
)


def test_secret_key_round_trips_and_hides_its_secret(secret_key: SecretKey) -> None:
    assert SecretKey.from_text(secret_key.to_text()).id == secret_key.id
    assert SecretKey.from_bytes(secret_key.to_bytes()).to_bytes() == secret_key.to_bytes()
    assert secret_key.public_key.id == secret_key.id and len(secret_key.id) == 32
    for shown in (repr(secret_key), str(secret_key), f"{secret_key!r:>10}"):
        assert secret_key.to_text() not in shown
        assert secret_key.id in shown or shown.strip().startswith("Secret")
    assert repr(secret_key) == f"SecretKey(id={secret_key.id})"


def test_public_key_round_trips(secret_key: SecretKey) -> None:
    pk = secret_key.public_key
    assert PublicKey.from_text(pk.to_text()).to_bytes() == pk.to_bytes()
    assert PublicKey.from_bytes(bytearray(pk.to_bytes())).id == pk.id
    assert repr(pk) == f"PublicKey(id={pk.id})"


def test_seal_open_with_aad_and_context(secret_key: SecretKey) -> None:
    sealed = secret_key.public_key.seal(b"hello", aad=b"aad", context="ctx")
    assert secret_key.open(sealed, aad=b"aad", context="ctx") == b"hello"
    with pytest.raises(DecryptionError):
        secret_key.open(sealed, aad=b"aad", context="other")
    with pytest.raises(UnknownKeyError):
        SecretKey.generate().open(sealed, aad=b"aad", context="ctx")
    assert secret_key.open(secret_key.public_key.seal(bytearray(b"ba"))) == b"ba"


def test_data_key_wrap_unwrap_encrypt(secret_key: SecretKey) -> None:
    dk = DataKey.generate()
    assert repr(dk) == f"DataKey(id={dk.id})"
    wrapped = dk.wrap(secret_key.public_key)
    text = dk.wrap_text(secret_key.public_key)
    assert DataKey.unwrap(wrapped, secret_key).id == dk.id
    assert DataKey.unwrap(text, secret_key).id == dk.id
    ct = dk.encrypt(b"field", aad=["t", "c", 1], context="ctx")
    assert DataKey.unwrap(wrapped, secret_key).decrypt(ct, aad=["t", "c", 1], context="ctx") == b"field"
    with pytest.raises(DecryptionError):
        dk.decrypt(ct, aad=["t", "c", 2], context="ctx")
    with pytest.raises(TypeError):
        DataKey.unwrap(12, secret_key)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        (None, b""),
        (b"raw", b"raw"),
        (bytearray(b"raw"), b"raw"),
        ("räw", "räw".encode()),
        ([], b""),
        (["users", b"email", 42], xwing_hpke.encode_aad([b"users", "email", "42"])),
        (("a", "b"), b"\x00\x00\x00\x01a\x00\x00\x00\x01b"),
        ([-7, 10**30], xwing_hpke.encode_aad(["-7", str(10**30)])),
    ],
)
def test_aad_coercion_is_equivalent_to_encode_aad(secret_key: SecretKey, given: Any, expected: bytes) -> None:
    ring = Keyring([secret_key])
    token = ring.encrypt(b"p", aad=given, context=given)
    assert ring.decrypt(token, aad=expected, context=expected) == b"p"


@pytest.mark.parametrize("bad", [3, 1.5, {"a": 1}, object(), [1.5], [None], [["nested"]], [True], {1}])
def test_aad_of_the_wrong_type_is_a_type_error(ring: Keyring, bad: Any) -> None:
    with pytest.raises(TypeError):
        ring.encrypt(b"x", aad=bad)
    with pytest.raises(TypeError):
        ring.encrypt(b"x", context=bad)


def test_encode_aad_function() -> None:
    assert xwing_hpke.encode_aad([]) == b""
    assert xwing_hpke.encode_aad(["ab", b"c", 7]) == b"\x00\x00\x00\x02ab\x00\x00\x00\x01c\x00\x00\x00\x017"
    assert xwing_hpke.encode_aad("one") == xwing_hpke.encode_aad(["one"])
    assert xwing_hpke.encode_aad(b"one") == xwing_hpke.encode_aad([b"one"])
    assert xwing_hpke.encode_aad(("a",)) == xwing_hpke.encode_aad(["a"])
    with pytest.raises(TypeError):
        xwing_hpke.encode_aad(1.5)  # type: ignore[arg-type]


def test_byte_arguments_must_be_bytes_like(ring: Keyring) -> None:
    with pytest.raises(TypeError):
        ring.encrypt("text")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ring.decrypt("text")  # type: ignore[arg-type]


def test_keyring_construction(secret_key: SecretKey) -> None:
    other = SecretKey.generate()
    dk = DataKey.generate()
    wrapped_text = DataKey.generate().wrap_text(secret_key.public_key)
    ring = Keyring(
        [secret_key, other.public_key.to_text(), dk, SecretKey.generate().to_text() + "," + wrapped_text]
    )
    assert len(ring.public_keys) == 3
    assert ring.primary_public_key is not None and ring.primary_public_key.id == secret_key.id
    assert Keyring().primary_public_key is None and Keyring().public_keys == []
    assert Keyring(secret_key.to_text()).primary_public_key.id == secret_key.id  # type: ignore[union-attr]
    assert Keyring(None).public_keys == []
    assert "Keyring(public_key_ids=[" in repr(ring) and secret_key.to_text() not in repr(ring)
    with pytest.raises(TypeError):
        Keyring([3])  # type: ignore[list-item]
    with pytest.raises(TypeError):
        Keyring(3)  # type: ignore[arg-type]
    with pytest.raises(InvalidArgumentError):
        Keyring([secret_key, secret_key.public_key])  # duplicate kid


def test_keyring_add_methods(secret_key: SecretKey) -> None:
    ring = Keyring()
    ring.add_secret_key(secret_key)
    second = SecretKey.generate()
    ring.add_public_key(second.public_key)
    dk = DataKey.generate()
    ring.add_data_key(dk)
    other_dk = DataKey.generate()
    ring.add_wrapped_data_key(other_dk.wrap(secret_key.public_key))
    ring.add_text(f"{SecretKey.generate().to_text()} {DataKey.generate().wrap_text(secret_key.public_key)}")
    assert len(ring.public_keys) == 3
    with pytest.raises(InvalidArgumentError):
        ring.add_data_key(dk)
    with pytest.raises(UnknownKeyError):
        ring.add_wrapped_data_key(DataKey.generate().wrap(SecretKey.generate().public_key))
    with pytest.raises(UnknownKeyError):  # a wk token before (or without) its secret key
        Keyring().add_text(DataKey.generate().wrap_text(secret_key.public_key))
    with pytest.raises(InvalidFormatError):  # only key tokens are accepted
        ring.add_text(Keyring([secret_key]).encrypt_text(b"x"))


def test_keyring_from_text_and_env(monkeypatch: pytest.MonkeyPatch, secret_key: SecretKey) -> None:
    text = f"{secret_key.to_text()},{SecretKey.generate().public_key.to_text()}"
    assert len(Keyring.from_text(text).public_keys) == 2
    monkeypatch.setenv("XWING_HPKE_KEYS", text)
    assert Keyring.from_env().primary_public_key.id == secret_key.id  # type: ignore[union-attr]
    monkeypatch.setenv("MY_KEYS", secret_key.to_text())
    assert len(Keyring.from_env("MY_KEYS").public_keys) == 1
    monkeypatch.delenv("XWING_HPKE_KEYS")
    with pytest.raises(InvalidArgumentError):
        Keyring.from_env()


def test_encrypt_uses_data_key_when_present_and_rotation_keeps_old_rows(secret_key: SecretKey) -> None:
    old = Keyring([secret_key])
    old_token = old.encrypt(b"old", aad=b"a")
    new_key = SecretKey.generate()
    rotated = Keyring([new_key, secret_key])  # the new primary first, the old key kept to decrypt
    assert rotated.primary_public_key.id == new_key.id  # type: ignore[union-attr]
    assert rotated.decrypt(old_token, aad=b"a") == b"old"
    assert xwing_hpke.inspect(rotated.encrypt(b"x"))[0] == "M"
    dk = DataKey.generate()
    with_dk = Keyring([new_key, dk])
    token = with_dk.encrypt(b"field", aad=b"a")
    assert xwing_hpke.inspect(token).kind == "F" and with_dk.decrypt(token, aad=b"a") == b"field"
    assert xwing_hpke.inspect(with_dk.seal(b"x")).kind == "M"
    assert xwing_hpke.inspect(with_dk.encrypt_text(b"x")).kind == "F"
    with pytest.raises(UnknownKeyError):
        Keyring([new_key]).decrypt(token, aad=b"a")


def test_text_forms_and_open(ring: Keyring) -> None:
    text = ring.encrypt_text(b"t", aad="a", context="c")
    assert text.startswith("pqe1m:") and ring.decrypt_text(text, aad="a", context="c") == b"t"
    sealed = ring.seal(b"s", aad=[1], context="c")
    assert ring.open(sealed, aad=[1], context="c") == b"s"
    dk_ring = Keyring([SecretKey.generate(), DataKey.generate()])
    with pytest.raises(InvalidFormatError):  # open() accepts kind M only
        dk_ring.open(dk_ring.encrypt(b"x"))
    with pytest.raises(UnknownKeyError):
        Keyring([SecretKey.generate()]).open(sealed, aad=[1], context="c")
    with pytest.raises(InvalidFormatError):
        ring.open(b"junk")
    public_only = Keyring([ring.primary_public_key])  # type: ignore[list-item]
    with pytest.raises(UnknownKeyError):  # encrypt-only keyring: the write-only producer pattern
        public_only.decrypt(public_only.encrypt(b"x"))
    assert ring.decrypt(public_only.encrypt(b"from producer")) == b"from producer"


def test_json_round_trip(ring: Keyring) -> None:
    value = {"name": "café", "n": [1, 2.5, None, True], "nested": {"k": "v"}}
    token = ring.encrypt_json(value, aad=["t", "c"], context="ctx")
    assert ring.decrypt_json(token, aad=["t", "c"], context="ctx") == value
    assert isinstance(token, str) and token.startswith("pqe1m:")  # armored text
    assert json.loads(ring.decrypt_text(token, aad=["t", "c"], context="ctx")) == value
    text_token = ring.encrypt_text(json.dumps([1, 2]).encode())
    assert ring.decrypt_json(text_token) == [1, 2]  # armored text is accepted too
    assert ring.decrypt_json(bytearray(ring.encrypt(b'"x"'))) == "x"  # raw bytes also work
    with pytest.raises(InvalidArgumentError):
        ring.encrypt_json(float("nan"))  # not valid JSON
    with pytest.raises(InvalidArgumentError):
        ring.encrypt_json({1, 2})  # not serializable
    with pytest.raises(InvalidFormatError):  # authentic but not UTF-8
        ring.decrypt_json(ring.encrypt(b"\xff\xfe"))
    with pytest.raises(InvalidFormatError):  # authentic UTF-8 that is not JSON
        ring.decrypt_json(ring.encrypt(b"{nope"))
    with pytest.raises(TypeError):
        ring.decrypt_json(3)  # type: ignore[arg-type]


def test_inspect(ring: Keyring, secret_key: SecretKey) -> None:
    token = ring.encrypt(b"x")
    info = xwing_hpke.inspect(token)
    assert (info.kind, info.version, info.suite, info.key_id, info.length) == (
        "M",
        1,
        1,
        secret_key.id,
        len(token),
    )
    assert xwing_hpke.inspect(bytearray(token)) == info
    assert xwing_hpke.inspect(secret_key.to_text()).key_id is None  # no secrets, no key id for S
    assert xwing_hpke.inspect(secret_key.public_key.to_text()).key_id == secret_key.id
    assert xwing_hpke.inspect(secret_key.to_text()).kind == "S"
    with pytest.raises(InvalidFormatError):
        xwing_hpke.inspect(b"\xff\xfe junk")
    with pytest.raises(InvalidFormatError):
        xwing_hpke.inspect("pqe1m:!!")
    with pytest.raises(TypeError):
        xwing_hpke.inspect(3)  # type: ignore[arg-type]


def test_version_and_exports() -> None:
    assert xwing_hpke.__version__ == "0.1.0"
    assert set(xwing_hpke.__all__) >= {
        "Keyring",
        "SecretKey",
        "PublicKey",
        "DataKey",
        "encode_aad",
        "inspect",
    }
    assert os.path.exists(os.path.join(os.path.dirname(xwing_hpke.__file__), "py.typed"))
