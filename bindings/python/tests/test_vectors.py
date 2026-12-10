"""Contract 05 rule 3: every entry of test-vectors/v1.json, positive and negative."""

from __future__ import annotations

import json
from typing import Any

import pytest
import xwing_hpke
from xwing_hpke import DataKey, Keyring, SecretKey, errors
from xwing_hpke.http import MemoryReplayStore, open_request

from .conftest import VECTORS_PATH
from .test_errors import CLASS_FOR_CODE

DOC = json.loads(VECTORS_PATH.read_text())
VECTORS = DOC["vectors"]


def _via_add_text(text: str) -> Keyring:
    ring = Keyring()
    ring.add_text(text)
    return ring


# Every way to load keyring text must agree with the core on every `load_keyring` vector.
LOADERS = [Keyring.from_text, Keyring, _via_add_text, lambda text: Keyring([text])]


def run(vector: dict[str, Any]) -> None:
    ring = Keyring.from_text(DOC["keyring"])
    op = vector["op"]
    if op == "decrypt":
        aad = encode_parts(vector) if "aad_parts" in vector else bytes.fromhex(vector.get("aad", ""))
        if "input_text" in vector:
            plain = ring.decrypt_text(vector["input_text"], aad, vector["context"])
        else:
            plain = ring.decrypt(bytes.fromhex(vector["input_hex"]), aad, vector["context"])
        assert plain == bytes.fromhex(vector["plaintext_hex"])
        if "aad_parts" in vector:  # the raw list is accepted too and encodes identically
            same = (
                ring.decrypt_text(vector["input_text"], vector["aad_parts"], vector["context"])
                if "input_text" in vector
                else ring.decrypt(bytes.fromhex(vector["input_hex"]), vector["aad_parts"], vector["context"])
            )
            assert same == plain
    elif op == "unwrap":
        wrapped = vector["input_text"] if "input_text" in vector else bytes.fromhex(vector["input_hex"])
        key = DataKey.unwrap(wrapped, SecretKey.from_text(vector["secret_key"]))
        assert key.id == vector["expect_key_id"]
    elif op == "load_keyring":
        for load in LOADERS:
            load(vector["keyring_text"])
    else:
        assert op == "open_request"
        opened = open_request(
            ring,
            vector["method"],
            vector["target"],
            bytes.fromhex(vector["input_hex"]),
            DOC["http"]["now"] if "now" not in vector else vector["now"],
            vector["window_secs"],
            MemoryReplayStore(),
        )
        assert opened.content_type == vector["content_type"]
        assert opened.body == bytes.fromhex(vector["plaintext_hex"])


def encode_parts(vector: dict[str, Any]) -> bytes:
    return xwing_hpke.encode_aad(vector["aad_parts"])


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_vector(vector: dict[str, Any]) -> None:
    expect = vector["expect"]
    if expect == "ok":
        run(vector)
        return
    with pytest.raises(errors.XWingHPKEError) as caught:
        run(vector)
    assert caught.value.code == expect
    assert type(caught.value) is CLASS_FOR_CODE[expect]


def test_keyring_vector_loads_every_key() -> None:
    ring = Keyring.from_text(DOC["keyring"])
    assert [k.id for k in ring.public_keys] == DOC["keys"]["key_ids"]
    assert [k.to_text() for k in ring.public_keys] == DOC["keys"]["public_keys"]


def test_every_documented_error_code_appears_in_the_vectors_or_is_mapped() -> None:
    assert {v["expect"] for v in VECTORS} <= set(CLASS_FOR_CODE) | {"ok"}
