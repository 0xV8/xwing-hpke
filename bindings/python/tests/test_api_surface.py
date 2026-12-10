"""Contract 02 acceptance check 1: every export is enumerated and exercised.

The table below is checked against introspection in both directions: an export without an
entry fails, and every entry really calls its export.
"""

from __future__ import annotations

import inspect as pyinspect
from collections.abc import Callable
from typing import Any

import pytest
import xwing_hpke
import xwing_hpke.asgi
import xwing_hpke.django
import xwing_hpke.errors
import xwing_hpke.http
import xwing_hpke.httpx
import xwing_hpke.sqlalchemy
import xwing_hpke.wsgi
from xwing_hpke import _native

SK = xwing_hpke.SecretKey.generate()
PK = SK.public_key
RING = xwing_hpke.Keyring([SK])
DK = xwing_hpke.DataKey.generate()


def sealed_request() -> Any:
    return xwing_hpke.http.seal_request(PK, "POST", "/x", b"body", "text/plain")


def opened() -> Any:
    return xwing_hpke.http.open_request(RING, "POST", "/x", sealed_request().body)


def keyring_from_env() -> object:
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("XWING_HPKE_KEYS", SK.to_text())
        return xwing_hpke.Keyring.from_env()


def noop_app(*_: Any) -> None:
    return None


EXERCISED: dict[str, Callable[[], object]] = {
    # core classes and their public members
    "SecretKey": lambda: SK,
    "PublicKey": lambda: PK,
    "DataKey": lambda: DK,
    "OpenedRequest": lambda: type(opened()),
    "xwing_hpke.encode_aad": lambda: xwing_hpke.encode_aad(["a"]),
    "SecretKey.generate": lambda: xwing_hpke.SecretKey.generate(),
    "SecretKey.from_text": lambda: xwing_hpke.SecretKey.from_text(SK.to_text()),
    "SecretKey.from_bytes": lambda: xwing_hpke.SecretKey.from_bytes(SK.to_bytes()),
    "SecretKey.to_text": lambda: SK.to_text(),
    "SecretKey.to_bytes": lambda: SK.to_bytes(),
    "SecretKey.public_key": lambda: SK.public_key,
    "SecretKey.id": lambda: SK.id,
    "SecretKey.open": lambda: SK.open(PK.seal(b"x")),
    "SecretKey.open_text": lambda: SK.open_text(PK.seal_text(b"x")),
    "PublicKey.from_text": lambda: xwing_hpke.PublicKey.from_text(PK.to_text()),
    "PublicKey.from_bytes": lambda: xwing_hpke.PublicKey.from_bytes(PK.to_bytes()),
    "PublicKey.to_text": lambda: PK.to_text(),
    "PublicKey.to_bytes": lambda: PK.to_bytes(),
    "PublicKey.id": lambda: PK.id,
    "PublicKey.seal": lambda: PK.seal(b"x"),
    "PublicKey.seal_text": lambda: PK.seal_text(b"x"),
    "DataKey.generate": lambda: xwing_hpke.DataKey.generate(),
    "DataKey.id": lambda: DK.id,
    "DataKey.wrap": lambda: DK.wrap(PK),
    "DataKey.wrap_text": lambda: DK.wrap_text(PK),
    "DataKey.unwrap": lambda: xwing_hpke.DataKey.unwrap(DK.wrap(PK), SK),
    "DataKey.encrypt": lambda: DK.encrypt(b"x"),
    "DataKey.decrypt": lambda: DK.decrypt(DK.encrypt(b"x")),
    "Keyring": lambda: xwing_hpke.Keyring([SK, DK]),
    "Keyring.from_text": lambda: xwing_hpke.Keyring.from_text(SK.to_text()),
    "Keyring.from_env": lambda: keyring_from_env(),
    "Keyring.add_secret_key": lambda: xwing_hpke.Keyring().add_secret_key(SK),
    "Keyring.add_public_key": lambda: xwing_hpke.Keyring().add_public_key(PK),
    "Keyring.add_data_key": lambda: xwing_hpke.Keyring().add_data_key(DK),
    "Keyring.add_wrapped_data_key": lambda: xwing_hpke.Keyring([SK]).add_wrapped_data_key(DK.wrap(PK)),
    "Keyring.add_text": lambda: xwing_hpke.Keyring().add_text(PK.to_text()),
    "Keyring.primary_public_key": lambda: RING.primary_public_key,
    "Keyring.public_keys": lambda: RING.public_keys,
    "Keyring.encrypt": lambda: RING.encrypt(b"x"),
    "Keyring.decrypt": lambda: RING.decrypt(RING.encrypt(b"x")),
    "Keyring.encrypt_text": lambda: RING.encrypt_text(b"x"),
    "Keyring.decrypt_text": lambda: RING.decrypt_text(RING.encrypt_text(b"x")),
    "Keyring.seal": lambda: RING.seal(b"x"),
    "Keyring.open": lambda: RING.open(RING.seal(b"x")),
    "Keyring.encrypt_json": lambda: RING.encrypt_json({"a": 1}),
    "Keyring.decrypt_json": lambda: RING.decrypt_json(RING.encrypt_json({"a": 1})),
    "MemoryReplayStore": lambda: xwing_hpke.MemoryReplayStore(),
    "MemoryReplayStore.check_and_store": lambda: xwing_hpke.MemoryReplayStore().check_and_store(
        bytes(16), 1, 1
    ),
    "OpenedRequest.content_type": lambda: opened().content_type,
    "OpenedRequest.body": lambda: opened().body,
    "OpenedRequest.request_id": lambda: opened().request_id,
    "OpenedRequest.timestamp": lambda: opened().timestamp,
    "OpenedRequest.seal_response": lambda: opened().seal_response(200, "text/plain", b"x"),
    # top-level functions and types
    "xwing_hpke.inspect": lambda: xwing_hpke.inspect(PK.to_text()),
    "xwing_hpke.Inspection": lambda: xwing_hpke.Inspection("P", 1, 1, None, 0),
    "xwing_hpke.__version__": lambda: xwing_hpke.__version__,
    "xwing_hpke.http.seal_request": sealed_request,
    "xwing_hpke.http.open_request": opened,
    "xwing_hpke.http.SealedRequest": lambda: sealed_request().open_response(204, b""),
    "xwing_hpke.http.is_bodyless": lambda: xwing_hpke.http.is_bodyless("GET"),
    "xwing_hpke.http.encode_header": lambda: xwing_hpke.http.encode_header(b"q"),
    "xwing_hpke.http.decode_header": lambda: xwing_hpke.http.decode_header("cQ"),
    "xwing_hpke.http.MEDIA_TYPE": lambda: xwing_hpke.http.MEDIA_TYPE,
    "xwing_hpke.http.REQUEST_HEADER": lambda: xwing_hpke.http.REQUEST_HEADER,
    "xwing_hpke.http.DEFAULT_WINDOW_SECONDS": lambda: xwing_hpke.http.DEFAULT_WINDOW_SECONDS,
    "xwing_hpke.http.DEFAULT_MAX_BODY_BYTES": lambda: xwing_hpke.http.DEFAULT_MAX_BODY_BYTES,
    "xwing_hpke.http.Keyring": lambda: xwing_hpke.http.Keyring,
    "xwing_hpke.http.MemoryReplayStore": lambda: xwing_hpke.http.MemoryReplayStore(),
    "xwing_hpke.http.OpenedRequest": lambda: xwing_hpke.http.OpenedRequest,
    "xwing_hpke.http.ReplayStore": lambda: xwing_hpke.http.ReplayStore,
    "xwing_hpke.asgi.XWingHPKEMiddleware": lambda: xwing_hpke.asgi.XWingHPKEMiddleware(noop_app, RING),
    "xwing_hpke.wsgi.XWingHPKEMiddleware": lambda: xwing_hpke.wsgi.XWingHPKEMiddleware(noop_app, RING),
    "xwing_hpke.httpx.XWingHPKETransport": lambda: xwing_hpke.httpx.XWingHPKETransport(PK),
    "xwing_hpke.sqlalchemy.EncryptedText": lambda: xwing_hpke.sqlalchemy.EncryptedText(RING),
    "xwing_hpke.sqlalchemy.EncryptedBytes": lambda: xwing_hpke.sqlalchemy.EncryptedBytes(RING),
    "xwing_hpke.sqlalchemy.EncryptedJSON": lambda: xwing_hpke.sqlalchemy.EncryptedJSON(RING),
    "xwing_hpke.django.EncryptedTextField": lambda: xwing_hpke.django.EncryptedTextField(),
    "xwing_hpke.django.EncryptedBinaryField": lambda: xwing_hpke.django.EncryptedBinaryField(),
    "xwing_hpke.django.EncryptedJSONField": lambda: xwing_hpke.django.EncryptedJSONField(),
}

for _cls in (
    "XWingHPKEError",
    "InvalidFormatError",
    "InvalidKeyError",
    "UnknownKeyError",
    "DecryptionError",
    "ReplayError",
    "InvalidArgumentError",
    "RandomnessError",
):
    EXERCISED[f"xwing_hpke.{_cls}"] = lambda c=_cls: getattr(xwing_hpke, c)("message")
    EXERCISED[f"xwing_hpke.errors.{_cls}"] = lambda c=_cls: getattr(xwing_hpke.errors, c)("message")
EXERCISED["xwing_hpke.errors.error_from_code"] = lambda: xwing_hpke.errors.error_from_code("unknown_key", "m")
# SealedRequest: the object a client gets back from seal_request
EXERCISED["SealedRequest"] = lambda: type(sealed_request())
EXERCISED["SealedRequest.headers"] = lambda: sealed_request().headers
EXERCISED["SealedRequest.body"] = lambda: sealed_request().body
EXERCISED["SealedRequest.open_response"] = lambda: sealed_request().open_response(204, b"")


def opened_for(sealed: Any) -> Any:
    return xwing_hpke.http.open_request(RING, "POST", "/x", sealed.body)


MODULES = [
    xwing_hpke,
    xwing_hpke.http,
    xwing_hpke.errors,
    xwing_hpke.asgi,
    xwing_hpke.wsgi,
    xwing_hpke.httpx,
    xwing_hpke.sqlalchemy,
    xwing_hpke.django,
]
NATIVE_CLASSES = ["SecretKey", "PublicKey", "DataKey", "Keyring", "MemoryReplayStore", "OpenedRequest"]
SEALED_REQUEST_ATTRIBUTES = {"headers", "body"}  # set in __init__, so not visible on the class


CLASS_OBJECTS = {
    "SecretKey": xwing_hpke.SecretKey,
    "PublicKey": xwing_hpke.PublicKey,
    "DataKey": xwing_hpke.DataKey,
    "Keyring": xwing_hpke.Keyring,
    "MemoryReplayStore": xwing_hpke.MemoryReplayStore,
    "OpenedRequest": xwing_hpke.http.OpenedRequest,
}


def enumerate_exports() -> set[str]:
    """Native classes are keyed by bare name (``Keyring``, ``Keyring.encrypt``); the rest by module path."""
    names: set[str] = set()
    for module in MODULES:
        for name in module.__all__:
            names.add(
                name if module is xwing_hpke and name in NATIVE_CLASSES else f"{module.__name__}.{name}"
            )
    for cls_name in NATIVE_CLASSES:
        names.add(cls_name)
        names |= {f"{cls_name}.{m}" for m in dir(CLASS_OBJECTS[cls_name]) if not m.startswith("_")}
    sealed = xwing_hpke.http.SealedRequest
    names.add("SealedRequest")
    names |= {
        f"SealedRequest.{m}" for m in {*dir(sealed), *SEALED_REQUEST_ATTRIBUTES} if not m.startswith("_")
    }
    return names


def test_every_export_has_an_entry_and_every_entry_is_an_export() -> None:
    exports = enumerate_exports()
    missing = exports - set(EXERCISED)
    stale = set(EXERCISED) - exports
    assert not missing, f"exports without an API-surface entry: {sorted(missing)}"
    assert not stale, f"entries that are not exports: {sorted(stale)}"


@pytest.mark.parametrize("name", sorted(EXERCISED))
def test_export_is_exercised(name: str) -> None:
    EXERCISED[name]()


def test_native_functions_are_all_used_by_the_package() -> None:
    """Every native function is referenced by the Python package (no dead glue)."""
    import pathlib
    import re

    package = pathlib.Path(xwing_hpke.__file__).parent
    source = "".join(p.read_text() for p in package.glob("*.py"))
    functions = {n for n, v in vars(_native).items() if not n.startswith("_") and pyinspect.isbuiltin(v)}
    unused = {n for n in functions if not re.search(rf"\b{n}\b", source)}
    assert not unused, f"native functions the package never uses: {sorted(unused)}"
    assert isinstance(_native.now_unix(), int)
    assert xwing_hpke.errors.error_from_code("invalid_key", "m").code == "invalid_key"
