"""Shared fixtures. Real native extension, real frameworks, real SQLite."""

from __future__ import annotations

import base64
import json
import os
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

import django
import pytest

# Django is configured once for the whole session (tests/django_settings.py).
os.environ.setdefault("PQE_DJANGO_DB", str(Path(tempfile.mkdtemp(prefix="pqe-django-")) / "db.sqlite3"))
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "tests.django_settings")
django.setup()

from xwing_hpke import Keyring, SecretKey  # noqa: E402

from .drivers import DRIVERS, Answer, Driver, Seen, default_handler  # noqa: E402

VECTORS_PATH = Path(__file__).resolve().parents[3] / "test-vectors" / "v1.json"


def armor_bytes(token: str) -> bytes:
    """The binary object inside ``pqe1x:<base64url>`` text.

    Assertions that plaintext is absent must look at these bytes: a short plaintext substring
    can appear by chance in the base64 text of a random ciphertext (the old flaky assertion).
    """
    body = token.split(":", 1)[1]
    return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))


@pytest.fixture(scope="session")
def vectors() -> dict[str, object]:
    return json.loads(VECTORS_PATH.read_text())  # type: ignore[no-any-return]


@pytest.fixture
def secret_key() -> SecretKey:
    return SecretKey.generate()


@pytest.fixture
def ring(secret_key: SecretKey) -> Keyring:
    return Keyring([secret_key])


@pytest.fixture(params=sorted(DRIVERS))
def make(request: pytest.FixtureRequest, ring: Keyring) -> Callable[..., Driver]:
    """Builds an ASGI or WSGI driver (the test runs once per adapter) around an application."""

    def build(handler: Callable[[Seen], Answer] = default_handler, **options: Any) -> Driver:
        return DRIVERS[request.param](ring, handler, **options)

    return build
