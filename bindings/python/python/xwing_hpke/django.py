"""Django model fields that encrypt on write and decrypt on read.

The keyring comes from ``settings.XWING_HPKE_KEYRING`` (a Keyring or a callable returning one),
otherwise from the ``XWING_HPKE_KEYS`` environment variable. The aad is ``[db_table, column]``
plus the optional static ``aad_extra`` parts, with context ``"xwing-hpke:db"``. ``NULL`` passes
through unchanged. Only ``isnull`` (and ``field=None``, which Django turns into it) is supported.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from django.apps import apps
from django.conf import settings
from django.core import checks
from django.core.exceptions import FieldDoesNotExist
from django.db import models
from django.db.models.lookups import Exact

from . import _db
from .errors import InvalidArgumentError
from .keyring import Keyring


class _NoneOnly(Exact):
    """``field=None``: Django rewrites it to ``isnull`` once the lookup is built; any value is refused."""

    def __init__(self, lhs: Any, rhs: Any) -> None:
        if rhs is not None:
            raise InvalidArgumentError("encrypted fields only support the 'isnull' lookup")
        super().__init__(lhs, rhs)


class _EncryptedMixin:
    """Keyring lookup, aad and the lookup restriction shared by the three fields."""

    model: Any
    column: str
    aad_extra: tuple[_db.AadPart, ...] = ()

    def __init__(self, *args: Any, aad_extra: Sequence[_db.AadPart] = (), **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.aad_extra = tuple(aad_extra)

    def deconstruct(self) -> Any:
        name, path, args, kwargs = super().deconstruct()  # type: ignore[misc]
        if self.aad_extra:
            kwargs["aad_extra"] = list(self.aad_extra)
        return name, path, args, kwargs

    def _ring(self) -> Keyring:
        return _db.resolve_keyring(getattr(settings, "XWING_HPKE_KEYRING", None))

    def _aad(self) -> list[_db.AadPart]:
        return _db.db_aad(self.model._meta.db_table, self.column, self.aad_extra)

    def get_lookup(self, lookup_name: str) -> Any:
        if lookup_name == "exact":
            return _NoneOnly
        if lookup_name != "isnull":
            raise InvalidArgumentError(
                f"encrypted fields only support the 'isnull' lookup, not {lookup_name!r}"
            )
        return super().get_lookup(lookup_name)  # type: ignore[misc]

    def get_transform(self, lookup_name: str) -> Any:
        raise InvalidArgumentError("encrypted fields do not support transforms")


def _expression_names(expression: Any) -> list[str]:
    """Every field path (``F("a")``, ``OrderBy(F("a"))``, ``Lower("a")``...) inside an ordering expression."""
    if isinstance(expression, models.F):
        return [expression.name]  # type: ignore[attr-defined]
    names: list[str] = []
    for part in expression.get_source_expressions():
        if part is not None:
            names.extend(_expression_names(part))
    return names


def _resolves_to_encrypted_field(model: Any, path: str) -> bool:
    """Follows ``a__b__c`` through relations; anything that does not resolve cleanly counts as no."""
    *relations, last = path.split("__")
    current = model
    try:
        for part in relations:
            current = current._meta.get_field(part).related_model
            if current is None:
                return False  # a plain field followed by a transform such as "name__lower"
        return isinstance(current._meta.get_field(last), _EncryptedMixin)
    except FieldDoesNotExist:
        return False  # an annotation, a transform or an unknown name


@checks.register(checks.Tags.models)
def check_no_ordering_on_encrypted_fields(app_configs: Any = None, **kwargs: Any) -> list[Any]:
    """``xwing_hpke.E001``: ``Meta.ordering`` must not name an encrypted field.

    Ciphertext is randomised, so sorting by it is meaningless (and says nothing about the plaintext).
    Strings (``"ssn"``, ``"-ssn"``, ``"owner__ssn"``) and expressions (``F("ssn").asc()``) are followed;
    annotations, ``"?"`` and transforms are not.
    """
    models_to_check = (
        apps.get_models()
        if app_configs is None
        else [model for config in app_configs for model in config.get_models()]
    )
    errors = []
    for model in models_to_check:
        for entry in model._meta.ordering or ():
            if isinstance(entry, str):
                names = [entry.lstrip("-+")]
            elif hasattr(entry, "get_source_expressions"):
                names = _expression_names(entry)
            else:
                continue
            for name in names:
                if _resolves_to_encrypted_field(model, name):
                    errors.append(
                        checks.Error(
                            f"'ordering' refers to the encrypted field '{name}'.",
                            hint="Ciphertext is randomised, so sorting by it is meaningless; sort in Python.",
                            obj=model,
                            id="xwing_hpke.E001",
                        )
                    )
    return errors


class EncryptedTextField(_EncryptedMixin, models.TextField):  # type: ignore[misc]
    """``str`` stored as ``pqe1…`` text."""

    def get_db_prep_value(self, value: Any, connection: Any, prepared: bool = False) -> Any:
        if value is None:
            return None
        return _db.encrypt_text(self._ring(), value, self._aad())

    def from_db_value(self, value: str | None, expression: Any, connection: Any) -> str | None:
        return None if value is None else _db.decrypt_text(self._ring(), value, self._aad())


class EncryptedBinaryField(_EncryptedMixin, models.BinaryField):  # type: ignore[misc]
    """``bytes`` stored as the raw binary object."""

    def get_db_prep_value(self, value: Any, connection: Any, prepared: bool = False) -> Any:
        if value is None:
            return None
        sealed = _db.encrypt_bytes(self._ring(), value, self._aad())
        return super().get_db_prep_value(sealed, connection, prepared=True)

    def from_db_value(self, value: Any, expression: Any, connection: Any) -> bytes | None:
        return None if value is None else _db.decrypt_bytes(self._ring(), value, self._aad())


class EncryptedJSONField(_EncryptedMixin, models.TextField):  # type: ignore[misc]
    """JSON value serialized, then stored as encrypted text. Python ``None`` is SQL ``NULL``."""

    def get_db_prep_value(self, value: Any, connection: Any, prepared: bool = False) -> Any:
        if value is None:
            return None
        return _db.encrypt_json(self._ring(), value, self._aad())

    def from_db_value(self, value: str | None, expression: Any, connection: Any) -> Any:
        return None if value is None else _db.decrypt_json(self._ring(), value, self._aad())


__all__ = ["EncryptedBinaryField", "EncryptedJSONField", "EncryptedTextField"]
