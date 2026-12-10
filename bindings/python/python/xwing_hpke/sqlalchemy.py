"""SQLAlchemy 2 column types that encrypt on write and decrypt on read.

The aad is ``[table, column, *aad_extra]`` with context ``"xwing-hpke:db"``; table and column
are filled in when the column is attached to a Table. ``NULL`` passes through unchanged.
Filtering by an encrypted column cannot work (every write uses fresh randomness), so building a
comparison on one raises ``InvalidArgumentError``; only ``IS NULL`` and ``IS NOT NULL`` are allowed.

Importing this module registers an engine-wide ``handle_error`` hook that keeps bound parameters out
of the ``StatementError`` raised when an encrypted column fails to bind; also create the engine with
``hide_parameters=True`` so that no parameter value ever reaches exception text or logs.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from sqlalchemy import Column, LargeBinary, Table, Text, event
from sqlalchemy.engine import Dialect, Engine, ExceptionContext
from sqlalchemy.sql import operators
from sqlalchemy.types import TypeDecorator

from . import _db
from ._db import AadPart, KeyringSource
from .errors import InvalidArgumentError

_NULL_TESTS = (operators.is_, operators.is_not)
_NULL_EQUALITY = (operators.eq, operators.ne)
_NOT_COMPARABLE = "encrypted columns cannot be compared or filtered; only IS NULL is allowed"


@event.listens_for(Engine, "handle_error")
def _hide_parameters(context: ExceptionContext) -> None:
    """Keeps plaintext out of the exception raised when an encrypted column fails to bind.

    SQLAlchemy puts the statement's parameters (the unencrypted values of every column in the row)
    into the text of the ``StatementError`` it raises for a failed bind processor, whichever
    column's processor failed. Such an error has no execution context yet, so the parameters it
    carries are the unprocessed ones; they are dropped. This applies to every bind-phase error on
    every engine: the exception context carries no compiled statement to tell encrypted columns apart.
    """
    wrapper = context.sqlalchemy_exception
    if wrapper is not None and context.execution_context is None:
        wrapper.hide_parameters = True
        wrapper.params = None


class _RefuseComparison(TypeDecorator.Comparator[Any]):
    """Comparator of an encrypted type: only ``IS [NOT] NULL`` can be built."""

    def operate(self, op: Any, *other: Any, **kw: Any) -> Any:
        if op in _NULL_TESTS or (op in _NULL_EQUALITY and other == (None,)):
            return super().operate(op, *other, **kw)
        raise InvalidArgumentError(_NOT_COMPARABLE)

    def reverse_operate(self, op: Any, other: Any, **kw: Any) -> Any:
        raise InvalidArgumentError(_NOT_COMPARABLE)


class _EncryptedType(TypeDecorator[Any]):
    """Common behavior: key source, aad binding and the attach hook."""

    cache_ok = True

    def __init__(self, keyring: KeyringSource = None, aad_extra: Sequence[AadPart] = ()) -> None:
        super().__init__()
        self.keyring = keyring
        self.aad_extra = tuple(aad_extra)
        self._binding: tuple[str, str] | None = None
        self._rebindable = False

    comparator_factory = _RefuseComparison

    def copy(self, **kw: Any) -> Any:
        """SQLAlchemy copies a type for each dialect and for ``Table.to_metadata``; a copy keeps its
        binding (dialect use) but may be attached to one new column (table copy)."""
        clone = super().copy(**kw)
        clone._rebindable = True
        return clone

    def _set_parent(self, parent: Any, outer: bool = False, **kw: Any) -> None:
        super()._set_parent(parent, outer=outer, **kw)
        event.listen(parent, "after_parent_attach", self._attached)

    def _attached(self, column: Column[Any], table: Table) -> None:
        binding = (table.name, column.name)
        if self._binding not in (None, binding) and not self._rebindable:
            raise InvalidArgumentError("an xwing-hpke column type instance cannot be shared between columns")
        self._binding = binding
        self._rebindable = False

    def _aad(self) -> list[AadPart]:
        if self._binding is None:
            raise InvalidArgumentError("xwing-hpke column type used outside a table column")
        return _db.db_aad(*self._binding, self.aad_extra)

    def _ring(self) -> Any:
        return _db.resolve_keyring(self.keyring)


class EncryptedText(_EncryptedType):
    """``str`` column stored as ``pqe1…`` text."""

    cache_ok = True
    impl = Text

    def process_bind_param(self, value: str | None, dialect: Dialect) -> str | None:
        return None if value is None else _db.encrypt_text(self._ring(), value, self._aad())

    def process_result_value(self, value: str | None, dialect: Dialect) -> str | None:
        return None if value is None else _db.decrypt_text(self._ring(), value, self._aad())


class EncryptedBytes(_EncryptedType):
    """``bytes`` column stored as the raw binary object."""

    cache_ok = True
    impl = LargeBinary

    def process_bind_param(self, value: bytes | None, dialect: Dialect) -> bytes | None:
        return None if value is None else _db.encrypt_bytes(self._ring(), value, self._aad())

    def process_result_value(self, value: bytes | None, dialect: Dialect) -> bytes | None:
        return None if value is None else _db.decrypt_bytes(self._ring(), value, self._aad())


class EncryptedJSON(_EncryptedType):
    """JSON value serialized, then stored as encrypted text. Python ``None`` is SQL ``NULL``."""

    cache_ok = True
    impl = Text

    def process_bind_param(self, value: Any, dialect: Dialect) -> str | None:
        return None if value is None else _db.encrypt_json(self._ring(), value, self._aad())

    def process_result_value(self, value: str | None, dialect: Dialect) -> Any:
        return None if value is None else _db.decrypt_json(self._ring(), value, self._aad())


__all__ = ["EncryptedBytes", "EncryptedJSON", "EncryptedText"]
