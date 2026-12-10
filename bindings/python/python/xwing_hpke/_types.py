"""Shared typing helpers."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol

AadPart = str | bytes | int
"""One element of a structured aad: UTF-8 text, raw bytes, or an integer (its decimal ASCII)."""

Aad = bytes | str | Sequence[AadPart] | None
"""An ``aad`` or ``context`` argument: bytes and str are used raw, a sequence is ``encode_aad``-ed."""


class ReplayStore(Protocol):
    """A replay store (for example Redis ``SET NX EX``), called only after a request authenticates.

    ``check_and_store`` returns True if ``request_id`` is new (or its earlier entry expired) and
    False for a replay. An id stored at time ``t`` with ``ttl_seconds`` is live while
    ``now < t + ttl_seconds`` (Contract 00 section 8). An exception it raises propagates.
    """

    def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
        """Records ``request_id`` unless it is live."""
