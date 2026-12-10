"""Middleware options are validated at construction, never per request (Contract 02 "Options")."""

from __future__ import annotations

from typing import Any

import pytest
from xwing_hpke import InvalidArgumentError, Keyring, MemoryReplayStore
from xwing_hpke.asgi import XWingHPKEMiddleware as AsgiMiddleware
from xwing_hpke.wsgi import XWingHPKEMiddleware as WsgiMiddleware

BAD_OPTIONS: list[dict[str, Any]] = [
    {"window_seconds": 1.5},
    {"window_seconds": True},
    {"window_seconds": -1},
    {"window_seconds": 2**64},
    {"window_seconds": "300"},
    {"window_seconds": None},
    {"max_body_bytes": 0},
    {"max_body_bytes": 1.5},
    {"max_body_bytes": True},
    {"max_body_bytes": "5"},
    {"max_body_bytes": 2**64},
    {"replay_store": object()},
    {"replay_store": "store"},
    {"replay_store": type("NotCallable", (), {"check_and_store": 1})()},
    {"exempt_paths": "/open"},
    {"exempt_paths": b"/open"},
    {"exempt_paths": [None]},
    {"exempt_paths": ["no-leading-slash"]},
    {"exempt_paths": [b"/bytes"]},
    {"exempt_paths": [""]},
    {"exempt_paths": 5},
    {"require_encryption": "yes"},
    {"require_encryption": 1},
    {"bind_target": None},
    {"serve_public_keys": 0},
    {"max_response_bytes": 0},
    {"max_response_bytes": 1.5},
    {"max_response_bytes": True},
    {"max_response_bytes": "5"},
    {"max_response_bytes": 2**64},
    {"exempt_paths": ["/a//b"]},  # these can never match under Contract 01 A9: a typo, not a rule
    {"exempt_paths": ["/a#b"]},
    {"exempt_paths": ["/a?b"]},
]


@pytest.mark.parametrize(
    "bad", BAD_OPTIONS, ids=[f"{next(iter(b))}={next(iter(b.values()))!r}"[:40] for b in BAD_OPTIONS]
)
@pytest.mark.parametrize("middleware", [AsgiMiddleware, WsgiMiddleware], ids=["asgi", "wsgi"])
def test_a_bad_option_raises_at_construction(middleware: Any, ring: Keyring, bad: dict[str, Any]) -> None:
    with pytest.raises((InvalidArgumentError, TypeError)):
        middleware(lambda *args: None, ring, **bad)


@pytest.mark.parametrize("middleware", [AsgiMiddleware, WsgiMiddleware], ids=["asgi", "wsgi"])
def test_boundary_values_are_accepted(middleware: Any, ring: Keyring) -> None:
    built = middleware(
        lambda *args: None,
        ring,
        window_seconds=0,
        max_body_bytes=2**64 - 1,
        max_response_bytes=2**64 - 1,
        exempt_paths=("/a", "/b/"),
        replay_store=MemoryReplayStore(capacity=1),
        require_encryption=False,
        bind_target=False,
        serve_public_keys=True,
    )
    assert built.options.exempt_paths == ["/a", "/b/"] and built.options.window_seconds == 0

    class Store:
        def check_and_store(self, request_id: bytes, ttl_seconds: int, now: int) -> bool:
            return True

    assert middleware(lambda *args: None, ring, replay_store=Store()).options.replay_store is not None
