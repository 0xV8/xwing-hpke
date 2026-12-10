"""Settings every Python server shares (Contract 06 section 2.1)."""
import os

from xwing_hpke import Keyring

WINDOW = 300
MAX_BODY = 1024 * 1024
EXEMPT = ["/healthz"]


def keyring() -> Keyring:
    return Keyring.from_env()  # XWING_HPKE_KEYS


def middleware_options() -> dict:
    return dict(
        keyring=keyring(),
        require_encryption=True,
        exempt_paths=EXEMPT,
        window_seconds=WINDOW,
        bind_target=True,
        max_body_bytes=MAX_BODY,
        serve_public_keys=os.environ.get("SERVE_PUBLIC_KEYS") == "1",
    )
