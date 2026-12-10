"""Run with the installed package only (python -I, cwd outside the repo): import every adapter."""

import importlib

import xwing_hpke
from xwing_hpke import Keyring, SecretKey

for name in ("http", "asgi", "wsgi", "httpx", "sqlalchemy", "django"):
    importlib.import_module(f"xwing_hpke.{name}")
secret = SecretKey.generate()
ring = Keyring([secret])
assert ring.decrypt(ring.encrypt(b"hi")) == b"hi"
assert "site-packages" in xwing_hpke.__file__, xwing_hpke.__file__
print("smoke ok", xwing_hpke.__version__)
