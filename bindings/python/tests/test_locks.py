"""Locks and host callbacks (Contract 02 "Locks and host callbacks").

The deadlock tests run in a subprocess with ``faulthandler.dump_traceback_later(..., exit=True)``:
a wedged interpreter is killed with a traceback instead of hanging the suite. Both scripts hung
the interpreter before the fix (P1 and P2 of the Python review).
"""

from __future__ import annotations

import subprocess
import sys
import textwrap
import threading
import time
from collections.abc import Callable

import pytest
from xwing_hpke import Keyring, SecretKey

TIMEOUT_SECONDS = 60

PREAMBLE = """
import faulthandler, sys, threading
faulthandler.dump_traceback_later({timeout}, exit=True)
sys.setswitchinterval(1e-6)
from xwing_hpke import InvalidArgumentError, Keyring, SecretKey
from xwing_hpke.http import open_request, seal_request
"""

# P1: a Python replay store (Redis, say) runs while another thread rotates keys.
STORE_WHILE_ROTATING = (
    PREAMBLE
    + """
ring = Keyring([SecretKey.generate()])
sealed = seal_request(ring.primary_public_key, "POST", "/x", b"x", "text/plain")

class Store:
    def check_and_store(self, request_id, ttl_seconds, now):
        sum(range(300))  # Python work inside the callback: the GIL changes hands here
        return True

stop = threading.Event()

def serve():
    store = Store()
    while not stop.is_set():
        open_request(ring, "POST", "/x", sealed.body, replay_store=store)

servers = [threading.Thread(target=serve) for _ in range(4)]
for t in servers:
    t.start()
for _ in range(300):
    ring.add_public_key(SecretKey.generate().public_key)
stop.set()
for t in servers:
    t.join()
print("done")
"""
)

# P2: an error is built (and the exception class imported) while another thread reads the ring.
ERRORS_WHILE_READING = (
    PREAMBLE
    + """
ring = Keyring([SecretKey.generate()])
key = ring.primary_public_key
stop = threading.Event()

def read():
    while not stop.is_set():
        ring.public_keys
        ring.primary_public_key

readers = [threading.Thread(target=read) for _ in range(3)]
for t in readers:
    t.start()
for _ in range(2000):
    try:
        ring.add_public_key(key)  # a duplicate: invalid_argument
    except InvalidArgumentError:
        pass
stop.set()
for t in readers:
    t.join()
print("done")
"""
)

# The same for the other write paths and for a response sealer used twice.
WRITES_AND_ERRORS = (
    PREAMBLE
    + """
ring = Keyring([SecretKey.generate()])
secret = SecretKey.generate()
ring.add_secret_key(secret)
stop = threading.Event()

def read():
    while not stop.is_set():
        ring.public_keys

readers = [threading.Thread(target=read) for _ in range(3)]
for t in readers:
    t.start()
for _ in range(1000):
    for failing in (lambda: ring.add_secret_key(secret), lambda: ring.add_text("garbage"),
                    lambda: ring.add_wrapped_data_key(b"junk")):
        try:
            failing()
        except Exception:
            pass
stop.set()
for t in readers:
    t.join()
print("done")
"""
)


def run_script(script: str) -> subprocess.CompletedProcess[str]:
    code = textwrap.dedent(script).format(timeout=TIMEOUT_SECONDS)
    return subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=TIMEOUT_SECONDS + 30,
        check=False,
    )


@pytest.mark.parametrize(
    "script",
    [STORE_WHILE_ROTATING, ERRORS_WHILE_READING, WRITES_AND_ERRORS],
    ids=["store", "errors", "writes"],
)
def test_no_thread_deadlocks_on_a_keyring_lock(script: str) -> None:
    result = run_script(script)
    assert result.returncode == 0 and result.stdout.strip() == "done", result.stderr[-3000:]


def ran_while_the_call_ran(call: Callable[[], object]) -> bool:
    """True if a pure-Python counter thread kept running for most of the time ``call`` took.

    While the native code holds the GIL the counter cannot run (at most one switch interval of
    leakage around the call); with the GIL released it runs at full rate for the whole call.
    """
    stop = threading.Event()
    counter = [0]

    def count() -> None:
        while not stop.is_set():
            counter[0] += 1

    thread = threading.Thread(target=count)
    thread.start()
    try:
        while counter[0] == 0:
            time.sleep(0.001)
        start_count, start = counter[0], time.perf_counter()
        time.sleep(0.05)
        rate = (counter[0] - start_count) / (time.perf_counter() - start)  # ticks per second, GIL free
        before, started = counter[0], time.perf_counter()
        call()
        ticks, elapsed = counter[0] - before, time.perf_counter() - started
    finally:
        stop.set()
        thread.join()
    assert elapsed > 0.05, "the call is too short to tell whether it released the GIL"
    return ticks > 0.25 * rate * elapsed


@pytest.fixture(scope="module")
def many_secret_keys() -> list[str]:
    return [SecretKey.generate().to_text() for _ in range(300)]


def test_key_derivation_in_add_text_runs_without_the_gil(many_secret_keys: list[str]) -> None:
    ring = Keyring()
    assert ran_while_the_call_ran(lambda: ring.add_text(" ".join(many_secret_keys)))


def test_key_derivation_in_the_constructor_runs_without_the_gil(many_secret_keys: list[str]) -> None:
    assert ran_while_the_call_ran(lambda: Keyring(" ".join(many_secret_keys)))
    assert ran_while_the_call_ran(lambda: Keyring(many_secret_keys))  # a list of key text
