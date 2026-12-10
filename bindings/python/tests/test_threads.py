"""Keyring is safe to share across threads."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

from xwing_hpke import DataKey, Keyring, MemoryReplayStore, SecretKey
from xwing_hpke.http import open_request, seal_request


def test_keyring_from_eight_threads(secret_key: SecretKey) -> None:
    ring = Keyring([secret_key, DataKey.generate()])
    barrier = threading.Barrier(8)

    def work(worker: int) -> int:
        barrier.wait()
        for i in range(25):
            plain = f"{worker}:{i}".encode()
            aad = [worker, i]
            assert ring.decrypt(ring.encrypt(plain, aad, "ctx"), aad, "ctx") == plain
            assert ring.open(ring.seal(plain, aad, "ctx"), aad, "ctx") == plain
            assert ring.decrypt_json(ring.encrypt_json({"w": worker, "i": i}, aad, "ctx"), aad, "ctx") == {
                "w": worker,
                "i": i,
            }
        return worker

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sorted(pool.map(work, range(8))) == list(range(8))


def test_mutation_while_reading(secret_key: SecretKey) -> None:
    ring = Keyring([secret_key])
    stop = threading.Event()

    def writer() -> None:
        while not stop.is_set():
            ring.add_public_key(SecretKey.generate().public_key)
            if len(ring.public_keys) > 40:
                break

    thread = threading.Thread(target=writer)
    thread.start()
    for _ in range(20):
        assert ring.decrypt(ring.encrypt(b"x")) == b"x"
    stop.set()
    thread.join()


def test_replay_store_is_atomic_across_threads(ring: Keyring) -> None:
    store = MemoryReplayStore()
    sealed = seal_request(ring.primary_public_key, "POST", "/x", b"q")  # type: ignore[arg-type]

    def attempt(_: int) -> bool:
        try:
            open_request(ring, "POST", "/x", sealed.body, replay_store=store)
        except Exception:
            return False
        return True

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert sum(pool.map(attempt, range(16))) == 1  # exactly one request wins
