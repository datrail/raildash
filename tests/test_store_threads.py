"""Store is shared across FastAPI's threadpool: its reads and writes on the
one SQLite connection must not run at the same time (DR-363)."""

from __future__ import annotations

import threading
from pathlib import Path

from raildash.store import Store

FIXTURE = Path(__file__).parent / "fixtures" / "evidence-bundle-v1.json"
THREADS = 6
ROUNDS = 300


def test_parallel_reads_and_a_write_on_one_store_all_succeed(tmp_path):
    raw = FIXTURE.read_bytes()
    store = Store(tmp_path / "raildash.db")
    asp_id = store.load_asp(raw)["asp_id"]
    errors: list[BaseException] = []
    start = threading.Barrier(THREADS + 1)

    def read() -> None:
        start.wait()
        try:
            for _ in range(ROUNDS):
                assert store.asp_state(asp_id)["asp"]["asp_id"] == asp_id
                assert store.asp_exact_bytes(asp_id) == raw
                assert store.asp_count() == 1
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    def write() -> None:
        start.wait()
        try:
            for round_ in range(ROUNDS // 3):
                store.record_heartbeat("collector", taps_attached=1, sent_at=f"t{round_}")
        except BaseException as exc:  # noqa: BLE001 - reported below
            errors.append(exc)

    threads = [threading.Thread(target=read) for _ in range(THREADS)]
    threads.append(threading.Thread(target=write))
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    store.close()

    assert not any(thread.is_alive() for thread in threads)
    assert errors == [], errors[:3]
