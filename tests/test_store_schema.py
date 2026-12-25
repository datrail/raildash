"""A new database gets its schema whole or not at all."""

import gc
import sqlite3

import pytest

from raildash import store
from raildash.store import Store


def _tables(path):
    db = sqlite3.connect(path)
    try:
        return {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    finally:
        db.close()


def test_an_interrupted_first_start_leaves_no_partial_schema(tmp_path, monkeypatch):
    path = tmp_path / "raildash.db"
    with monkeypatch.context() as patched:
        patched.setattr(store, "SCHEMA", store.SCHEMA + "\nCREATE TABLE broken (;")
        with pytest.raises(sqlite3.OperationalError):
            Store(path)
    gc.collect()  # as the process exiting would, this drops the failed store's locked connection
    assert _tables(path) == set()

    Store(path)
    assert store.SCHEMA_TABLES <= _tables(path)
