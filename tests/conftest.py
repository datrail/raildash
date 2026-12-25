"""Shared test setup, done before any test imports `raildash.app`.

Starlette's TestClient sends `Host: testserver`, a name RailDash refuses by
default (DR-317), so the suite allows it the way an operator would.
`raildash.app` opens its database as it is imported, so each test process gets
one of its own: parallel workers creating `./raildash.db` at the same moment
find it locked. Subprocesses the tests start inherit both.
"""

import os
import tempfile

os.environ.setdefault("RAILDASH_ALLOWED_HOSTS", "testserver")
# Set over an inherited value: a worker inherits the one of the process that started it.
_directory = tempfile.TemporaryDirectory(prefix="raildash-tests-", ignore_cleanup_errors=True)
os.environ["RAILDASH_DB"] = os.path.join(_directory.name, "raildash.db")
