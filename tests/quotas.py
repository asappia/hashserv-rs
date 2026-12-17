# SPDX-FileCopyrightText: 2026 Alessandro Sappia
# SPDX-License-Identifier: GPL-2.0-only
"""Disposable two-process tests with BitBake's own client."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import tempfile
from threading import Barrier
import uuid

from integration import ADMIN, InvokeError, client, digest, server


def test(db, engine):
    limits = {"HS_WRITER_ROWS": "2"}
    method = "quota." + uuid.uuid4().hex
    with server(db, env={**ADMIN, **limits}) as a, server(db, env=limits) as b, client(a) as admin:
        writer, peer = [admin.new_user(uuid.uuid4().hex, ["@read", "@report"]) for _ in range(2)]
        ready = Barrier(2, timeout=10)

        def publish(addr, user, i, wait=False):
            task = digest(method + str(i))
            with client(addr, user) as c:
                if wait:
                    ready.wait()
                try:
                    r = c.report_unihash(task, method, task, task)
                    assert r["unihash"] == task
                    return True
                except InvokeError as exc:
                    assert "storage quota exceeded" in str(exc), str(exc)
                    return False

        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda i: publish((a, b)[i], writer, i, True), range(2)))
        assert sorted(results) == [False, True]
        won, lost = results.index(True), results.index(False)
        assert admin.get_unihash(method, digest(method + str(lost))) is None
        fresh = admin.refresh_token(writer["username"])
        assert publish(b, fresh, won)  # Repeating a winning report consumes no space.
        assert not publish(a, fresh, lost)
        assert publish(b, peer, lost)
        assert not publish(a, peer, 2)
        print(f"{engine}: shared writer limits, atomic rollback, duplicates, rotation and peer isolation passed")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        test(Path(tmp) / "quota.db", "SQLite")
    if "TEST_POSTGRES" in os.environ:
        test(os.environ["TEST_POSTGRES"], "PostgreSQL")
