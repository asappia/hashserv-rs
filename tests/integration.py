"""Real binaries, native BitBake client and independent database connections."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import selectors
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.request
import uuid

import hashserv
from bb.asyncrpc import InvokeError

BIN = Path(os.environ.get("RUST_SERVER", "target/debug/hashserv-rs")).resolve()
METHOD = "oe." + uuid.uuid4().hex
ADMIN = {"HASHSERVER_ADMIN_USER": "operator", "HASHSERVER_ADMIN_PASSWORD": uuid.uuid4().hex}


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return f"127.0.0.1:{sock.getsockname()[1]}"


@contextmanager
def server(db, *opts, env=None, address="127.0.0.1:0", binary=BIN):
    with subprocess.Popen([binary, "--database", str(db), "--bind", address, *opts],
                          env={**os.environ, "TOKIO_WORKER_THREADS": "2", **(env or {})},
                          stdout=subprocess.PIPE, text=True) as proc:
        try:
            with selectors.DefaultSelector() as sel:
                sel.register(proc.stdout, selectors.EVENT_READ)
                assert sel.select(timeout=10), "server startup timed out"
                addr = proc.stdout.readline().strip()
            assert addr, "server exited before binding"
            yield addr
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def client(addr, user=None):
    if user is None:
        return hashserv.create_client(addr, "operator", ADMIN["HASHSERVER_ADMIN_PASSWORD"])
    return hashserv.create_client(addr, user["username"], user["token"])


def denied(fn):
    try:
        fn()
    except (ConnectionError, InvokeError):
        return
    raise AssertionError("Access was granted")


def migration(path):
    with sqlite3.connect(path) as c:
        c.execute("CREATE TABLE unihashes_v2 (id INTEGER PRIMARY KEY, method TEXT, taskhash TEXT, unihash TEXT)")
        c.execute("INSERT INTO unihashes_v2 VALUES (1, 'm', 't', ?)", (digest("u"),))
    for _ in range(2):
        subprocess.run([BIN, "-d", path, "--migrate-only"], check=True)
    with sqlite3.connect(path) as c:
        assert c.execute("SELECT unihash,gc_mark FROM unihashes_v3").fetchall() == [(digest("u"), "")]
        assert c.execute("SELECT count(*) FROM hs_v2_backup").fetchone() == (1,)


def exercise(db):
    metrics = port()
    with ExitStack() as stack:
        enter = stack.enter_context
        writer = enter(server(db, "--metrics-bind", metrics, env=ADMIN))
        second = enter(server(db))
        reader = enter(server(db, "-r"))
        admin = enter(client(writer))
        user = admin.new_user("builder", ["@read", "@report"])
        guest = admin.new_user("developer", ["@read"])
        ro = enter(client(reader, guest))
        output = digest("output")

        def submit(i):
            with client([writer, second][i % 2], user) as c:
                return c.report_unihash(digest(str(i)), METHOD, output, digest("u" + str(i)))["unihash"]

        with ThreadPoolExecutor(12) as pool:
            winners = list(pool.map(submit, range(32)))
        assert len(set(winners)) == 1
        winner = winners[0]
        assert ro.get_taskhash(METHOD, digest("0"), True)["owner"] == "builder"
        assert ro.report_unihash("new", METHOD, output, digest("different"))["unihash"] == winner
        assert admin.get_unihash(METHOD, "new") is None
        denied(lambda: ro.new_user("attacker", ["@all"]))
        with client(writer, user) as old:
            assert old.get_unihash(METHOD, digest("1")) == winner
            fresh = admin.refresh_token(user["username"])
            denied(lambda: old.get_unihash(METHOD, digest("1")))
        with client(writer, fresh) as c:
            assert c.get_unihash(METHOD, digest("0")) == winner
        admin.gc_mark("release", {"method": METHOD})
        assert admin.gc_status()["keep"] == 32
        assert admin.gc_sweep("release")["count"] == 0
        for route in ("live", "ready", "metrics"):
            with urllib.request.urlopen(f"http://{metrics}/{route}", timeout=3) as response:
                assert response.status == 200
                if route == "metrics":
                    body = response.read()
                    assert b"hashserv_requests_total" in body and fresh["token"].encode() not in body
    with server(db) as restart, client(restart, fresh) as c:
        assert c.get_unihash(METHOD, digest("0")) == winner
        batch = [(METHOD, digest(str(i % 32))) for i in range(2048)]
        start = time.monotonic()
        assert c.get_unihash_batch(batch) == [winner] * len(batch)
        print("authenticated batched lookups/s", int(len(batch) / (time.monotonic() - start)))


def interoperability(path):
    reference = hashserv.create_server("127.0.0.1:0", str(path), admin_username="operator",
                                       admin_password=ADMIN["HASHSERVER_ADMIN_PASSWORD"], anon_perms=[])
    reference.serve_as_process()
    try:
        with client(reference.address) as admin:
            legacy = admin.new_user("legacy", ["@read", "@report"])
            admin.report_unihash("first", METHOD, digest("out"), digest("u"), {"PN":"existing"})
            before = admin.get_taskhash(METHOD, "first", True)
            assert before["unihash"] == digest("u") and before["PN"] == "existing"
            subscriber = admin.new_user("legacy-reader", ["@read"])
    finally:
        reference.process.terminate()
        reference.process.join(10)
    assert not reference.process.is_alive()
    # Follow the documented handover, including a second, idempotent migration.
    for _ in range(2):
        subprocess.run([BIN, "--migrate-only"], env={**os.environ, "HASHSERVER_DB": str(path)},
                       check=True, timeout=30)
    with server(path, "--no-migrate", "--anon-perms", "@none") as addr, client(addr, legacy) as c:
        after = c.get_taskhash(METHOD, "first", True)
        for key in ("taskhash", "method", "unihash", "outhash", "owner", "PN"):
            assert after[key] == before[key], key
        assert set(c.get_user()["permissions"]) == {"@read", "@report"}
        with client(addr) as operator:
            assert operator.get_user()["username"] == "operator"
        assert c.report_unihash("second", METHOD, digest("out"), digest("v"))["unihash"] == digest("u")
    with server(path, "--read-only", "--no-migrate") as readonly, client(readonly, subscriber) as ro:
        assert ro.get_user()["permissions"] == ["@read"]
        assert ro.get_unihash(METHOD, "first") == ro.get_unihash(METHOD, "second") == digest("u")
    reference = hashserv.create_server("127.0.0.1:0", str(path), anon_perms=[])
    reference.serve_as_process()
    try:
        with client(reference.address, legacy) as c:
            assert c.get_taskhash(METHOD, "second", True)["owner"] == "legacy"
    finally:
        reference.process.terminate()
        reference.process.join(10)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as name:
        directory = Path(name)
        migration(directory / "old.sqlite")
        interoperability(directory / "handover.sqlite")
        exercise(directory / "concurrent.sqlite")
        print("SQLite migration, rollback, restart and two-writer race passed")
        if "TEST_POSTGRES" in os.environ:
            exercise(os.environ["TEST_POSTGRES"])
            handover = os.environ.get("TEST_POSTGRES_HANDOVER", os.environ["TEST_POSTGRES"])
            upstream_url = handover.replace("postgres://", "postgresql+asyncpg://", 1)
            interoperability(upstream_url)
            print("PostgreSQL restart, two-writer race and SQLAlchemy handover passed")
