"""Run upstream client, transport and command line tests against Rust processes."""
import os
from pathlib import Path
import selectors
import signal
import sqlite3
import time
import subprocess
import tempfile
import threading
import traceback
from types import SimpleNamespace
import unittest

import bb
import hashserv.tests as suite

BINARY = Path("target/debug/hashserv-rs").resolve()
suite.bb = bb
suite.Client = suite.create_client


class RustProcess(subprocess.Popen):
    """The upstream shutdown assertions expect the multiprocessing API."""

    def join(self, timeout):
        self.wait(timeout=timeout)
        if self.returncode not in (0, -signal.SIGTERM):
            raise AssertionError(f"unexpected startup exit {self.returncode}")

    @property
    def exitcode(self):
        return self.poll()


def stop(self, server):
    if server and server.process.poll() is None:
        server.process.terminate()
        server.process.wait(timeout=10)
    if server:
        server.process.stdout.close()


def start(self, dbpath=None, upstream=None, read_only=False, prefunc=None,
          anon_perms=suite.DEFAULT_ANON_PERMS, admin_username=None, admin_password=None, addr=None):
    # The stock Unix client uses process-wide chdir for long socket names.
    # Restore the runner directory after its threads join, before the upstream
    # fixture removes the temporary socket directory.
    self.addCleanup(os.chdir, os.getcwd())
    self.server_index += 1
    addr = addr or self.get_server_addr(self.server_index)
    if isinstance(self, suite.TestHashEquivalenceUnixServer):
        # Each client temporarily enters the socket directory, connects by
        # basename and restores cwd. Give all 100 threads the same initial cwd
        # so one thread's restore cannot invalidate another thread's connect.
        os.chdir(os.path.dirname(addr.removeprefix("unix://")))
    dbpath = dbpath or self.make_dbpath()
    args = [BINARY, "-d", dbpath, "-b", addr, "--anon-perms", ",".join(anon_perms) or "@none"]
    if upstream:
        args += ["-u", upstream]
    if read_only:
        args += ["-r"]
    env = dict(os.environ, TOKIO_WORKER_THREADS="2")
    if admin_username:
        env.update(HASHSERVER_ADMIN_USER=admin_username, HASHSERVER_ADMIN_PASSWORD=admin_password)
    if prefunc is not None:
        # Hold the actual Rust service inside schema initialization. The Python
        # fixture uses a multiprocessing hook to gate entry to its event loop.
        lock = sqlite3.connect(dbpath)
        self.addCleanup(lock.close)
        lock.execute("BEGIN EXCLUSIVE")
    proc = RustProcess(args, stdout=subprocess.PIPE, text=True, env=env)
    server = SimpleNamespace(dbpath=dbpath, process=proc)
    self.addCleanup(self.stop_server, server)
    if prefunc is not None:
        deadline = time.monotonic() + 3
        while proc.poll() is None and time.monotonic() < deadline:
            if any(fd.resolve() == Path(dbpath).resolve() for fd in Path(f"/proc/{proc.pid}/fd").iterdir()):
                return server
            time.sleep(0.005)
        raise RuntimeError("Rust server did not enter database startup")
    with selectors.DefaultSelector() as sel:
        sel.register(proc.stdout, selectors.EVENT_READ)
        if not sel.select(timeout=15):
            raise TimeoutError("no address from server")
        server.address = proc.stdout.readline().strip()
        if not server.address:
            raise RuntimeError("server failed to start")
    return server


if __name__ == "__main__":
    suite.HashEquivalenceTestSetup.start_server = start
    suite.HashEquivalenceTestSetup.stop_server = stop
    tests = unittest.TestSuite()
    for cls in (suite.TestHashEquivalenceTCPServer, suite.TestHashEquivalenceUnixServer,
                suite.TestHashEquivalenceWebsocketServer, suite.TestHashEquivalenceUnixServerLongPath,
                suite.TestHashEquivalenceClient):
        for name in unittest.defaultTestLoader.getTestCaseNames(cls):
            tests.addTest(cls(name))
    # unittest does not propagate exceptions raised by stress workers.
    worker_errors = []
    def worker_failure(args):
        worker_errors.append("".join(traceback.format_exception(
            args.exc_type, args.exc_value, args.exc_traceback)))
        threading.__excepthook__(args)

    threading.excepthook = worker_failure
    with tempfile.TemporaryDirectory() as work:
        original = os.getcwd()
        os.chdir(work)
        result = unittest.TextTestRunner(verbosity=2, buffer=True).run(tests)
        os.chdir(original)
    if worker_errors:
        raise RuntimeError("Uncaught worker errors\n" + "\n".join(worker_errors))
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped and result.testsRun >= 160 else 1)
