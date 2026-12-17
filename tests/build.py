"""Use BitBake's real scheduler, runqueue fixtures and TestEquivHash signature handler."""
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from bb.tests.runqueue import RunQueueTests
import hashserv
from integration import server


class Builds(RunQueueTests):
    def setUp(self):
        dbdir = tempfile.TemporaryDirectory()
        self.addCleanup(dbdir.cleanup)
        self.db = Path(dbdir.name) / "build.sqlite"
        # These local synthetic tasks need to contact the loopback server.
        # Scope the network flag to the fixture. GitHub-hosted Ubuntu runners
        # cannot create BitBake's per-task user/network namespaces.
        self.fixture = Path(dbdir.name) / "runqueue-network.conf"
        self.fixture.write_text("".join(
            f'do_{task}{suffix}[network] = "1"\n'
            for task in self.alltasks + ["populate_lic"] for suffix in ("", "_setscene")))
        self.address = self.enterContext(server(self.db, "--anon-perms", "@read,@report"))

        # bitbake-worker resets BB_HASHSERVE to the cooker's auto-server
        # address (None with a direct endpoint). Keep the endpoint visible
        # to the fixture's stamptask() guard via a recipe-level setting.
        for recipe in ("a1", "b1", "e1"):
            (Path(dbdir.name) / f"{recipe}.bbappend").write_text(
                f'BB_HASHSERVE = "{self.address}"\n')
        with self.fixture.open("a") as config:
            config.write(f'EXTRA_BBFILES = "{dbdir.name}/*.bbappend"\n')

    def run_bitbakecmd(self, cmd, *args, **kwargs):
        assert kwargs["extraenv"]["BB_HASHSERVE"] == "auto"
        kwargs["extraenv"] = dict(kwargs["extraenv"], BB_HASHSERVE=self.address)
        return super().run_bitbakecmd([cmd[0], "-R", str(self.fixture), *cmd[1:]], *args, **kwargs)

    def tearDown(self):
        with sqlite3.connect(self.db) as db:
            assert db.execute("SELECT count(*) FROM outhashes_v2").fetchone()[0] > 0


if __name__ == "__main__":
    os.environ["PATH"] = str(Path(hashserv.__file__).resolve().parents[2] / "bin") + ":" + os.environ["PATH"]
    tests = unittest.TestSuite(Builds(n) for n in (
        "test_hashserv_single", "test_hashserv_double", "test_hashserv_multiple_setscene"))
    result = unittest.TextTestRunner(verbosity=2,buffer=True).run(tests)
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
