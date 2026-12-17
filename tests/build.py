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
        self.address = self.enterContext(server(self.db, "--anon-perms", "@read,@report"))

    def run_bitbakecmd(self, *args, **kwargs):
        assert kwargs["extraenv"]["BB_HASHSERVE"] == "auto"
        kwargs["extraenv"]["BB_HASHSERVE"] = self.address
        return super().run_bitbakecmd(*args, **kwargs)

    def tearDown(self):
        with sqlite3.connect(self.db) as db:
            assert db.execute("SELECT count(*) FROM outhashes_v2").fetchone()[0] > 0


if __name__ == "__main__":
    os.environ["PATH"] = str(Path(hashserv.__file__).resolve().parents[2] / "bin") + ":" + os.environ["PATH"]
    tests = unittest.TestSuite(Builds(n) for n in (
        "test_hashserv_single", "test_hashserv_double", "test_hashserv_multiple_setscene"))
    result = unittest.TextTestRunner(verbosity=2,buffer=True).run(tests)
    raise SystemExit(0 if result.wasSuccessful() and not result.skipped else 1)
