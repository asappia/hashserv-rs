#!/usr/bin/env python3
"""Run selected upstream tests in an isolated directory. No non-local targets."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
import bb
import hashserv
import hashserv.tests as tests

def main():
    print("Reference", hashserv.__version__, "Python",sys.version.split()[0],flush=True)
    # In this checkout tests.py references bb.asyncrpc in cleanup and in
    # the latency proxy without binding bb. Supply the missing module name.
    if "bb" not in vars(tests):
        tests.bb = bb
        print("Runner supplied the missing bb import in hashserv.tests.",flush=True)
    suite = unittest.TestSuite()
    for test in (tests.TestHashEquivalenceTCPServer,tests.TestHashEquivalenceWebsocketServer):
        for name in unittest.defaultTestLoader.getTestCaseNames(test):
            if name not in {"test_stress","test_slow_server_start"}:
                suite.addTest(test(name))
    cwd=Path.cwd()
    with tempfile.TemporaryDirectory(prefix="reference-") as work:
        try:
            os.chdir(work)
            result=unittest.TextTestRunner(verbosity=2).run(suite)
        finally:
            os.chdir(cwd)
    return 0 if result.wasSuccessful() and not result.skipped and result.testsRun==89 else 1

if __name__=="__main__":
    raise SystemExit(main())
