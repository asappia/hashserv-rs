"""Run the same assertions against the BitBake reference or Rust loopback fixture."""
import argparse
import contextlib
import hashlib
import ipaddress
import selectors
import subprocess
import tempfile
from pathlib import Path

import hashserv


@contextlib.contextmanager
def fixture(binary, reader):
    if binary is None:
        with tempfile.TemporaryDirectory() as work:
            db = str(Path(work) / "test.sqlite")
            server = hashserv.create_server("127.0.0.1:0", db, read_only=reader)
            server.serve_as_process()
            try:
                yield server.address
            finally:
                server.process.terminate()
                server.process.join(5)
        return
    args = [str(binary.resolve(strict=True))]
    if not reader:
        args.append("--writer")
    with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                if not selector.select(timeout=10):
                    raise TimeoutError("No address from loopback fixture")
            endpoint = proc.stdout.readline().strip()
            host, port = endpoint.rsplit(":", 1)
            if not ipaddress.ip_address(host).is_loopback or not 1 <= int(port) <= 65535:
                raise ValueError("Expected a loopback address")
            yield endpoint
            if proc.wait(timeout=5):
                raise RuntimeError("Fixture returned a nonzero exit code")
        finally:
            if proc.poll() is None:
                proc.kill()


def check(binary, reader):
    method = "smoke.v1"
    t1, t2, t3, o1, o2, u1, u2 = [
        hashlib.sha256(bytes([i])).hexdigest() for i in range(7)
    ]
    with fixture(binary, reader) as addr, hashserv.create_client(addr) as client:
        assert client.ping()["alive"]
        assert client.get_taskhash(method, t1) is None
        assert client.report_unihash(t1, method, o1, u1)["unihash"] == u1
        if reader:
            assert client.report_unihash(t2, method, o1, u2)["unihash"] == u2
            assert client.get_unihash(method, t1) is None
            assert not client.unihash_exists(u1)
        else:
            assert client.report_unihash(t2, method, o1, u2)["unihash"] == u1
            assert client.report_unihash(t2, method, o2, u2)["unihash"] == u1
            requests = [(method, t) for t in (t2, t3, t1, t2)]
            assert client.get_unihash_batch(requests) == [u1, None, u1, u1]
            assert client.unihash_exists_batch([u1, u2]) == [True, False]
            assert client.report_unihash_equiv(t3, method, u2)["unihash"] == u2
            assert client.get_taskhash(method, t3)["unihash"] == u2
            assert client.get_unihash("other", t3) is None
        assert client.ping()["alive"]
    print("Passed", "reader" if reader else "writer", binary or "Python reference")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable Python assertions for this test")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="Path to the Rust loopback example")
    args = parser.parse_args()
    for read_only in (True, False):
        check(args.binary, read_only)
