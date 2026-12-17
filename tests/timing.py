# SPDX-FileCopyrightText: 2026 Alessandro Sappia
# SPDX-License-Identifier: GPL-2.0-only
"""Coarse regression guard for our optimized executable and disposable CI databases only."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hmac
import json
import os
from pathlib import Path
import random
import secrets
import socket
import sqlite3
import statistics
import subprocess
import tempfile
import time

BIN = Path("target/release/hashserv-rs").resolve()
PG = "postgres://postgres:integration@127.0.0.1:5432/hashserv"
ROUNDS = 16


def measure(db, backend):
    key, token = secrets.token_hex(32), secrets.token_hex(32)
    env = {**os.environ, "HASHSERVER_ADMIN_USER": "operator",
           "HASHSERVER_ADMIN_PASSWORD": token, "HS_DEVICE_KEY": key, "TOKIO_WORKER_THREADS": "2"}
    with subprocess.Popen([BIN, "--database", db, "--mixed-auth", "--bind", "127.0.0.1:0"],
                          stdout=subprocess.PIPE, text=True, env=env) as proc:
        try:
            host, port = proc.stdout.readline().strip().split(":")
            assert host == "127.0.0.1"
            mac = hmac.digest(key.encode(), b"hashserv-rs/device/v1\0dev-real\0" + token.encode(), "sha256")
            verifier = base64.b64encode(mac).decode()
            now = int(time.time())
            fixture = f"""
                INSERT INTO hs_grants(subject,checked) VALUES('ci',{now});
                INSERT INTO hs_devices(username,subject,label,verifier,expires,revoked)
                  VALUES('dev-real','ci','a','{verifier}',{now + 600},0),
                        ('dev-gone','ci','b','{verifier}',{now + 600},1);
            """
            if backend == "PostgreSQL":
                subprocess.run(["psql", "-X", "-v", "ON_ERROR_STOP=1", PG], input=fixture,
                               text=True, check=True, stdout=subprocess.DEVNULL)
            else:
                with sqlite3.connect(db) as conn:
                    conn.executescript(fixture)

            def check(case):
                name, position = case
                attempt = token if position is None else token[:position] + "x" + token[position + 1:]
                request = json.dumps({"auth": {"username": name, "token": attempt}}).encode()
                with socket.create_connection((host, int(port)), timeout=5) as sock, sock.makefile("rb") as stream:
                    sock.sendall(b"OEHASHEQUIV 1.1\nneeds-headers: true\n\n")
                    assert stream.readline() == b"\n"
                    start = time.perf_counter_ns()
                    sock.sendall(request + b"\n")
                    reply = stream.readline()
                    elapsed = (time.perf_counter_ns() - start) / 1e6
                    obj = json.loads(reply)
                    if position is None:
                        assert obj["result"] is True
                    else:
                        assert obj == {"invoke-error": {"message": "Unable to authenticate as " + name}}
                        assert elapsed >= 990, "login rejection returned early"
                    return elapsed, len(reply)

            for name in ("operator", "dev-real"):
                check((name, None))
            cases = [(name, pos) for name in ("operator", "dev-real") for pos in (0, 32, 63)]
            cases += [("notfound", 0), ("dev-none", 0), ("dev-gone", 0)]
            samples = {case: [] for case in cases}
            sizes = set()
            rng = random.Random(101)
            with ThreadPoolExecutor(len(cases)) as pool:
                for n in range(ROUNDS + 1):
                    rng.shuffle(cases)
                    for case, (elapsed, size) in zip(cases, pool.map(check, cases)):
                        sizes.add(size)
                        if n:
                            samples[case].append(elapsed)
            assert len(sizes) == 1, "unequal rejection lengths for equal-length names"
            medians = list(map(statistics.median, samples.values()))
            spread = max(medians) - min(medians)
            # Resample whole rounds to preserve shared scheduler noise between cases.
            bootstrap = []
            for _ in range(1000):
                indexes = rng.choices(range(ROUNDS), k=ROUNDS)
                resampled = [statistics.median(row[i] for i in indexes) for row in samples.values()]
                bootstrap.append(max(resampled) - min(resampled))
            bootstrap.sort()
            print(f"{backend}: {ROUNDS} rounds x {len(cases)} cases; median range "
                  f"{min(medians):.3f}..{max(medians):.3f} ms; spread {spread:.3f} ms; "
                  f"bootstrap p2.5..p97.5 {bootstrap[25]:.3f}..{bootstrap[974]:.3f} ms; "
                  f"response {sizes.pop()} bytes", flush=True)
            assert spread < 5, "review failure timing or runner noise"
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        measure(str(Path(tmp) / "fixture.db"), "SQLite")
    if os.environ.get("GITHUB_ACTIONS") == "true":
        measure(PG, "PostgreSQL")
