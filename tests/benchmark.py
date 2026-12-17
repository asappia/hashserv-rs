# SPDX-FileCopyrightText: 2026 Alessandro Sappia
# SPDX-License-Identifier: GPL-2.0-only
"""Compare three local servers with the unmodified BitBake client on Linux."""
import argparse
from contextlib import contextmanager, closing
from functools import partial
from itertools import permutations
import json
import math
import multiprocessing as mp
import os
from pathlib import Path
import platform
import random
import secrets
import sqlite3
import statistics
import subprocess
import tempfile
from time import perf_counter_ns

import hashserv
from integration import ADMIN, BIN, client, digest, server

PREVIOUS = Path(os.environ["PREVIOUS_SERVER"]).resolve()
METHOD = "oe.test"
SEED = 2048
BATCH = 64
CLIENTS = (1, 8)
# Calls per scenario across all clients, excluding warmup.
CASES = {"hit": 2048, "miss": 2048, "batch": 128, "report": 512}


@contextmanager
def reference(db, bootstrap=False):
    svc = hashserv.create_server(
        "127.0.0.1:0", db, anon_perms=[],
        admin_username="operator" if bootstrap else None,
        admin_password=ADMIN["HASHSERVER_ADMIN_PASSWORD"] if bootstrap else None,
    )
    proc = svc.serve_as_process()
    try:
        if not svc.address:
            raise RuntimeError("BitBake failed to bind")
        yield svc.address
    finally:
        proc.terminate()
        proc.join(10)
        if proc.is_alive():
            proc.kill()
            proc.join()
            raise RuntimeError("BitBake failed to stop")


@contextmanager
def database(directory, postgres, source=None):
    name = "bench_" + secrets.token_hex(8)
    if postgres:
        # Only the disposable loopback cluster created by the benchmark job.
        args = ["--template", source.rsplit("/", 1)[1]] if source else []
        subprocess.run(["createdb", *args, name], check=True)
        try:
            yield "postgresql+asyncpg://postgres:integration@127.0.0.1:5432/" + name
        finally:
            subprocess.run(["dropdb", name], check=True)
    else:
        path = str(Path(directory) / (name + ".sqlite"))
        if source:
            with closing(sqlite3.connect(source)) as src, closing(sqlite3.connect(path)) as dst:
                src.backup(dst)
        yield path


def mapping(i):
    return digest(f"task{i}"), METHOD, digest(f"out{i}"), digest(f"uni{i}")


def populate(db):
    with reference(db, bootstrap=True) as address, client(address) as admin:
        user = admin.new_user("builder", ["@read", "@report"])
        with client(address, user) as c:
            for i in range(SEED):
                args = mapping(i)
                if c.report_unihash(*args)["unihash"] != args[-1]:
                    raise ValueError("Unexpected seed mapping")
    return user


def operations(c, case, worker, users, count):
    # All inputs and expected replies are prepared before the barrier.
    rng = random.Random(1000 * users + worker)

    def lookup(hit):
        key = rng.randrange(SEED) + (0 if hit else SEED)
        task, method, _, uni = mapping(key)
        return (method, task), uni if hit else None

    for i in range(count):
        if case == "report":
            args = mapping(f"-new-{users}-{worker}-{i}")
            yield c.report_unihash, args, args[-1]
        elif case == "batch":
            queries, expected = zip(*(lookup(j % 4 != 0) for j in range(BATCH)))
            yield c.get_unihash_batch, (queries,), list(expected)
        else:
            args, expected = lookup(case == "hit")
            yield c.get_unihash, args, expected


def init_worker(barrier):
    global gate
    gate = barrier


def run_client(address, user, users, case, worker):
    warm = 2 if case == "batch" else 16
    count = CASES[case] // users
    with client(address, user) as c:
        work = list(operations(c, case, worker, users, warm + count))
        samples = []
        for i, (fn, args, expected) in enumerate(work):
            if i == warm:
                gate.wait(timeout=90)
                start = perf_counter_ns()
            before = perf_counter_ns()
            result = fn(*args)
            after = perf_counter_ns()
            value = result["unihash"] if case == "report" else result
            if value != expected:
                raise ValueError(f"Unexpected {case} response at {worker}/{i}")
            if i >= warm:
                samples.append(after - before)
        # Do not let verification or disconnects overlap another worker's timer.
        gate.wait(timeout=90)
        if case == "report":
            batch = [(METHOD, args[0]) for _, args, _ in work]
            if c.get_unihash_batch(batch) != [item[2] for item in work]:
                raise ValueError("Written mappings failed readback")
        return start, after, samples


def measure(address, user, users, pool, case):
    results = pool.starmap(run_client, [(address, user, users, case, i) for i in range(users)],
                           chunksize=1)
    elapsed = (max(r[1] for r in results) - min(r[0] for r in results)) / 1e9
    times = sorted(t for _, _, samples in results for t in samples)
    if len(times) != CASES[case]:
        raise ValueError("Incomplete sample")
    ops = len(times) * (BATCH if case == "batch" else 1)
    return dict(clients=users, case=case, operations=ops, seconds=elapsed,
                ops_s=ops / elapsed, p50_ms=statistics.median(times) / 1e6,
                p95_ms=times[math.ceil(.95 * len(times)) - 1] / 1e6,
                p99_ms=times[math.ceil(.99 * len(times)) - 1] / 1e6)


def compare(directory, postgres, rounds):
    ctx = mp.get_context("spawn")
    with database(directory, postgres) as template:
        user = populate(template)
        variants = [("Python", reference), ("1.0.2", partial(server, binary=PREVIOUS)), ("Current", server)]
        orders = list(permutations(variants))
        for index in range(rounds):
            for label, start in orders[index % len(orders)]:
                with database(directory, postgres, template) as db, start(db) as address:
                    for users in CLIENTS:
                        with ctx.Pool(users, init_worker, (ctx.Barrier(users),)) as pool:
                            for case in CASES:
                                result = measure(address, user, users, pool, case)
                                yield dict(server=label, trial=index + 1, **result)


def summary(rows):
    lines = ["| Clients | Case | Python ops/s | 1.0.2 ops/s | Current ops/s | vs 1.0.2 | Python p95 ms | 1.0.2 p95 ms | Current p95 ms |",
             "|---:|---|---:|---:|---:|---:|---:|---:|---:|"]
    for users in CLIENTS:
        for case in CASES:
            group = [r for r in rows if r["case"] == case and r["clients"] == users]

            def median(label, field):
                return statistics.median(r[field] for r in group if r["server"] == label)

            labels = ("Python", "1.0.2", "Current")
            py, prev, rs = (median(label, "ops_s") for label in labels)
            p, old, r = (median(label, "p95_ms") for label in labels)
            lines.append(f"| {users} | {case} | {py:.0f} | {prev:.0f} | {rs:.0f} | {rs/prev-1:+.1%} "
                         f"| {p:.3f} | {old:.3f} | {r:.3f} |")
    return "\n".join(lines)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rounds", type=int, choices=range(1, 11), default=6)
    parser.add_argument("--postgres", action="store_true", help="use disposable CI PostgreSQL")
    args = parser.parse_args()
    engine = "postgres" if args.postgres else "sqlite"
    if args.postgres:
        os.environ.update(PGHOST="127.0.0.1", PGPORT="5432", PGUSER="postgres",
                          PGPASSWORD="integration", PGDATABASE="postgres")
    baseline = subprocess.check_output([PREVIOUS, "--version"], text=True).strip()
    if baseline != "hashserv-rs 1.0.2" or PREVIOUS.samefile(BIN):
        raise ValueError("PREVIOUS_SERVER must point to a separate 1.0.2 executable")
    info = dict(previous=baseline, database=engine, commit=os.environ.get("GITHUB_SHA"),
                bitbake=hashserv.__version__, python=platform.python_version(),
                rust=subprocess.check_output([BIN, "--version"], text=True).strip(),
                cpus=len(os.sched_getaffinity(0)), rounds=args.rounds, seed_rows=SEED, batch=BATCH)
    print(info, flush=True)
    output = Path("target/benchmark")
    output.mkdir(parents=True, exist_ok=True)
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for row in compare(tmp, args.postgres, args.rounds):
            print(json.dumps(row), flush=True)
            rows.append(row)
    (output / f"{engine}.json").write_text(json.dumps(dict(info=info, runs=rows), indent=2) + "\n")
    report = (f"## {engine} · {args.rounds} rounds · {info['rust']} vs {baseline} vs BitBake {info['bitbake']}\n\n"
              "Median throughput and median run p95. Batch throughput counts keys, latency covers "
              "one complete 64-key call. All replies checked.\n\n" + summary(rows) + "\n")
    print(report)
    (output / f"{engine}.md").write_text(report)
