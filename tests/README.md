# Test inventory

The workflow in [.github/workflows/ci.yml](../.github/workflows/ci.yml) is the executable test plan. Use only disposable databases. The database tests create users, update grants, delete mappings and run garbage collection. TEST_POSTGRES must name a fresh test database. CI also sets TEST_POSTGRES_HANDOVER to a second empty database so BitBake creates the original PostgreSQL schema itself.

| Test | What it checks |
|---|---|
| cargo test --locked --workspace --all-targets --all-features | Rust module tests for storage, credentials, login, the portal API, CLI validation, RPC, upstream caching and the wire protocol, plus integration tests in equivalence.rs |
| [unit-coverage.sh](unit-coverage.sh) | Line, function and region coverage of production Rust source when only library and binary unit tests run |
| [upstream.py](upstream.py) | 160 upstream test instances across TCP, Unix, long socket paths, WS and bitbake-hashclient. Covers the 400-request latency proxy, upstream restart and loss, stream ordering, auth and GC |
| [build.py](build.py) | Three BitBake runqueue cases with the original TestEquivHash signature handler, local sample recipes, forced rebuilds and setscene. Requires actual rows in the Rust database |
| [protocol.py](protocol.py) | IPv4, IPv6, optional response headers, invalid greeting, chunk boundaries, Unicode metadata, repeated mode transitions and stats |
| [integration.py](integration.py) | SQLite v2 upgrade. Original Python-created SQLite and PostgreSQL schemas, repeated explicit migration, native administrator and reader credentials, metadata comparison and Python/Rust/Python handover. SQLite and PostgreSQL restarts, two-writer races, independent read-only service, rotation and timed 2,048-query batches |
| [quotas.py](quotas.py) | Two Rust processes and the original client share an allowance in SQLite and PostgreSQL. A concurrent loser leaves no mapping, a duplicate is free, rotation retains usage and a second account can publish |
| [timing.py](timing.py) | Release build on loopback. Checks native and managed failure messages, lengths, delay and median spread over 16 interleaved rounds of nine synthetic cases on each database |
| [portal.py](portal.py) | Browser login API with a local RSA signing key and HTTP fixtures for OIDC, SCIM and the policy service. Incorrect nonce, subject, issuer, audience, authorized party, signature, expiration, replay, CSRF and stale directory data. Admin and Publisher permissions, write scope, demotion, aggregate statistics, mixed and isolated endpoints, WSS, 90- and 100-day lifetimes, rotation and persistent revocation |
| [responsive.py](responsive.py) | Chrome renders the shipped assets at 320, 390, 768 and 1440 CSS pixels with synthetic device data. Role assignment, hash inventory, scope selection, create, copy, dismiss, rotate, revoke, wrapping and minimum control height are checked. Screenshots are uploaded as an artifact |
| [container.sh](container.sh) | Built-in version, nonroot UID, read-only filesystem, temporary SQLite migration, CA bundle, license, missing shell and package managers, release input comparison and archive checksum |
| [helm.sh](helm.sh), [render.py](render.py), [cluster.py](cluster.py) | Strict lint, digest selection for all workloads, nonroot settings, rejected invalid mode configuration, rendered TLS and portal settings, single and split deployments in kind, a shared persistent database and checks of custom ingress, role isolation, replica counts and portal-only deployment templates |
| [compat](../compat/) | Original BitBake client, native .netrc and certificate-verified WSS gateway tests with pinned 2.20.0 and 2.8.1 checkouts |

The upstream launcher redirects start and stop operations to Rust processes, supplies the missing bb import and binds the stress helper to the upstream client factory. The startup test blocks the Rust binary inside database initialization with an exclusive SQLite lock in place of the Python multiprocessing pre-start hook. The 100-thread stress case runs on TCP, Unix and WebSocket. The runner starts Unix clients in the socket directory so that concurrent changes of the process working directory in BitBake cannot disrupt connections by basename. Uncaught exceptions on worker threads fail CI. The CLI stress case is independent. The runqueue adapter changes BB_HASHSERVE to the disposable Rust listener and sets network flags only on synthetic fixture tasks so they can contact the server on hosted runners. It keeps the upstream task-list assertions.

CI uses real clients, sockets, database engines and Kubernetes. Local identity fixtures exercise the OIDC, SCIM and policy interfaces. Before a production change, use the real SSO and access services, certificates and group policy, and run clean and incremental builds of the actual Yocto image. Benchmark against representative traffic and test backup restore with a production-sized copy. [Acceptance.md](../compat/Acceptance.md) is the broader staging checklist.

## Rust checks and unit coverage

Run the same checks as CI from the repository root.

```sh
rustup component add rustfmt clippy llvm-tools-preview
cargo fmt --all -- --check
cargo test --locked --workspace --all-targets --all-features
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
bash tests/unit-coverage.sh
```

The coverage script requires Bash and jq. It instruments workspace crates, runs only the library and binary unit-test harnesses and merges their LLVM profiles. The denominator includes production code in src, including modules that receive no hits. Keep unit tests in separate tests.rs files so their own assertions stay out of the counts.

The Rust module tests use an isolated in-memory SQLite database per fixture. They exercise the real migrations, transactions, token and role checks, and HTTP handlers. Local test servers stand in for the identity provider, policy service, SCIM directory and BitBake upstream. The login tests generate an ephemeral RSA key per test process. No external account, credentials or running database is required.

CI uploads the report before checking the 80% minimum for total Rust line coverage. The CI job summary shows per-file totals. Download the unit-coverage artifact or open target/unit-coverage/html/index.html locally for the line-by-line report. The artifact also contains report.txt and summary.json. These figures exclude the five integration tests in tests/equivalence.rs, the Python suites, upstream BitBake and the browser and cluster tests. Stable line and region counts do not measure branch coverage.

## Release benchmark

[BitBake performance comparison](../.github/workflows/benchmark.yml) compares
the published hashserv-rs 1.0.1 binary with the upstream BitBake 2.20.0 Python
server. The job pulls from GHCR without credentials and checks the release
digest. Both processes run directly on one Linux runner with the same TCP
loopback, PostgreSQL instance and unmodified Python client. The benchmark
can be run manually from Actions once on the default branch. It also runs
on branch pushes that change the workflow or benchmark. It has no write
permissions and never promotes a build.

For a local SQLite run, set PYTHONPATH to the pinned BitBake lib directory,
use the Python dependencies from the workflow and run the following command.

```sh
RUST_SERVER=target/release/hashserv-rs python3 tests/benchmark.py
```

Use `--postgres` only in the disposable CI environment. It creates and
drops temporary databases in the job's loopback PostgreSQL cluster.
Each server starts from a separate copy of the same Python-created
database with 2,048 mappings. Native clients have read and report permissions.
Each client uses its own process and persistent connection. A barrier after
warmup excludes startup, login, migration and data preparation. Four paired
trials alternate which server runs first. Each trial measures the following
fixed total work at one and eight concurrent clients.

| Case | Work per concurrency level |
|---|---|
| hit, miss | 2,048 single lookups each, all present or all absent |
| batch | 128 calls of 64 keys, 75% present, 8,192 keys total |
| report | 512 distinct new mappings, followed by untimed readback |

Every response is checked. A mismatch fails the job. Throughput divides
completed keys or reports by elapsed wall time across clients. Batch latency
measures the entire call. The summary compares medians across runs and the
artifact contains individual runs with p50, p95, p99 and environment details.
These are warm, small-dataset client measurements including database and
protocol costs. SQLite uses each server's own durability defaults. Runner
load, real network latency, TLS, different datasets and Yocto cache hits
can change the ratios. Timing alone never fails the compatibility suite.
