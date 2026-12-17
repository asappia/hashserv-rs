# Test inventory

The workflow in [.github/workflows/ci.yml](../.github/workflows/ci.yml) is the executable test plan. Use only disposable databases. The database tests create users, update grants, delete mappings and run garbage collection. TEST_POSTGRES must name a fresh test database. CI also sets TEST_POSTGRES_HANDOVER to a second empty database so BitBake creates the original PostgreSQL schema itself.

| Test | What it checks |
|---|---|
| cargo test --locked --workspace --all-targets --all-features | Rust module tests for storage, credentials, login, the portal API, CLI validation, RPC, upstream caching and the wire protocol, plus integration tests in equivalence.rs |
| [unit-coverage.sh](unit-coverage.sh) | Line, function and region coverage of production Rust source when only library and binary unit tests run |
| [upstream.py](upstream.py) | 160 upstream test instances across TCP, Unix, long socket paths, WS and bitbake-hashclient. Covers the 400-request latency proxy, upstream restart and loss, stream ordering, auth and GC |
| [build.py](build.py) | Three BitBake runqueue cases with the original TestEquivHash signature handler, local sample recipes, forced rebuilds and setscene. Requires actual rows in the Rust database |
| [traefik.py](traefik.py) | Official Traefik on loopback, IPv6 client and IPv4 proxy connection, trusted forwarded address, WebSocket upgrade, BitBake login, report and batch lookup |
| [protocol.py](protocol.py) | IPv4, IPv6, optional response headers, invalid greeting, chunk boundaries, Unicode metadata, repeated mode transitions and stats |
| [integration.py](integration.py) | SQLite v2 upgrade. Original Python-created SQLite and PostgreSQL schemas, repeated explicit migration, native administrator and reader credentials, metadata comparison and Python/Rust/Python handover. SQLite and PostgreSQL restarts, two-writer races, independent read-only service, rotation and timed 2,048-query batches |
| [revocation.py](revocation.py) | Paused upstream responses across two processes on SQLite and PostgreSQL. Checks native deletion, rotation and permission changes, device revocation, grant removal, blocked lookups and successful controls |
| [quotas.py](quotas.py) | Two Rust processes and the original client share an allowance in SQLite and PostgreSQL. A concurrent loser leaves no mapping, a duplicate is free, rotation retains usage and a second account can publish |
| [timing.py](timing.py) | Release build on loopback. Checks native and managed failure messages, lengths, delay and median spread over 16 interleaved rounds of nine synthetic cases on each database |
| [portal.py](portal.py) | Browser login API with a local RSA signing key and HTTP fixtures for OIDC, SCIM and the policy service. Incorrect nonce, subject, issuer, audience, authorized party, signature, expiration, replay, CSRF and stale directory data. Admin and Publisher permissions, write scope, demotion, aggregate statistics, mixed and isolated endpoints, WSS, 90- and 100-day lifetimes, rotation, persistent revocation, rate and retention limits, wrong-state recovery and separate clients behind an ingress |
| [responsive.py](responsive.py) | Chrome renders the shipped assets at 320, 390, 768 and 1440 CSS pixels with synthetic device data. Role assignment, hash inventory, scope selection, create, copy, dismiss, rotate, revoke, wrapping and minimum control height are checked. Screenshots are uploaded as an artifact |
| [container.sh](container.sh) | Built-in version, nonroot UID, read-only filesystem, temporary SQLite migration, CA bundle, license, missing shell and package managers, release input comparison and archive checksum |
| [helm.sh](helm.sh), [render.py](render.py), [cluster.py](cluster.py) | Strict lint, digest selection for all workloads, nonroot settings, rejected invalid mode configuration, rendered TLS and portal settings, single and split deployments in kind, a shared persistent database and checks of Application Gateway and Traefik manifests, network policies, loopback probes, role isolation, replica counts and portal-only deployment templates |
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

## Comparing server performance

Run [BitBake performance comparison](../.github/workflows/benchmark.yml) from Actions. The job compares the stock Python implementation, the pinned Rust 1.0.2 image and an optimized build of the checked-out revision. Each of six rounds uses a different server order and separate copies of the same seeded database. One and eight authenticated native clients verify every reply over loopback TCP. The job publishes results for SQLite and PostgreSQL, raw JSON and environment details in the `bitbake-performance` artifact. Batch throughput counts keys. Batch p95 covers the entire 64-key call. Hosted runner measurements include client overhead and should be repeated on representative hardware before sizing a cluster.

To try SQLite locally, use the same BitBake checkout in PYTHONPATH as the workflow and set PREVIOUS_SERVER to the 1.0.2 executable. Run `cargo build --release --locked --bin hashserv-rs` followed by `RUST_SERVER=target/release/hashserv-rs python3 tests/benchmark.py`. Use the PostgreSQL mode only with the disposable CI cluster.
