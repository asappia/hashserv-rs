# hashserv-rs

A Rust implementation of BitBake hash equivalence, under development. The project aims to let existing BitBake clients access a shared cache using individual credentials issued through a SAML portal.

**Current status** — Local prototype. The Rust library models canonical hash selection. A single-connection TCP example exercises a subset of `OEHASHEQUIV 1.1`. All data is in memory. Authentication, durable storage, WebSockets and the portal are planned.

## Try the prototype

Use a Rust toolchain with Cargo and a separate checkout of [BitBake 2.20.0](https://github.com/openembedded/bitbake/tree/7f7ae8cd58993a389adbd130b07ea5de8415d2f9). On Linux, run from this directory with the checkout in `../bitbake`.

```sh
cargo test --all-targets
cargo build --example loopback
export PYTHONPATH="$PWD/../bitbake/lib"
python3 tests/client_smoke.py
python3 tests/client_smoke.py --binary target/debug/examples/loopback
```

The first Python invocation starts upstream Hashserv. The second starts the Rust example. Both use the same unmodified client and check reader and writer behavior. Each process binds a random port on IPv4 loopback.

For a manual check, start `cargo run --example loopback`. Copy the printed address into `bitbake-hashclient --no-netrc --address HOST:PORT ping`. The example exits after one connection. Add `-- --writer` to enable ephemeral writes.

**Use only synthetic data in a local test environment.** The example has no authentication or TLS. Never expose it to other machines, use real tokens or point a production build at it.

## Current coverage

| Area | Prototype behavior |
|---|---|
| Mapping | The first mapping for a task wins. Tasks with equivalent output share a unihash within a method. |
| Reader | A report resolves a known output or echoes the proposed unihash. It never creates a mapping. |
| TCP example | Greeting, headers, ping, basic get, get-stream, exists-stream, report and writer-only report-equiv |
| Limitations | Single connection, no large-message chunking, no full metadata, no native user management or upstream backfill |
| Target | [26-command reference inventory](compat/Protocol_matrix.csv) and [acceptance criteria](compat/Acceptance.md) |

## Deployment design

```mermaid
flowchart TD
  E["Microsoft Entra ID"] -->|SAML| B["Identity broker"]
  B -->|OIDC| P["Rust credential portal"]
  P -->|One-time display| D["Developer"]
  P --> I["Identity database"]
  E -->|Graph| S["Directory sync"]
  S -->|Revoke| I
  D -->|BitBake over WSS| R["Reader"]
  C["CI runners"] -->|Private WSS| W["Writer"]
  I -.-> R
  I -.-> W
  R -->|Read| DB["Hash database"]
  W -->|Report| DB
```

The [architecture](compat/Architecture.md) describes the proposed production services. The [compatibility kit](compat/README.md) includes a reproducible Python baseline. Its recorded results cover the upstream server only.

## Roadmap

1. Complete message framing, metadata and transport tests against pinned BitBake clients.
2. Add SQLite and PostgreSQL adapters, transactions, backfill and garbage collection.
3. Match the native credential API and enforce separate reader and writer permissions.
4. Add the SAML portal, per-device tokens and revocation of active sessions.
5. Verify real builds, load, migration and rollback before a production release.

This is an independent project. No upstream source or production credentials are bundled.

## License

[GNU General Public License version 2 only](LICENSE) (GPL-2.0-only).
