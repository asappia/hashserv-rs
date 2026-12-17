# hashserv-rs

[![Compatibility](https://github.com/asappia/hashserv-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/asappia/hashserv-rs/actions/workflows/ci.yml)

[Documentation](https://asappia.github.io/hashserv-rs/) · [Illustrated token guide](https://asappia.github.io/hashserv-rs/tokens/) · [Server internals](https://asappia.github.io/hashserv-rs/api/hashserv_rs/) · [Library API](https://asappia.github.io/hashserv-rs/api/hashserv_model/)

Rust hash equivalence server for BitBake. Version 1.0.3 targets the [26 RPCs](compat/Protocol_matrix.csv) of OEHASHEQUIV 1.1 in BitBake 2.20.0. Run one server or a set of independently scaled endpoints. Use native accounts alone or add an SSO portal that issues a scoped credential for each device.

```mermaid
flowchart TD
  S["SSO provider or SAML broker"] -->|OIDC| P["Optional credential portal"]
  A["SCIM directory or policy service"] -->|Access checks| P
  P -->|Personal token| B["BitBake clients"]
  B --> H["One or more hash servers"]
  N["Native accounts"] --> H
  P -->|Grants and devices| D["Shared storage"]
  H -->|Role permissions| D
```

Choose the topology that fits the deployment. The Helm chart includes examples for [one native endpoint](deploy/single-values.yaml), [one shared endpoint with SSO](deploy/mixed-values.yaml), [personal publishing](deploy/personal-values.yaml) and [separate read-write and read-only endpoints](deploy/split-values.yaml). Each name, replica count, access mode and authentication policy is independently configurable. The portal is an optional, separate workload.

## Container image

The [GHCR package](https://github.com/asappia/hashserv-rs/pkgs/container/hashserv-rs) runs the optimized binary in a Debian 13 distroless container as UID 65532. CI tests the same Linux amd64 image in kind before publishing. See the [image tags and Helm digest settings](deploy/README.md#container-image).

```sh
docker run --rm --read-only ghcr.io/asappia/hashserv-rs:main --version
```

## Personal access

Readers can create read-only tokens. A portal administrator can grant the **Publisher** role to an SSO account. A publisher can then select **Read and write** for a new token. Reports persist only on a read-write endpoint. Removing the role revokes that account's write tokens. The signed-in dashboard also shows the number of task mappings, distinct unihashes, output records and methods. See [roles and token permissions](deploy/identity.md#roles-and-token-permissions).

## Quick start on Linux

Use a Rust toolchain with Cargo, a C compiler, CMake and pkg-config. The TLS server uses the AWS-LC provider in rustls.

```sh
cargo build --release --locked
target/release/hashserv-rs --bind 127.0.0.1:8686 --database ./hashserv.db \
  --anon-perms @read,@report
```

Use only a private test machine for this anonymous example. In another terminal with BitBake on the path, run `bitbake-hashclient --address 127.0.0.1:8686 ping`. For a local build with hash equivalence enabled, set `BB_HASHSERVE = "127.0.0.1:8686"` in `conf/local.conf`.

**Production configuration** is in the [Helm guide](deploy/README.md) and [identity configuration](deploy/identity.md). Choose chart-managed PostgreSQL with a PVC or connect to an existing server using separate SQL users. The [architecture study](compat/Architecture.md) and [original Python results](compat/evidence) document the reference behavior.

## Service roles

| Role | Command options | Purpose |
|---|---|---|
| Writer | `--bind ws://:8686` | Store task/output mappings, resolve equivalence, authorize native accounts and perform GC |
| Reader | `--read-only` | Open a SQL read-only connection. Resolve reports without persisting them |
| Personal reader | `--read-only --managed-only` | Accept only portal-issued credentials. Check the device on every operation and close idle revoked sessions |
| Personal endpoint | `--managed-only` | Accept personal credentials. Only a Publisher's write token can store reports |
| Shared endpoint | `--mixed-auth` | Accept native and personal accounts. Check account permissions, token scope and endpoint mode |
| Portal | `--portal-bind 127.0.0.1:8080` | Serve the UI and API, validate SSO, manage roles, display aggregate counts and check continued access |
| Schema initialization | `--migrate-only` | Apply migrations without starting listeners. Use `--no-migrate` on application pods |

Use `--help` for supported flags. The upstream-compatible environment includes `HASHSERVER_BIND`, `HASHSERVER_DB`, `HASHSERVER_READ_ONLY`, `HASHSERVER_ANON_PERMS`, `HASHSERVER_UPSTREAM`, `HASHSERVER_ADMIN_USER` and `HASHSERVER_ADMIN_PASSWORD`. Keep bootstrap secrets out of arguments and logs. Remove them after provisioning. Use unique random native passwords. Native bootstrap is database-scoped and one-time; it never updates existing accounts or recreates deleted administrators. Use `--bootstrap-only` for explicit first-account provisioning. `--migrate-only` never provisions an account; existing databases from older releases are ineligible for automatic bootstrap.

Bind a Unix socket, a TCP endpoint, `ws://` or `wss://`. Native WSS takes `--tls-cert chain.pem --tls-key key.pem`. Plain TCP and WS transmit credentials in cleartext. Use TLS or an isolated encrypted network. A read-write instance can fetch missing results from `--upstream`, including a WSS endpoint authenticated with `HASHSERVER_UPSTREAM_USER` and `HASHSERVER_UPSTREAM_TOKEN`. Streaming misses are forwarded in order. A bounded worker backfills metadata. The reader never backfills.

## Already running Python bitbake-hashserv?

For stock BitBake clients, this is a **drop-in server replacement** when you preserve the endpoint, protocol, permissions and native credentials. On the server, pause writes, back up the database, run `hashserv-rs --migrate-only` once and verify existing mappings before reopening traffic. The default anonymous policy changes to `@none`. Leave administrator bootstrap settings empty to preserve credentials.

[Follow the Python-to-Rust migration guide](docs/guide/migration.md) for SQLite, PostgreSQL, Helm, access checks and rollback. With `BB_HASHSERVE = "auto"`, BitBake still runs its own local server.

## Upgrading to 1.0.3

From 1.0.2, keep the same schema and BitBake credentials. Check the [handshake and portal limits](docs/guide/security.md) and verify that trusted proxies supply a valid client address on every portal route. Upgrade all replicas to enforce revocation consistently. When upgrading from earlier versions, follow the database migration and grants instructions in the same guide before switching writers.

## Verification and compatibility limits

The [CI workflow](.github/workflows/ci.yml) checks formatting, runs Rust tests and rejects Clippy warnings. A separate job reports [unit coverage](tests/README.md#rust-checks-and-unit-coverage) and fails below 80% line coverage. The workflow pins both BitBake checkouts. See the [test inventory](tests/README.md) for tests, skipped cases and deployment checks. The original in-memory library and loopback example are fixtures. The binary runs the persistent service.

Anonymous permissions default to `@none`. To reproduce the upstream anonymous defaults in a disposable environment, pass `--anon-perms @read,@report,@db-admin`. Revocation takes effect on existing sessions too. Limits include 16 MiB messages, 64 KiB lines on stream sockets and 512 concurrent connections per process by default. The server uses SQLite for local operation and PostgreSQL for multiple pods. It does not emulate arbitrary SQLAlchemy dialects. Benchmark results are specific to the runner. Passing the pinned tests does not certify all BitBake versions, external identity providers or production workloads.

## License

Copyright © 2026 Alessandro Sappia.

[GNU General Public License version 2 only](LICENSE) · SPDX `GPL-2.0-only`. Upstream BitBake code and tests retain their respective copyright notices and licenses.
