# Replace an existing Python Hashserv

**Plan a short server maintenance window.** With the same endpoint, transport, access policy and compatible native credentials, `hashserv-rs` is a **drop-in server replacement** from the BitBake client's perspective. Keep your BitBake installation, recipes, `BB_HASHSERVE` and shared-state cache. Restart the service on the server side and let clients reconnect.

A standalone Python service needs a one-time database schema update. You can keep your existing SQLite or PostgreSQL data on the same engine. There is no need to export and re-report hashes or issue every user a new token. Rehearse the switch on a restored copy before changing production.

| Current setup | What to do |
|---|---|
| Standalone `bitbake-hashserv` with SQLite | Reuse the database file or a consistent copy. Use an absolute path to avoid creating a new, empty database. |
| Standalone server with PostgreSQL | Keep the database and schema. Run the migration as the object owner and check grants for each workload. |
| Separate CI writer and developer reader | Pause both, migrate the shared database once, then start the writer and the reader with their existing endpoints and roles. |
| `BB_HASHSERVE = "auto"` | BitBake starts its own local server. Replacing the remote upstream leaves that local process in place. To connect directly, set `BB_HASHSERVE` to the Rust endpoint. |
| New database engine or new SSO policy | Plan a separate data transfer or credential rollout. Changing a connection string does not copy a database. |

## 1. Record the current service

Find the Python service's actual `--database` / `HASHSERVER_DB`, working directory, bind address, upstream, read-only mode, anonymous grants, and any TLS proxy or ingress paths. For each endpoint, record a known method, task hash and expected unihash. Compare these again after cutover.

!!! warning "Preserve the intended access policy"
    BitBake 2.20.0's reference server defaults to anonymous `@read,@report,@db-admin`. Rust defaults to `@none`. If builds currently rely on anonymous access, choose explicit permissions for the trusted network or provision credentials before switching. For example, a trusted reader can use `--read-only --anon-perms @read`. The Helm chart uses `@none`. Keep native authentication for existing users. A managed-only endpoint requires new portal tokens. Mixed mode reserves names beginning with `dev-`.

## 2. Freeze writes and take a backup

Pause builds that publish hashes, garbage collection and upstream backfill. Drain and stop the Python services, including all replicas that could restart automatically. Keep the old configuration, executable and a tested backup. Never let Python and Rust write to the same database at the same time.

- **SQLite** — Use SQLite's backup facility, including any committed WAL data. Keep the original file untouched when rehearsing. The service account needs write access to the directory for SQLite's journal files.
- **PostgreSQL** — Take a consistent backup or managed snapshot and test restoration in an isolated database. Check the target database, schema, table ownership and free space. When using a rehearsal copy, repeat the process from a final consistent backup after stopping production writes.

For a current schema, record counts before and after migration. Use the same database for each comparison. Also compare representative mappings and their owners.

```sql
SELECT COUNT(*) FROM unihashes_v3;
SELECT COUNT(*) FROM outhashes_v2;
SELECT COUNT(*) FROM users;
```

For a legacy `unihashes_v2` table, compare its original count with `unihashes_v3` after migration. If both an old table and a populated v3 table exist, stop and reconcile the two datasets first. The migrator rejects this ambiguity.

## 3. Apply the schema once per database

Build the version you intend to deploy with the [build instructions](quickstart.md#build-and-start). The commands below assume `hashserv-rs` is on your PATH. Run the matching executable as the schema owner in a clean environment. Use a writable connection. Choose **one** of the following examples and replace the paths or host with your own.

```sh
# SQLite. Fail early if the configured file does not exist.
export HASHSERVER_DB=/srv/hashserv/hashserv.db
test -s "$HASHSERVER_DB" || exit 1
```

```sh
# PostgreSQL. Inject HASHSERVER_DB_USERNAME and HASHSERVER_DB_PASSWORD
# separately through your secret manager.
export HASHSERVER_DB='postgresql://db.example.org:5432/hashserv?sslmode=verify-full'
```

Remove any administrator bootstrap flags and variables from the permanent service definition as well as the migration command. Older releases could reset an existing administrator's credential and grant full permissions during bootstrap. Current releases never bootstrap an existing database or restore a deleted administrator; rotate any credentials retained in legacy bootstrap Secrets and remove those references.

```sh
unset HASHSERVER_ADMIN_USER HASHSERVER_ADMIN_PASSWORD HASHSERVER_READ_ONLY HS_PORTAL_BIND
hashserv-rs --migrate-only
```

Proceed only on exit code zero. This command does not open a listener. Repeating it is safe on the tested schemas. It creates the additional `hs_*` tables, indexes and statistics view. It preserves the current BitBake hash and user tables. A legacy v2 mapping table is copied into v3 and renamed `hs_v2_backup`. Quotas track [growth since migration](security.md), so allow for data already on disk.

## 4. Restart and verify

For a standalone installation, update the service executable and retain the original listener configuration. This example assumes native authentication and a TLS proxy forwarding WebSocket traffic to loopback. Use the same database configured above.

```sh
hashserv-rs --no-migrate --bind ws://127.0.0.1:8686 --anon-perms @none
```

Use the same explicit database path for the migration and each service. Use a restricted database login for readers. Start any separate reader with `--read-only --no-migrate` on its own listener. Keep upstream backfill on a writer. Check the [resource limits](security.md) against large signatures, concurrency and any shared ingress IP.

**Helm and managed PostgreSQL.** For an existing PostgreSQL database, including Azure Database for PostgreSQL, select [external mode](deploy/index.md#external-postgresql). Point the chart at the existing database or the validated restore. Check TLS verification and supply the appropriate credentials for each role. Apply the grants for your deployment before opening traffic. Native readers need `SELECT` on `users`. Leave all `bootstrapSecret` values empty to retain administrator credentials. A writer init container repeats the migration safely. A new internal PostgreSQL volume starts empty.

Run the same checks before and after switching the endpoint. Use the original BitBake client and an existing native account in the build user's private `.netrc`. Replace the example address and set `METHOD` and `TASKHASH` to a known pair.

```sh
ENDPOINT='wss://hashes.example.org/ws'
bitbake-hashclient --address "$ENDPOINT" ping
bitbake-hashclient --address "$ENDPOINT" get-user
bitbake-hashclient --address "$ENDPOINT" get "$METHOD" "$TASKHASH"
```

Skip `get-user` for anonymous clients. A ping alone only confirms connectivity. Check the returned permissions, expected unihash and owner. An empty lookup can still return exit code zero. Run a representative build with a new task on the CI writer and confirm a reader sees the result. Check shared-state reuse on an incremental build, then reopen normal traffic.

## Rollback

Before accepting new writes, stop Rust and return the Python service to the untouched original database or restore the pre-migration backup. If Rust has already accepted writes, freeze them and reconcile any mappings, credential changes and revocations since the backup before switching back. A Helm rollback alone cannot undo database changes.

## What CI verifies

The [handover test](https://github.com/asappia/hashserv-rs/blob/main/tests/integration.py) starts the original BitBake 2.20.0 server on fresh SQLite and PostgreSQL databases, creates users and a mapping, runs the Rust migration twice, and reuses the original credentials. It compares metadata, publishes a second mapping, checks a read-only process and reopens the database with Python. Test your own schema and access policy on a copy before rollout.
