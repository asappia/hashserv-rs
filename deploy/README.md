# Helm operations

Use the `servers` map to describe named BitBake endpoints. Each entry creates its own Deployment and ClusterIP Service. The optional credential portal runs separately. A release uses one database per shared-state trust domain.

| Example | Server layout | Values files |
|---|---|---|
| Standalone | One native endpoint | [single-values.yaml](single-values.yaml) |
| Shared | One endpoint accepts native and personal tokens | [portal-values.yaml](portal-values.yaml) then [mixed-values.yaml](mixed-values.yaml) |
| Personal publishing | One managed endpoint with role-based access | [portal-values.yaml](portal-values.yaml) then [personal-values.yaml](personal-values.yaml) |
| Split | One native writer and one managed reader | [portal-values.yaml](portal-values.yaml) then [split-values.yaml](split-values.yaml) |
| Read-only replica | Only readers connected to a pre-existing database | [external-values.yaml](external-values.yaml) plus the map below |

```yaml
servers:
  mirror:
    mode: readOnly
    auth: native
    replicas: 3
```

For example, use the split configuration with one replica of each service. To scale only the read-only endpoint, add `--set servers.developers.replicas=3`. Add further endpoints under their own map keys. Helm merges map entries across values files, so choose one server example per installation.

The first explicit map replaces the preset. With no map, existing installations retain the writer and reader pair, configured via writer and reader values. Set `servers: {}` with the portal enabled for a portal-only release. Use `ingress.server: ""` to expose only that portal.

- **mode** is readOnly or readWrite. Read-only pods use the reader database login. Read-write pods use the writer login. The chart runs schema initialization separately for internal databases without a writer.
- **auth** defaults to native. Managed endpoints accept only portal-issued credentials. Mixed endpoints accept both kinds of credentials. Both modes honor [personal write scopes](identity.md#roles-and-token-permissions) on readWrite endpoints. On readOnly endpoints all personal tokens receive only @read. Native accounts retain their own permissions subject to the endpoint mode. Names beginning with dev- are reserved on mixed endpoints.
- **replicas** defaults to one. Multiple endpoints may use the same mode. Set resources and bootstrapSecret on individual endpoints as needed. Use `servers.shared.bootstrapSecret` for the native single-server example. A managed-only server needs no native administrator. Avoid bootstrapping the same administrator from multiple workloads.
- **ingress.server** selects the public Service by its map key. Set ingress.serverHost and portal.bitbakeEndpoint consistently. Exposing a mixed endpoint also exposes native login to that network. Use split endpoints when writers must stay private. The ingress never forwards to a service solely because it supports writes.
- **Database access** is determined by endpoint mode. When any read-only endpoint accepts native logins, its database role needs SELECT on users. For stronger separation, use a separate release with an external database and dedicated roles per trust boundary.

No passwords are committed in values. Replace example hostnames and mount credentials from pre-existing Secrets.

## Container image

The chart defaults to `ghcr.io/asappia/hashserv-rs:1.0.1` for Linux amd64. Use a registry pull secret under `imagePullSecrets` if the package requires authentication. Verify the target Kubernetes context before installing.

```sh
export IMAGE_REPO=ghcr.io/asappia/hashserv-rs
docker pull "$IMAGE_REPO:1.0.1"
docker run --rm --read-only "$IMAGE_REPO:1.0.1" --version
docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE_REPO:1.0.1"
```

For reproducible deployments, copy the `sha256:…` part after the `@` into `image.digest`. A non-empty digest overrides `image.tag` in all services and migration containers. Clear it explicitly when changing back to a tag.

The runtime uses a pinned Debian 13 distroless CC base, CA certificates and UID/GID 65532. No shell or package manager is included. Pass server options directly. Use the HTTP probes, Kubernetes logs or an authorized debug container for diagnostics. For SQLite in a standalone container, mount a writable data directory for UID 65532 and set an explicit database path.

### Publication policy

CI builds the optimized binary and packages it once. It checks the entrypoint and a temporary SQLite migration under a read-only root filesystem. The Helm test imports the same image archive into kind and disables network pulls for the application. Only the publishing job has package write access. It verifies the archive checksum and image revision after the other checks pass.

| Tag | Meaning |
|---|---|
| `sha-<full commit>` | Source revision in a successful main or stable release run |
| `main` | Rolling build from the default branch |
| `1.0.1` | Stable version matching a Git tag and the binary inputs in that release |
| `latest` | Alias updated on publication of a new stable version |

The release tag predates the container workflow. To fill a missing version, CI compares the Cargo files, Rust source, embedded assets, grants and license with the Git tag. Existing version tags are preserved. The OCI revision label identifies the actual packaging commit. Pull requests and feature branches run tests with no registry write access.

### Build a private mirror

For a custom registry, use the following alternative commands from a Linux amd64 build machine matching the Ubuntu 24.04 CI environment. Replace the example registry and use that value of `IMAGE_REPO` in the install commands below.

```sh
export IMAGE_REPO=registry.example.org/build/hashserv-rs
cargo build --locked --release --bin hashserv-rs
docker build -t "$IMAGE_REPO:1.0.1" .
docker push "$IMAGE_REPO:1.0.1"
helm lint --strict charts/hashserv-rs
helm package charts/hashserv-rs
```

## Secrets

Create a namespace named `hashserv`. Provision these opaque Secrets using your secret manager or files with restricted permissions. Supply files without trailing newlines. The example uses an existing directory of individual files named after each key.

| Secret | Keys | Use |
|---|---|---|
| hashserv-database | writer-password, reader-password, portal-password, postgres-password | Internal PostgreSQL initializes all four identities once. External mode needs only the passwords corresponding to enabled components |
| hashserv-bootstrap | admin-user, admin-password | Optional one-time creation or reset of the native administrator. Use a random high-entropy password |
| hashserv-identity | device-key, oidc-secret, access-token | Required for the portal. A managed or mixed server needs only device-key |
| hashserv-tls | tls.crt, tls.key | Ingress certificate for both public DNS names |
| Custom database CA | ca.crt | Optional external PostgreSQL CA bundle |

```sh
kubectl create namespace hashserv
kubectl -n hashserv create secret generic hashserv-database --from-file="$SECRET_DIR/database/"
kubectl -n hashserv create secret generic hashserv-bootstrap --from-file="$SECRET_DIR/bootstrap/"
```

## Internal PostgreSQL

```sh
helm upgrade --install hs charts/hashserv-rs -n hashserv \
  --set image.repository="$IMAGE_REPO" \
  --set writer.bootstrapSecret=hashserv-bootstrap --wait --timeout 5m
```

The initial writer init container migrates the database and grants table access. PostgreSQL 16 runs as one StatefulSet replica with a 10 GiB PVC by default. The cluster needs dynamic provisioning or a matching persistent volume. Configure `postgresql.internal.storageClass` and `size` before first install. There is no automatic failover or backup. The database role passwords are applied only to an empty volume. For rotation, first coordinate an ALTER ROLE change with the database administrator, update the Secret and restart the clients. Keep a tested off-cluster backup. The PVC survives an uninstall.

## External PostgreSQL

**Replacing an existing Python service?** Follow the [migration guide](https://asappia.github.io/hashserv-rs/migration/) before starting any pods. To keep native administrator credentials, leave bootstrapSecret empty on every writer and remove any existing bootstrap override. The example below assumes an existing native Hashserv account.

Start with [external-values.yaml](external-values.yaml) and configure the host, port, database name and login roles. The default is certificate and hostname verification. Set `postgresql.external.caSecret` for a private CA. Supply passwords as separate Secret keys. External mode creates no PostgreSQL Service, StatefulSet, database accounts or PVC.

Use a dedicated empty database or a restored copy. Give the writer ownership of the BitBake tables and permission to create objects in the public schema. Provision the reader and portal logins with no inherited writer privileges. Set the reader's default_transaction_read_only to on. For new installs and upgrades, before starting traffic initialize the schema using the writer connection in `HASHSERVER_DB`, then apply [grants.sql](grants.sql) with the object owner. The file uses the default role names. Substitute your actual database roles if you changed them. For native and mixed readers also grant SELECT on users. The managed reader does not require access to that table.

```sh
target/release/hashserv-rs --migrate-only
psql -v ON_ERROR_STOP=1 -f deploy/grants.sql
helm upgrade --install hs charts/hashserv-rs -n hashserv \
  -f deploy/external-values.yaml --set image.repository="$IMAGE_REPO" \
  --set-string writer.bootstrapSecret="" --wait --timeout 5m
```

For a fresh database only, supply the optional hashserv-bootstrap Secret through `writer.bootstrapSecret` during initial provisioning. Use libpq environment settings or a service definition for psql. The Rust process reads HASHSERVER_DB and optional HASHSERVER_DB_USERNAME and HASHSERVER_DB_PASSWORD. External mode can use a separate database cluster or a database managed by another release. Switching modes changes the connection destination. It does not copy existing data.

## Personal publishing example

Customize the SSO values and replace the placeholder in `portal.adminSubjects` with an exact OIDC subject string. The administrator must also pass the configured access check. The example exposes only the managed BitBake endpoint and the portal.

```sh
helm upgrade --install hs charts/hashserv-rs -n hashserv \
  --set image.repository="$IMAGE_REPO" \
  -f deploy/portal-values.yaml -f deploy/personal-values.yaml --wait
```

To share an endpoint with native accounts, use mixed-values.yaml instead and supply your administrator subjects as a separate override. Managed credentials are valid across servers sharing the database and device key. Limit network access or separate trust domains when a credential must be confined to one service. For existing external databases, rerun migrations and apply the updated grants before starting the new pods. The portal reads counts from hs_hash_stats. Its database role needs no direct access to hash rows.

## Enable SSO and configure ingress

Follow [identity.md](identity.md), provision the identity and TLS Secrets and customize [portal-values.yaml](portal-values.yaml). Layer that file on the same command with `-f deploy/portal-values.yaml`. For external mode retain both values files. By default the Ingress targets the reader and portal. Select a different endpoint with ingress.server. Configure HTTPS redirection, WebSocket upgrades, long idle timeouts and rate limits in your ingress controller. Use network policies and encrypted service-to-service transport on untrusted networks. A ClusterIP alone does not restrict traffic to CI. Apply policies appropriate for each endpoint, and restrict PostgreSQL to application pods.

Once provisioned, remove the bootstrap setting on the next upgrade by passing `--set writer.bootstrapSecret=""`. Preserve all image and database values. Repeated bootstrap resets the native administrator verifier. Give each publishing service a separate native account with @read and @report. Change the Secret and restart the affected workload when rotating mounted environment values.

## Check and recover

- Run `kubectl -n hashserv get deployments,statefulsets,pvc,services`. For release hs using the preset, forward `svc/hs-hashserv-reader` port 8686 on loopback and run `bitbake-hashclient --address ws://127.0.0.1:8686 ping`. Ping checks protocol availability only. Follow with an authenticated get-user and a known lookup.
- Scrape port 9090 on each hash server at /metrics. Check /live and /ready separately. Import [dashboard.json](dashboard.json) in Grafana. The portal exposes /ready on 8080. Review hs_audit through a restricted SQL role.
- Before migration, pause writes and GC, take and restore a snapshot into a separate database, and compare counts plus a sorted export of method, taskhash and unihash. The migration keeps hs_v2_backup when upgrading v2. Validate ownership and permissions on the restored copy.
- Move traffic only after comparing representative lookups and a build. For rollback, stop new writes and restore the pre-change snapshot or replay intervening changes first. Helm rollback reverts Kubernetes resources only. Do not let Python and Rust migrate or write the same database concurrently. Revoke credentials created after the restore point and force a fresh entitlement check before reopening the reader.
