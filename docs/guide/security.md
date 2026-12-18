# Security and upgrades

For a first switch from BitBake's Python server, follow the [migration guide](migration.md) for database preparation, access policy and verification.

## Moving to 1.0.3

**From 1.0.2.** There is no schema change. Keep existing mappings, credentials and client settings. Check the HTTP and handshake limits below and drain old replicas. For external PostgreSQL, the native writer needs SELECT and UPDATE privileges on the users table to lock the authorizing row. The managed reader and portal roles do not need this privilege.

The writer checks the native credential and permissions again inside the report transaction, after any upstream lookup. PostgreSQL holds a shared row lock through commit. SQLite uses its writer lock. If the authorization change commits first, the pending report fails. A change ordered after the report cannot undo that report.

Managed sessions recheck access after upstream lookups and before sending replies. A watchdog checks the database at one-second intervals while waiting for capacity, an upstream server or a blocked client. Revocation takes effect once recorded in the shared database and observed by that replica. Directory reconciliation and database delays also count. Already delivered bytes cannot be recalled.

**From 1.0.1 and earlier**

1. Back up the database, check free space and pause all writers, including upstream caches. Retain the previous image and configuration for rollback.
2. Run the 1.0.3 binary with `--migrate-only` as the schema owner against the existing database. The Helm writer init container does this for a writer deployment. For separately managed schemas, run the migration before enabling `--no-migrate`. Preserve the permissions in the [deployment guide](https://github.com/asappia/hashserv-rs/blob/main/deploy/README.md).
3. Use identical storage limits on every writer. Start only upgraded writers and verify a known lookup, a new report, a repeat report and reader access before resuming builds. Check upstream backfill and size the limits against representative signature data.
4. If reverting, stop all writers first. Restore a consistent snapshot or reconcile writes made since backup before resuming. Older servers and direct SQL imports do not maintain the accounting tables. Avoid overlapping writer versions.

**From 1.0.1.** Reapply [grants.sql](https://github.com/asappia/hashserv-rs/blob/main/deploy/grants.sql) on external PostgreSQL after the migration adds `hs_lifecycle`, `hs_audit_rollup` and the audit index. Internal PostgreSQL with chart-managed roles receives these grants automatically. Configure the [ingress trust boundary](https://github.com/asappia/hashserv-rs/blob/main/deploy/README.md#aks-ingress) and move remote scrapers to a protected collector before switching traffic. Test the ingress over HTTPS and WSS.

**From older versions.** The migration also adds `hs_charges` and `hs_usage`. Existing hashes and credentials remain valid. The counters measure **net new storage since migration**. Budget separately for historical data, PostgreSQL WAL, SQLite journals, indexes, backups, maintenance and free space. Use volume alerts and a physical storage limit. Accounted bytes estimate payload and row overhead and cannot predict physical disk consumption exactly.

## Resource settings

Use the following Helm values under `limits` or set the corresponding environment variables on the service. Numeric limits are positive integers.

| Helm key | Variable | Default | Unit and scope |
|---|---|---:|---|
| `maxConnections` | `HS_MAX_CONNECTIONS` | 512 | Open BitBake connections per process, up to 65536 |
| `connectionsPerAccount` | `HS_CONNECTIONS_PER_ACCOUNT` | 128 | Live sessions across credentials of one identity |
| `sessionSeconds` | `HS_SESSION_SECONDS` | 86400 | Absolute RPC connection lifetime, 1–31536000 seconds |
| `tokenChangesPerMinute` | `HS_TOKEN_CHANGES_PER_MINUTE` | 30 | Successful lifecycle operations per subject in a 60-second window |
| `deviceRows` | `HS_DEVICE_ROWS` | 128 | Device records per subject, including inactive credentials |
| `auditRows` | `HS_AUDIT_ROWS` | 4096 | Detailed portal events retained in the database per subject |
| `maxPendingHandshakes` | `HS_MAX_PENDING_HANDSHAKES` | 256 | WebSocket handshakes per replica, including anonymous access |
| `maxPendingHandshakesPerIp` | `HS_MAX_PENDING_HANDSHAKES_PER_IP` | 128 | WebSocket handshakes per attributed source |
| `maxPendingProxyHandshakes` | `HS_MAX_PENDING_PROXY_HANDSHAKES` | 32 | WebSocket upgrades through trusted proxies awaiting attribution |
| `handshakeTimeoutSeconds` | `HS_HANDSHAKE_TIMEOUT_SECONDS` | 10 | TLS, upgrade and BitBake greeting together, 1–300 seconds |
| `pendingPerIp` | `HS_PENDING_PER_IP` | 16 | Concurrent pending logins per attributed IPv4 address or IPv6 /64 |
| `loginSeconds` | `HS_LOGIN_SECONDS` | 15 | Absolute login deadline, 1–300 seconds |
| `inflightBytes` | `HS_INFLIGHT_BYTES` | 50331648 | Shared receive and JSON processing allowance per process |
| `reportBytes` | `HS_REPORT_BYTES` | 1048576 | UTF-8 bytes across stored output fields per report, up to 16777216 |
| `writerBytes` | `HS_WRITER_BYTES` | 1073741824 | Estimated bytes per writer identity |
| `writerRows` | `HS_WRITER_ROWS` | 1000000 | Rows per writer identity |
| `totalBytes` | `HS_TOTAL_BYTES` | 5368709120 | Estimated bytes across writers in the database |
| `totalRows` | `HS_TOTAL_ROWS` | 5000000 | Rows across writers in the database |
| `privateStats` | `HS_PRIVATE_STATS` | false | Restrict inventory to portal admins and RPC statistics to database admins |

**Connections.** On endpoints requiring authentication, at most one quarter of connection capacity is pending, with a minimum of one and a maximum of 64. A network source can occupy at most half this pool, rounded down with a minimum of one. Unix sockets share the process pool. Pings cannot refresh the deadline. Handshakes use the shorter of the handshake and login deadlines. WebSockets take a session slot only after the BitBake greeting. The defaults allow the upstream burst of 100 anonymous WebSocket clients on one host. Authenticated endpoints also enforce the smaller pending login pool. Both handshake pools are capped at `maxConnections`. Allow for these additional sockets in the process file descriptor limit. Explicit anonymous grants authorize service from the start. Use them only in a trusted environment.

Once admitted, a principal can use at most half the connection slots and a source at most three quarters, with a minimum of one each. A managed user shares a single allowance across devices. Source limits group IPv6 by /64. A proxied WebSocket upgrade has a separate short-lived cap until the original source is known. Account and source leases last until disconnect. A ping cannot extend the absolute session lifetime. Reconnect with the existing credential while it remains valid. Device credentials still default to 90 days.

### Portal HTTP limits

The following settings live under `portal.limits`. Counts and sizes accept 1–65536. Timeouts accept 1–3600 seconds. The portal speaks HTTP/1.1 behind the TLS terminator.

| Helm key | Variable | Default |
|---|---|---:|
| `maxConnections` | `HS_PORTAL_MAX_CONNECTIONS` | 256 |
| `maxConnectionsPerIp` | `HS_PORTAL_MAX_CONNECTIONS_PER_IP` | 32 |
| `maxConcurrentRequests` | `HS_PORTAL_MAX_CONCURRENT_REQUESTS` | 128 |
| `headerTimeoutSeconds` | `HS_PORTAL_HEADER_TIMEOUT_SECONDS` | 10 |
| `bodyTimeoutSeconds` | `HS_PORTAL_BODY_TIMEOUT_SECONDS` | 10 |
| `requestTimeoutSeconds` | `HS_PORTAL_REQUEST_TIMEOUT_SECONDS` | 30 |
| `idleTimeoutSeconds` | `HS_PORTAL_IDLE_TIMEOUT_SECONDS` | 60 |
| `maxBodyBytes` | `HS_PORTAL_MAX_BODY_BYTES` | 4096 |

The portal limits sockets before parsing headers and checks the session cookie and CSRF token before reading protected POST bodies. The total request deadline includes body reads and handler execution. Timed-out requests and rejected bodies close the connection.

Direct peers share a per-source socket allowance. Trusted proxy connections count against the global socket limit. Every request on a reused connection must carry a valid client address, including assets and callbacks. Configure ingress health probes accordingly. The per-source limit also applies to active requests after attribution. One source can occupy at most half of each attributed pool, with a minimum of one. Use edge limits on all public listeners and tune for shared NAT addresses.

### BitBake payloads

**Input.** The pre-login allowance is 32 KiB including framing and application headers. After login, ordinary 16 MiB message and 64 KiB line limits apply. The shared allowance includes input bytes and an estimate for decoded data. Each subject and each network source is limited to three quarters of the process budget, including partial requests. Structural punctuation outside strings is capped at 4096 elements. Partial reads and blocked writes have a 30-second timeout. Leave memory for TLS, idle connections, responses, runtime and database buffers when setting container limits.

**Output.** Full metadata queries and user listings reserve 64 MiB before reading rows, including room for decoding, framing and up to 16 MiB of encoded data. Up to two such operations can run per process and one per account. The reservation lasts until the response is written or cancelled. Write and queue timeouts are 30 seconds each. These are application allowances. Measure peak RSS under your own traffic before reducing the default 512 MiB pod limit.

**Storage.** A new task mapping and a new output each consume one row. Repeated reports incur no extra row charge. A native username, a managed SSO subject across devices, anonymous clients collectively and upstream cache writes each have a separate allowance. A token rotation keeps the same allowance. Normal removal and garbage collection return the space assigned to deleted records. A refused write returns a BitBake invocation error. Keep sufficient capacity for writers to continue during cleanup.

Method, task hash and output hash each allow up to 1024 bytes. Other output metadata fields allow 65536 bytes each, except signature information which shares the overall report limit. Raise the report limit before enabling workloads with larger legitimate signatures and allow room for JSON encoding and framing. Changing quotas affects later writes and leaves stored records intact.

## SSO, ingress and statistics

The portal allows up to 32 login starts per source per 30 seconds and 32 outstanding states per source. States expire after five minutes and are single-use. The last 512 of 4096 slots are reserved for sources with no pending state. A full bucket returns HTTP 429.

Only a matching OIDC state consumes the challenge, even if the subsequent code exchange fails. Login failure logs omit supplied usernames. Native usernames are limited to 1024 bytes.

The portal and BitBake WebSocket listener use the direct peer unless its address matches an explicit trusted proxy. For Helm use [the ingress profiles](https://github.com/asappia/hashserv-rs/blob/main/deploy/README.md#aks-ingress). For standalone use set `HS_TRUSTED_PROXY_IPS` to a JSON list of exact IP addresses or dedicated canonical CIDRs. Set `HS_PROXY_HEADER=x-forwarded-for` for a verified chain, or use the default `x-real-ip` only when the proxy overwrites it. Plain TCP never interprets HTTP headers. Apply limits at the edge too, especially with replicas.

The chart keeps `/ready` and server `/metrics` on 127.0.0.1:9090. The public portal has no readiness route. A standalone non-loopback metrics listener requires `HS_METRICS_TOKEN` with at least 32 printable, non-space ASCII characters. Send it as a Bearer token over a protected TLS channel. Only `/live` is public on that listener. With default settings, authenticated readers can see aggregate activity over the application protocol. Turn on `privateStats` on all endpoints and the portal for stricter access. Separate trust domains if a lookup must not reveal the presence of shared hashes.

## Token retention and audit

Issuing and rotating a credential consume the same per-subject allowance across sessions. Revocations count towards that allowance and remain available after the limit. New credentials require space for the device record. At the row limit, a transaction removes the oldest revoked or expired entry and its write grant before insertion. Active devices are never pruned to make space. Lowering the limit does not erase history immediately. Up to ten valid devices can be active per user.

The portal appends to `hs_audit` until the configured detail budget fills. Further events increment `hs_audit_rollup` by subject and action with a last-event timestamp. Individual targets and times cannot be recovered from these aggregates. Monitor both tables. For a complete event history, export detailed rows before the threshold is reached. Use a separate restricted archival account to capture a consistent snapshot with IDs, verify the archive and delete only those exact archived rows according to your retention policy. The portal role cannot delete the detailed audit trail. Back up the counters too.

## Timing regression checks

The optimized local service processes known, unknown and revoked fixtures using the normal protocol. Missing accounts use a dummy verifier. Failure delays include credential lookup. The suite checks equal-length, normalized error replies and compares first, middle and last token mismatches. A failure arriving before 990 ms or a spread of at least 5 ms between case medians fails CI. Logs include a bootstrap interval for the spread by resampling complete rounds.

The thresholds catch coarse regressions. Scheduler noise, different workloads and network conditions limit sensitivity. No timing experiment establishes absence of all side channels. Portal tests separately check CSRF failures and access to inventory.

### Upstream backfill admission

A stream forwards each distinct normalized miss once per batch and returns replies in the original input order. The worker shares outstanding full fetches by method and task hash across sessions in the same process. There are at most 512 outstanding fetches per principal (all anonymous users share a principal) and 4096 overall. Admission is nonblocking: a saturated account or process receives a protocol error rather than occupying a queue indefinitely. Retry with backoff. Limits are per writer process, not cluster-wide. A worker rechecks the full local record before contacting upstream. Only valid single-line items cross a native transport boundary. Existence queries accept nonempty hexadecimal strings up to 64 characters for compatibility with BitBake's short and legacy lookup keys; publishing still requires a 64-character lowercase hexadecimal unihash.

### Cryptographic dependency policy

OIDC RS256 verification uses the AWS-LC backend of jsonwebtoken, matching the TLS signing backend. Unit tests generate ephemeral RSA keys and sign test tokens using AWS-LC; no RustCrypto `rsa` dependency or network-facing private-key signing service is required. SQLx 0.9.1 uses its official public API with PostgreSQL and bundled SQLite enabled; MySQL and the optional `mysql-rsa` feature remain disabled. CI rejects RustCrypto `rsa` in the lockfile and resolved metadata. It checks Cargo's selected dependency tree across all targets and normal, build and development edges to reject active MySQL and its RSA feature; an inactive optional MySQL lockfile entry alone is not a compiled driver. Dynamic SQL uses `AssertSqlSafe` only for audited static schema/dialect fragments, allowlisted identifiers, or generated placeholders. All external values remain bound parameters. This removes the dependency implicated in RUSTSEC-2023-0071 rather than suppressing the advisory.
