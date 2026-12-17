# Security and upgrades

For a first switch from BitBake's Python server, follow the [migration guide](migration.md) for database preparation, access policy and verification.

## Moving to 1.0.2

1. Back up the database, check free space and pause all writers, including upstream caches. Retain the previous image and configuration for rollback.
2. Run the 1.0.2 binary with `--migrate-only` as the schema owner against the existing database. The Helm writer init container does this for a writer deployment. For separately managed schemas, run the migration before enabling `--no-migrate`. Preserve the permissions in the [deployment guide](https://github.com/asappia/hashserv-rs/blob/main/deploy/README.md).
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
| `pendingPerIp` | `HS_PENDING_PER_IP` | 16 | Concurrent pending logins per attributed IPv4 address or IPv6 /64 |
| `loginSeconds` | `HS_LOGIN_SECONDS` | 15 | Absolute login deadline, 1–300 seconds |
| `inflightBytes` | `HS_INFLIGHT_BYTES` | 50331648 | Shared receive and JSON processing allowance per process |
| `reportBytes` | `HS_REPORT_BYTES` | 1048576 | UTF-8 bytes across stored output fields per report, up to 16777216 |
| `writerBytes` | `HS_WRITER_BYTES` | 1073741824 | Estimated bytes per writer identity |
| `writerRows` | `HS_WRITER_ROWS` | 1000000 | Rows per writer identity |
| `totalBytes` | `HS_TOTAL_BYTES` | 5368709120 | Estimated bytes across writers in the database |
| `totalRows` | `HS_TOTAL_ROWS` | 5000000 | Rows across writers in the database |
| `privateStats` | `HS_PRIVATE_STATS` | false | Restrict inventory to portal admins and RPC statistics to database admins |

**Connections.** On endpoints requiring authentication, at most one quarter of connection capacity is pending, with a minimum of one and a maximum of 64. A network source can occupy at most half this pool, rounded down with a minimum of one. Unix sockets share the process pool. Pings cannot refresh the deadline. Handshakes are limited to 15 seconds or the shorter login deadline. Explicit anonymous grants authorize service from the start. Use them only in a trusted environment.

Once admitted, a principal can use at most half the connection slots and a source at most three quarters, with a minimum of one each. A managed user shares a single allowance across devices. Source limits group IPv6 by /64. A proxied WebSocket upgrade has a separate short-lived cap until the original source is known. Account and source leases last until disconnect. A ping cannot extend the absolute session lifetime. Reconnect with the existing credential while it remains valid. Device credentials still default to 90 days.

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
