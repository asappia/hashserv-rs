# Security and upgrades

For a first switch from BitBake's Python server, follow the [migration guide](migration.md) for database preparation, access policy and verification.

## Moving to 1.0.1

1. Back up the database, check free space and pause all writers, including upstream caches. Retain the previous image and configuration for rollback.
2. Run the 1.0.1 binary with `--migrate-only` as the schema owner against the existing database. The Helm writer init container does this for a writer deployment. For separately managed schemas, run the migration before enabling `--no-migrate`. Preserve the permissions in the [deployment guide](https://github.com/asappia/hashserv-rs/blob/main/deploy/README.md).
3. Use identical storage limits on every writer. Start only upgraded writers and verify a known lookup, a new report, a repeat report and reader access before resuming builds. Check upstream backfill and size the limits against representative signature data.
4. If reverting, stop all writers first. Restore a consistent snapshot or reconcile writes made since backup before resuming. Older servers and direct SQL imports do not maintain the accounting tables. Avoid overlapping writer versions.

The migration adds `hs_charges` and `hs_usage`. Existing hashes and credentials remain valid. The counters measure **net new storage since migration**. Budget separately for historical data, PostgreSQL WAL, SQLite journals, indexes, backups, maintenance and free space. Use volume alerts and a physical storage limit. Accounted bytes estimate payload and row overhead and cannot predict physical disk consumption exactly.

## Resource settings

Use the following Helm values under `limits` or set the corresponding environment variables on the service. Numeric limits are positive integers.

| Helm key | Variable | Default | Unit and scope |
|---|---|---:|---|
| `maxConnections` | `HS_MAX_CONNECTIONS` | 512 | Open BitBake connections per process, up to 65536 |
| `pendingPerIp` | `HS_PENDING_PER_IP` | 16 | Concurrent pending logins per direct IPv4 address or IPv6 /64 |
| `loginSeconds` | `HS_LOGIN_SECONDS` | 15 | Absolute login deadline, 1–300 seconds |
| `inflightBytes` | `HS_INFLIGHT_BYTES` | 50331648 | Shared receive and JSON processing allowance per process |
| `reportBytes` | `HS_REPORT_BYTES` | 1048576 | UTF-8 bytes across stored output fields per report, up to 16777216 |
| `writerBytes` | `HS_WRITER_BYTES` | 1073741824 | Estimated bytes per writer identity |
| `writerRows` | `HS_WRITER_ROWS` | 1000000 | Rows per writer identity |
| `totalBytes` | `HS_TOTAL_BYTES` | 5368709120 | Estimated bytes across writers in the database |
| `totalRows` | `HS_TOTAL_ROWS` | 5000000 | Rows across writers in the database |
| `privateStats` | `HS_PRIVATE_STATS` | false | Restrict inventory to portal admins and RPC statistics to database admins |

**Connections.** On endpoints requiring authentication, at most one quarter of connection capacity is pending, with a minimum of one and a maximum of 64. A network source can occupy at most half this pool, rounded down with a minimum of one. Unix sockets share the process pool. Pings cannot refresh the deadline. Handshakes are limited to 15 seconds or the shorter login deadline. Explicit anonymous grants authorize service from the start. Use them only in a trusted environment.

**Input.** The pre-login allowance is 32 KiB including framing and application headers. After login, ordinary 16 MiB message and 64 KiB line limits apply. The shared allowance includes input bytes and an estimate for decoded data. Structural punctuation outside strings is capped at 4096 elements. Partial reads and blocked writes have a 30-second timeout. Leave memory for TLS, idle connections, responses, runtime and database buffers when setting container limits.

**Storage.** A new task mapping and a new output each consume one row. Repeated reports incur no extra row charge. A native username, a managed SSO subject across devices, anonymous clients collectively and upstream cache writes each have a separate allowance. A token rotation keeps the same allowance. Normal removal and garbage collection return the space assigned to deleted records. A refused write returns a BitBake invocation error. Keep sufficient capacity for writers to continue during cleanup.

Method, task hash and output hash each allow up to 1024 bytes. Other output metadata fields allow 65536 bytes each, except signature information which shares the overall report limit. Raise the report limit before enabling workloads with larger legitimate signatures and allow room for JSON encoding and framing. Changing quotas affects later writes and leaves stored records intact.

## SSO, ingress and statistics

The portal allows up to 32 login starts per source per 30 seconds and 32 outstanding states per source. States expire after five minutes and are single-use. The last 512 of 4096 slots are reserved for sources with no pending state. A full bucket returns HTTP 429.

By default, the portal uses the direct peer. If an ingress proxies requests, set `portal.trustedProxyIPs` or `HS_TRUSTED_PROXY_IPS` to a JSON array of its exact source addresses. Require the ingress to **overwrite** `X-Real-IP`, restrict direct access to the portal and reject requests with missing or invalid client addresses from trusted peers. The BitBake socket limit always uses the direct peer. Tune for NAT and ingress fan-in. Apply per-client connection and login rate limits at the trusted edge, especially with multiple replicas.

Keep the metrics listener private. With default settings, authenticated users with read access can see aggregate activity. Turn on `privateStats` on all endpoints and the portal for stricter access. Use separate databases when teams must not infer the presence of shared hashes from normal BitBake queries.

## Timing regression checks

The optimized local service processes known, unknown and revoked fixtures using the normal protocol. Missing accounts use a dummy verifier. Failure delays include credential lookup. The suite checks equal-length, normalized error replies and compares first, middle and last token mismatches. A failure arriving before 990 ms or a spread of at least 5 ms between case medians fails CI. Logs include a bootstrap interval for the spread by resampling complete rounds.

The thresholds catch coarse regressions. Scheduler noise, different workloads and network conditions limit sensitivity. No timing experiment establishes absence of all side channels. Portal tests separately check CSRF failures and access to inventory.
