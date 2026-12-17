# BitBake Hashserv in Rust
Architecture and implementation plan · 16 December 2026

## 1. BitBake Hashserv in Rust

This study uses separate developer and CI services as one deployment example. A single server or several named endpoints can use the same storage and protocol. See the [current Helm configurations](../deploy/README.md).

```mermaid
flowchart TD
  A["SSO provider"] -->|SAML| B["SSO broker"]
  B -->|OIDC| P["Rust portal"]
  P -->|Show once| D["Developer"]
  P --> I["Identity schema"]
  Y["Directory or policy service"] -->|Access checks| S["Rust reconciler"]
  S --> I
  D -->|Personal token| C["BitBake"]
  C -->|WSS| R["Rust reader"]
  J["CI runners"] -->|Private WSS| W["Rust writer"]
  I -.->|Revoke| R
  I -.->|Service auth| W
  R -->|SELECT| H["Hash schema"]
  W -->|Report| H
```

In this split example, the developer copies a generated password into a private `~/.netrc` entry. A separate service accepts CI traffic. On a shared endpoint, personal tokens can publish only if both the account role and token scope authorize writing on that endpoint. [1–4]

### Decisions for the first release

| Decision | Design consequence |
|---|---|
| Configurable roles | Select read-only or read-write behavior per endpoint. Share one authoritative hash database per sstate trust domain. |
| Separate identity service | Keep the portal and directory checks outside the build request path. Use an existing SAML broker if available. A Rust worker maintains local authorization state. |
| Compatibility as a release gate | Target BitBake 2.20.0 first and test older clients separately. Reproduce Python behavior in a reference profile. Enforce stricter revocation for managed credentials. |

> **Evidence from the reference implementation**
>
> The original reference run covered 89 selected Python tests. In four client and transport combinations, deleting a user blocked a new login while an open stream still returned a hash. See the [Rust integration inventory](../tests/README.md) for current coverage.

## 2. From SSO login to a working build

The developer signs in through the configured SSO provider and receives a personal Hashserv username and a generated password. The SSO password never enters BitBake.

**1 · Authenticate in the browser**

Open the HTTPS portal and select Sign in with SSO. Use OIDC authorization code flow with PKCE. A SAML broker can provide that OIDC interface to the portal. [7–9]

**2 · Authorize one person and one device**

Check the configured issuer and audience. Bind the user to a signed stable subject and require a current positive entitlement decision. Never link accounts by email.

**3 · Create the credential**

The user names the workstation. The server selects a unique login and defaults to @read. A Publisher can request @read and @report on a new token. Show the secret once, its exact expiry and two copyable configuration blocks. List active devices and their expiry. Allow rotation, individual revocation and Revoke all.

### What the portal supplies

In the build’s local configuration, set the remote endpoint directly. These hostnames and identifiers are examples. The build host needs the Python WebSocket dependency and trust in the endpoint certificate. [2, 4]

```
BB_SIGNATURE_HANDLER = "OEEquivHash"
BB_HASHSERVE = "wss://hash-ro.example.org/ws"
```

Add this stanza to the existing `~/.netrc` with file mode 0600. The machine key must match the entire configured address, including the scheme, port if specified, path and trailing slash. [2, 4]

```
machine wss://hash-ro.example.org/ws
  login dev-7ac9-ws01
  password <generated-token-shown-once>
```

Verify identity using the stock command below. For this read-only example expect the assigned login and @read. A ping alone does not prove data access. Restart long-lived BitBake processes after replacing a cached credential.

```
bitbake-hashclient --address wss://hash-ro.example.org/ws get-user
```

Scope includes the standalone server and its CLI. BitBake’s in-process Python factory for auto mode stays in place. Replacing that factory would require a separate Python adapter.

> **Two configuration details matter**
>
> OE-Core checks BB_HASHSERVE_USERNAME and BB_HASHSERVE_PASSWORD before the file. Leave both unset for this flow. In the inspected auto mode, the local server opens BB_HASHSERVE_UPSTREAM without forwarding these credentials. Use a direct endpoint for personal access. [1, 2, 4]

## 3. Revocation must reach open streams

Successful login proves identity at sign-in. Hashserv owns the lifetime of the issued token and each connection using it. [8, 10]

### Enforce access at three points

**1 · Issue only after a fresh decision**

Accept signed assertions only at the broker. Pin issuer, audience, recipient, destination and request correlation. Check validity, prevent replay and rehearse certificate rollover. Disable automatic linking by email. In Rust validate issuer, signature, audience, state and nonce. Use a short server-side session, secure cookies, CSRF protection and fresh SSO for issuance. [7–9]

**2 · Detect loss of access independently of the browser**

Reconcile grants against a SCIM directory or policy service. Check the current account and group policy. Block issuance on incomplete checks, handle throttling and deny stale access. [11–15]

**3 · Revoke atomically and evict every connection**

On confirmed loss, lock the principal, increment its generation, revoke all its credentials and portal sessions, and append an event in one transaction. Notify every replica. Each process cancels affected streams and queued replies, closes sockets and rejects reconnects. Reconcile missed events from persistent state. Reject stale sync results. Re-enabling a user requires a new secret.

### Proposed initial settings

| Condition | Enforcement |
|---|---|
| Manual revocation | Deny fresh auth from commit. Target eviction within 5 seconds using notifications plus a 5-second local lease. Bound each lease by absolute expiry and freshness. |
| Directory change | Measure provider propagation, time to local commit, and final disconnection on each replica. |
| Access service or worker outage | Block issuance. Stop personal access when the last successful decision exceeds its 180-second freshness limit. Native accounts remain independent. |
| Token expiry | Default to 90 days. Configure a whole number of days. Rotation requires a valid portal session and starts a new lifetime. |

> **Where the guarantee ends**
>
> Changes to login or MFA policy may block browser access without changing directory membership. Use local revocation for immediate containment. Revocation cannot withdraw cached artifacts.

## 4. The protocol is stateful

Reproduce the server that unmodified BitBake clients observe. The 2.20.0 reference has 25 Hashserv handlers and inherits ping from bb.asyncrpc. The kit lists all 26 individually. [1–3]

### Connection state machine

Accept the `OEHASHEQUIV 1.1` greeting, parse optional headers until an empty message and honor needs-headers. Enter normal JSON RPC mode. Authenticate with the existing auth request. Store the principal, permissions and credential generation on the connection. Reauthenticate on reconnect.

```
{"auth":{"username":"dev-7ac9-ws01","token":"<generated-secret>"}}
{"result":true,"username":"dev-7ac9-ws01","permissions":["@read"]}
```

The two lines illustrate request and reply. TCP and Unix sockets use newline framing and a chunk-stream envelope for large JSON. Match the 32 KiB reference chunk constant and test its exact boundaries. WebSockets carry separate text messages, including an empty header terminator. WSS adds TLS.

| Commands by function | Observable behavior to preserve |
|---|---|
| ping, auth | Ping returns alive. Authentication establishes the current user, returns sorted permissions and is repeated after a reconnect. |
| get, get-outhash, get-stream, exists-stream | Preserve field names, optional full rows, nulls, with_unihash, ordered results and the difference between a missing mapping and a failed request. |
| report, report-equiv | A reader can submit report. An existing output returns its canonical hash. A miss echoes the proposed hash. Neither writes. Only the writer registers report-equiv. |
| get-stats, reset-stats, backfill-wait, get-db-usage, get-db-query-columns | Match response keys, units, counters, queue waiting and backend-specific metadata. The reader omits reset-stats and backfill-wait. |
| remove, clean-unused, gc-mark, gc-mark-stream, gc-status, gc-sweep | Use a privileged maintenance route. Preserve filter semantics, counts, mark changes and refusal to sweep with an incorrect mark. |
| get-user, get-all-users, become-user, new-user, refresh-token, set-user-perms, delete-user | Preserve self-service rules, impersonation and permission expansion in the reference profile. In production segregate managed identities and block privilege changes through legacy user RPCs. |

### Streaming and failures

Switch with a JSON command and a JSON "ok" reply. Then exchange raw messages. A lookup miss is an empty message and existence returns true or false as text. GC uses JSON per item. Drain accepted work in order, accept END, return raw ok and resume RPC. Handle reconnects with unacknowledged requests.

For invocation errors, return the invoke-error envelope and close. Unknown commands such as report-equiv on the reader follow the reference disconnect path. A revoked stream must close without inserting an error string that a client might interpret as a hash.

## 5. Preserve the meaning of a hash

BitBake calculates task and output hashes. Hashserv records which tasks have equivalent output. A wrong unihash can change build reuse even when every message is syntactically valid. [1, 4, 5]

### Use PostgreSQL for the shared service

Keep the reference hash tables and add an isolated identity schema. Use a SQLite adapter for local parity and import. Verify the existing backend before committing to any migration. Keep hash data aligned with the corresponding shared-state cache and its retention policy.

| Relation | Key and behavior |
|---|---|
| unihashes_v3 | Unique (method, taskhash). Store unihash and gc_mark. Index unihash for existence queries. Preserve the first mapping for a task even if a later report has different output. |
| outhashes_v2 | Unique (method, taskhash, outhash). Index (method, outhash). Preserve created, owner, PN, PV, PR, task and outhash_siginfo. Multiple tasks can share an output. |
| config and users | Preserve current GC mark and legacy username, verifier and permissions. Import only approved identities. Preserve native verifier encoding for migration. |
| hs_grants | Bind the signed subject to the issuer and client. Track authorization status, epoch and freshness. |
| hs_devices | Unique username per device, subject, verifier, label, expiry and revocation. |
| hs_publishers and hs_write_tokens | Record publishing authority and explicit token scope independently. Verify both before storing personal reports. |
| hs_hash_stats | Expose aggregate counts to the portal through a database view. |
| hs_audit | Durable event ID, actor, action, target and time. Separate application audit from fast lookup metrics. Never record secret values. |

### Write algorithm and concurrency

**1 · Validate and record the output**

Validate the proposed unihash as exactly 64 lowercase hexadecimal characters. Do not impose that rule on every taskhash. Override the supplied owner with the authenticated username. On duplicate output triples preserve the original row. [1, 5]

**2 · Resolve without replacing a previous mapping**

For a new row, find the oldest joined output match for the same method and output, excluding this task. Otherwise use an upstream candidate if configured, then the proposed hash. Insert with ON CONFLICT DO NOTHING and re-read the winner. Compare exact duplicate and orphan cases with Python.

**3 · Protect races and GC**

Use short transactions and consistent locks on output and task keys. Avoid holding locks across upstream calls. Recheck after fetching. Preserve the active mark for new mappings. Test concurrent reporting, switching marks, sweep and cleanup against the actual backend.

## 6. Rust services and Kubernetes boundaries

Use a single binary and shared storage code. Choose one or more server instances, replica counts, connectivity and database permissions independently of SSO.

| Component | Responsibilities and access |
|---|---|
| hashservd | Tokio connection tasks, TCP and Unix sockets, WebSocket adapter and a per-connection state machine. Tokio cancellation tokens terminate revoked sessions. Use bounded queues and preserve response order. |
| protocol + core | Serde message types and dynamic extensions for optional metadata. Keep auth, permission checks and hash resolution separate from framing. Support upstream reads, ordered pipelining and backfill. Reject read-only plus upstream at startup. |
| storage + migrator | SQLx pools for PostgreSQL and SQLite. A dedicated job owns schema changes. Reader pods receive SELECT-only hash access and narrowly scoped credential checks. Writer pods receive only the DML needed for reports. |
| portal | Axum with static HTML and a JSON API. Provide sign-in, scoped token management, role assignment and hash statistics. Require CSRF-safe POST requests, owner checks and an explicit audit trail. The portal has no write access to hash tables. |
| directory worker | Check current entitlement for each active subject. Persist grants and recheck durable state after disconnects. [15] |
| operator job | A separate internal administrative profile handles GC and native account operations. Use narrowly scoped operator identities, break-glass approval and audit for impersonation. Never grant these rights to build jobs. |

### Production controls

**Developer path in the split example.** Expose the managed endpoint over WSS. Keep the portal on a separate HTTPS host. Require authentication and enforce @read for device tokens.

**Publisher path in the split example.** Use private WSS and give each service account @read and @report. On shared endpoints, preserve per-account permissions and review network exposure.

**Secret storage.** Encode 48 random bytes as Base64 with a dot and underscore replacing plus and slash. For managed secrets use a keyed HMAC-SHA-256 verifier with a separate versioned key and constant-time comparison. Isolate the native salted verifier. Disable caching, analytics and request-body logging on issuance pages.

> **Scaling rule**
>
> Check the session generation locally before processing and sending each stream item. Coalesce database lease renewal across connections. Scale readers by connection count, queue depth and latency. Protect PostgreSQL with per-pod pool limits and test the effect of long-lived sockets.

## 7. What the baseline proves

These results establish expected behavior for the Rust implementation. All runs used the Python reference server on loopback with synthetic data.

### Executed locally against BitBake 2.20.0

| Client and scope | Result | What was checked |
|---|---|---|
| 2.20.0 TCP | 45 / 45 | Selected upstream tests, including the upstream pipelining test with simulated latency. |
| 2.20.0 WebSocket | 44 / 44 | Same common suite over plain WebSocket with temporary SQLite databases. |
| 2.20.0 and 2.8.1 | 4 probes | Each client used TCP and WebSocket against a reader and writer sharing SQLite. Tested native login, CLI .netrc lookup, ordered batches, owner attribution and deletion. |
| 2.20.0 and 2.8.1 | 2 WSS tests | Both clients validated a temporary TLS certificate and read a hash over /ws. Only the exact WSS address worked as the CLI machine key. |

All four paired probes confirmed read-only hit and miss behavior with no insertions. After deletion each open stream still returned a known hash. Fresh logins failed.

The runner supplied a missing bb import in the test module. Client and server code were unchanged. The environment blocked Unix sockets. Stress, slow startup, PostgreSQL, production ingress, full builds and live SAML remain unverified. [6]

### Definition of 100% client compatibility

**A · Freeze the supported matrix**

Pin deployed clients, patches, transports, databases, flags and topologies. Both versions use protocol 1.1. Only 2.20 offers gc-mark-stream in this pair.

**B · Compare the same workloads**

Run stock clients against identical Python and Rust snapshots. Compare replies, errors, disconnects, ordering and database effects. Normalize only volatile fields such as elapsed time, random secrets and timestamps.

**C · Exercise paths the external runner skips**

Use TestHashEquivalenceExternalServer on disposable data. It deletes rows and skips multi-server and user-list tests. Add a Rust process launcher. Test upstream chains, the CLI, 32 KiB boundaries, large metadata, IPv6 and disconnects. [6]

> **Release rule**
>
> Require all in-scope cases to pass with no unexplained skips or result differences. Document stricter production access separately. Validate real builds with matching task outcomes and expected sstate reuse before switching any writer.

## 8. Cut over the reader first

Planning estimate of 10–14 elapsed weeks with two experienced Rust engineers and part-time platform and IAM support. Re-estimate after inventory. The range assumes an available database and SSO broker.

| Window | Work and milestone | Acceptance gate |
|---|---|---|
| Week 1 | Inventory exact clients, schema, current grants, traffic, cache boundaries and build duration. Capture redacted test scenarios. | Check out the production versions. Establish baseline p50, p95, p99, throughput and error rates. |
| Weeks 2–3 | Implement CLI and environment compatibility, transport framing, auth, ordered streams and read-only report. | Reference clients pass reader tests. Reader role cannot change data or create tables. |
| Weeks 3–6 | Build the Rust portal and directory worker in parallel. Integrate the SAML broker, token lifecycle, audit and active session eviction. | Demonstrate offboarding across replicas, token rotation, stale directory handling and CI isolation. |
| Weeks 4–8 | Implement reports, equivalence, native accounts, upstream fallback, backfill, maintenance, GC and both database adapters. | Replay the full RPC matrix on cloned data. Resolve race cases and validate import and rollback. |
| Weeks 8–10 | Run integration, outage and load tests through the real ingress. Compare clean, incremental and sstate-heavy builds. | No divergent mappings. Provisional target of at least reference throughput and p95 latency within 10% at equal load. |
| Weeks 10–14 | Shadow reads, pilot opt-in devices, expand the reader cohort, then schedule a single writer handover. | Promote only after a full CI cycle and a tested rollback. Track active builds, reconnects, pool saturation and stale grants. |

### Migration and rollback

**1 · Rehearse from a consistent copy**

Snapshot hash tables, user verifiers, schema, sequences and GC configuration. Validate row counts and deterministic checksums by method plus sampled full lookups. If the current store is SQLite, migrate to PostgreSQL in a separate, rehearsed step. Never share a live SQLite file across pods.

**2 · Maintain a single authoritative writer**

With compatible PostgreSQL tables, leave Python writing while Rust shadows reads. Avoid duplicating mutations. Pause reports, GC and backfill, drain the old writer, verify final state and switch the private Service. Keep old pods scaled down and the previous schema usable.

**3 · Roll back without reopening access**

On mapping divergence, unauthorized access or sustained regression, stop Rust writes, check the shared schema and switch back to the tested Python writer. For a changed backend, replay the captured delta before switching. Drain old sockets. Keep personal access closed if the fallback cannot enforce revocation.

## 9. Evidence and implementation inputs

The links below identify the pinned BitBake implementation and applicable SSO and directory standards.

### Source index   /   select a blue link

1. **Server logic**  [Hashserv handlers](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/hashserv/server.py#L294-L942) · [Command-line flags](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/bin/bitbake-hashserv) · [Setup](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/hashserv/__init__.py)
2. **Client behavior**  [BitBake 2.20.0](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/hashserv/client.py) · [BitBake 2.8.1](https://github.com/openembedded/bitbake/blob/6b443060ee96a62efb94723c97f22b51c9b20507/lib/hashserv/client.py) · [hashclient CLI](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/bin/bitbake-hashclient#L434-L458)
3. **Async RPC**  [Framing](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/bb/asyncrpc/connection.py) · [Client headers](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/bb/asyncrpc/client.py) · [Dispatch and errors](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/bb/asyncrpc/serv.py)
4. **Build configuration**  [OE-Core credentials](https://github.com/openembedded/openembedded-core/blob/419c1b0f1ed0e3ce22b1022061f763d007883121/meta/lib/oe/sstatesig.py#L350-L373) · [Signature generator](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/bb/siggen.py) · [Auto server](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/bb/cooker.py#L329-L370)
5. **Storage**  [SQLite](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/hashserv/sqlite.py) · [SQLAlchemy](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/hashserv/sqlalchemy.py) · [Yocto deployment guide](https://docs.yoctoproject.org/dev-manual/hashequivserver.html)
6. **Reference tests**  [Test classes](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/hashserv/tests.py) · [External runner](https://github.com/openembedded/bitbake/blob/7f7ae8cd58993a389adbd130b07ea5de8415d2f9/lib/hashserv/tests.py#L1861-L1900) · [Yocto versions](https://wiki.yoctoproject.org/wiki/Releases)
7. **SSO** [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html)
8. **Discovery** [OIDC provider metadata](https://openid.net/specs/openid-connect-discovery-1_0.html)
9. **Web controls**  [OWASP SAML guidance](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html) · [Secret management](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)
10. **Authorization** [Deployment and revocation policy](../deploy/identity.md)
11. **Account checks** [SCIM core schema](https://www.rfc-editor.org/rfc/rfc7643)
12. **Directory protocol** [SCIM API](https://www.rfc-editor.org/rfc/rfc7644)
13. **Bearer tokens** [RFC 6750](https://www.rfc-editor.org/rfc/rfc6750)
14. **Throttling** [HTTP 429](https://www.rfc-editor.org/rfc/rfc6585#section-4)
15. **Local enforcement**  [PostgreSQL NOTIFY](https://www.postgresql.org/docs/current/sql-notify.html) · [Kubernetes NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)

### Implementation checklist

**Confirm before deployment.** Record the running BitBake and OE-Core revisions, storage, network entry points, topology, longest build, SSO issuer and access policy.

**Access permissions.** Review the read-only authorization service credential with the identity team. Check which claims identify the account and test revocation before deployment. [11–14]

**Test kit.** The compatibility directory contains the editable design, RPC matrix, reference runner, reader and writer probe, WSS check and raw results. No upstream source, operational credentials or production data are included.

> **First milestone**
>
> Demonstrate a stock developer client authenticating to the Rust reader, resolving a known hash, receiving a read-only report response and losing the open connection after revocation. Verify that a concurrent CI write still succeeds.
