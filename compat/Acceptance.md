# Release checklist for a Rust candidate

Treat each checked item as a CI or staging artifact tied to the server image digest, client revisions, environment, database schema and policy profile. All items below are future work.

## 1. Standalone server compatibility

- [ ] For each client revision, run compatibility mode and the actual production policy separately. Use the protocol matrix to enumerate every handler and the difference between an absent handler and denied permission. Baseline 2.20 registers 13 commands on the reader and 26 on the full server. This includes inherited ping.
- [ ] Match server flags and environment precedence for binding, database, upstream, read-only mode, anonymous permissions, bootstrap admin, log level and reuseport. Match startup error and exit behavior. Use explicit anonymous @none in deployed services. Confirm the legacy anonymous defaults only in isolated compatibility tests.
- [ ] Replay valid, missing and malformed protocol headers, optional response headers, broken framing, large UTF-8 metadata, JSON lengths of 32766, 32767 and 32768, empty raw replies and repeated transitions. Compare JSON structurally, but compare raw stream messages in order exactly.
- [ ] Exercise TCP IPv4 and IPv6, Unix including a long path, WS and WSS. Check partial sends, reconnect and replay, slow consumers, half-closed connections, ingress idle timeouts, pod drains and connection redistribution.
- [ ] Compare every native permission from the matrix including @none, @all and anonymous rules. Verify self-service behavior and impersonation on reconnect. Validate token format, old verifier import and bootstrap user behavior without logging tokens.
- [ ] Start disposable local Python and Rust processes on separate copies of identical data. Override only the upstream test fixture responsible for launching and stopping servers. Preserve test bodies, assertions and the stock client. Provide a separate launcher for tests that require upstream restart, a shared store and two simultaneous endpoints.
- [ ] Use the upstream external-server suite on a throwaway database only. BB_TEST_HASHSERV, BB_TEST_HASHSERV_USERNAME and BB_TEST_HASHSERV_PASSWORD select an endpoint and test operator. The fixture deletes test rows and skips cases needing extra servers. Preserve a fail and skip report per client and transport.
- [ ] Check that the exact build signature handler reads credentials. Use direct BB_HASHSERVE for human access. If auto mode with an authenticated upstream is mandatory, budget a separate adapter and explicitly test identity forwarding. Never silently switch clients to a shared anonymous identity.

## 2. Storage correctness and operational recovery

- [ ] Compare full rows and optional fields on each supported backend. Explicitly test timestamp formatting, missing metadata, duplicate reports, ownership, conflicting same-task reports, distinct tasks sharing an output and races across concurrent writers. Verify allowable interleavings with identical ordering first.
- [ ] Reconcile row keys and canonical unihashes after every mutation. Check mixed local hits, upstream misses, asynchronous backfill ordering and interrupted upstream sessions. Verify stale marks, new writes during a GC cycle, a wrong sweep mark, filters, cleanup age boundaries and counts.
- [ ] Run actual clean, incremental and shared-state builds with the same inputs, signatures and shared-state mirror. Compare reuse, task outcomes and short-circuiting when the server is unavailable. Include the report-equiv path on a reader and compare warnings and fallback behavior.
- [ ] Collect request latency by command, stream batch completion, queries per second, hit and miss rates, CPU, memory, active connections, queue depth, backfill lag and database saturation. Compare at the same workload, pod limits and database size. Prove the agreed thresholds under steady traffic and bursts.
- [ ] Rehearse snapshot, restore, read shadowing and writer handover. Confirm no two active writer implementations. If stores change, capture and replay every mutation after the restore point or keep writes paused. Verify rollback against a fresh comparison of stored mappings and permission state.

## 3. Managed credentials and SSO lifecycle

- [ ] Configure a dedicated SSO client and live authorization source. Test stable subject mapping, signature rollover, rejected issuers and audiences, and stale and replayed credentials.
- [ ] Create a device from a freshly authenticated session. The browser supplies a device label only. Server-side policy fixes permission, principal and endpoint. Validate personal ownership, same-site session protection, CSRF, no-store headers and redaction. Confirm secret material never appears in an audit row, log, trace, URL, command line or analytics event.
- [ ] Validate token usage on the intended endpoint only. Verify Publisher writes, demotion, re-grant and the read-only endpoint limit. Deny anonymous data access, writes from Reader tokens, user-admin escalation, legacy refresh for managed identities, cross-device access to the portal and reuse of a rotated token. Test a concurrently active CI credential and its separate rotation procedure.
- [ ] Verify enabled accounts and group membership in SCIM mode, or live policy decisions. Test throttling, timeouts, stale data, clock skew and an interrupted reconciliation. Prevent an older decision reviving access.
- [ ] Test manual revocation, rotation, expiry, account deletion or disablement, group removal and removal of the group from the application. For each case keep active and idle streams on multiple pods, include queued replies, attempt a new login and verify continued CI writes. Attempt re-enablement and confirm old secrets remain revoked.
- [ ] Measure time from directory change to visibility, local commit, last request, last reply and disconnect on every replica. Reject authentication after revocation. Verify stale access ends within the configured limit. Test browser logout separately from token revocation.
- [ ] Validate expiry against long builds. Verify that disabling new issuance, pausing the reader and leaving CI active is an acceptable emergency procedure. Never fall back to anonymous access. Keep the artifact mirror under its own access policy.
