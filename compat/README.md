# Hashserv compatibility kit

This kit accompanies the design for a Rust replacement of the standalone BitBake Hash Equivalence server. It contains a reproducible Python baseline, a protocol inventory and client probes. It does not contain a Rust implementation or a real credential.

Run the commands below from the `compat` directory. The full-server probes target a later milestone. For the current prototype use the [root instructions](../README.md).

## Contents

| File | Purpose |
|---|---|
| Architecture.md | Editable design with a Mermaid diagram and links to pinned source |
| Protocol_matrix.csv | All 26 commands, registration by mode, required permissions, request and reply summaries and test cases |
| run_reference.py | Selected tests from the upstream Python checkout |
| probe.py | Launch a private, temporary reader and writer pair, then exercise stock clients and the CLI |
| check_wss.py | Test a temporary TLS endpoint, certificate trust and exact-address matching |
| evidence/ | Recorded Python results from the two client versions |
| Acceptance.md | Implementation checklist for a future candidate and deployed identity system |

## Reproduce the baseline

The experiments used Linux, Python 3.12.16, websockets 16.0, OpenSSL, temporary SQLite databases and loopback connections. Use a disposable development environment. The scripts use the Python interpreter from PATH and a checkout supplied by PYTHONPATH. Keep the virtual environment active. The checkout must include the executable bin scripts.

The reference server and client are [BitBake 2.20.0](https://github.com/openembedded/bitbake/tree/7f7ae8cd58993a389adbd130b07ea5de8415d2f9). An additional client is [BitBake 2.8.1](https://github.com/openembedded/bitbake/tree/6b443060ee96a62efb94723c97f22b51c9b20507). Build integration was reviewed in [OE-Core yocto-6.1](https://github.com/openembedded/openembedded-core/blob/419c1b0f1ed0e3ce22b1022061f763d007883121/meta/lib/oe/sstatesig.py#L350-L373) and [Scarthgap](https://github.com/openembedded/openembedded-core/blob/f8a0c99b3a8130d2ce60ecdec01f0b6c4b79b305/meta/lib/oe/sstatesig.py#L324-L343). Replace these pins with deployed revisions for the release matrix. These are selected source revisions and do not establish the versions deployed at your site.

Run from a fresh unpacked directory. Git and pip need network access only while preparing the environment. Run the tests with a clean shell without proxy settings or production secrets.

```bash
set -eu
python3 -m venv .venv
. .venv/bin/activate
python -m pip install websockets==16.0
git clone https://github.com/openembedded/bitbake.git bb220
git -C bb220 checkout --detach 7f7ae8cd58993a389adbd130b07ea5de8415d2f9
git -C bb220 worktree add --detach "$PWD/bb28" 6b443060ee96a62efb94723c97f22b51c9b20507
export NO_PROXY=localhost,127.0.0.1
export PYTHONPATH="$PWD/bb220/lib"
python run_reference.py
python probe.py
python check_wss.py
export PYTHONPATH="$PWD/bb28/lib"
python probe.py --server "$PWD/bb220/bin/bitbake-hashserv"
python check_wss.py --server "$PWD/bb220/bin/bitbake-hashserv"
```

The runner targets 89 test instances at the 2.20.0 pin. It binds the missing bb module name for upstream test cleanup and the upstream latency proxy. It changes no client or server methods. Without that binding, direct unittest execution raised NameError in those two code paths. The runner fails if cases skip or the count changes. Its results cover TCP and plain WebSocket with SQLite. Stress and slow-start tests are excluded. An initial Unix transport attempt failed at socket creation with EPERM in this environment. Repeat it on an unrestricted Linux CI worker before declaring parity. No real SSO deployment, production ingress, PostgreSQL instance or end-to-end Yocto build was tested.

The paired probe starts subprocesses with a temporary directory and a temporary bootstrap credential. Its local operator creates a native reader and writer. It tests @none, get-user via a private .netrc, owner attribution, read-only hit and miss behavior, absence of reader insertions, ordered streams and user deletion. The recorded value "allowed" describes reuse of an established stream immediately after native deletion. A new connection must be denied. This observation is a security reason to handle managed identities separately.

The WSS check uses a local TLS terminator forwarding exclusively to the test reader. It trusts a generated short-lived certificate inside the test processes and relies on normal certificate and IP validation. The URL includes a dynamic port and /ws. The negative control uses a bare hostname. Both are checked with the upstream CLI. The subsequent streamed lookup uses an explicit personal username and secret through the upstream Python API. The temporary certificate is never installed system-wide.

## Test a Rust candidate

Build a trusted local executable implementing the reference CLI and temporary SQLite database mode. Run these probes against its isolated compatibility profile. The runner never accepts a remote deployment URL. Server flags, environment and the test database directory are in probe.py.

```bash
export PYTHONPATH="$PWD/bb220/lib"
python probe.py --server /absolute/path/to/bitbake-hashserv-rs
python check_wss.py --server /absolute/path/to/bitbake-hashserv-rs
```

Repeat with bb28/lib. The optional flag `--expect-open denied` checks **immediate** rejection of the first post-delete request, which is stronger than a five-second eviction target. It is applicable only to an implementation that promises this exact behavior for native accounts. An abrupt transport failure is only a symptom. Always verify revocation events, cause and timing in the managed identity tests.

The reference runner always runs Python. Port its process setup to launch Rust before counting any of its cases as Rust compatibility evidence. Use the checklist in Acceptance.md to cover production policy, database effects, WSS ingress and SAML.
