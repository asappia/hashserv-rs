# Rust documentation

Cargo builds two references from the same revision as this guide. Each has its own search index and links to the corresponding Rust source.

## Server implementation

<a class="md-button md-button--primary" href="../api/server/hashserv_rs/">Open server rustdoc →</a>

The server reference includes private items so you can follow an RPC from the listener to a transaction. Private interfaces can change between releases.

| Question | Start here |
|---|---|
| How are stream lines, JSON chunks and WebSocket frames decoded? | <a href="../api/server/hashserv_rs/wire/index.html">wire</a> |
| Which requests can use the upstream? | <a href="../api/server/hashserv_rs/rpc/index.html">rpc</a> |
| How does storage choose a winning unihash? | <a href="../api/server/hashserv_rs/db/index.html">db</a> |
| When are permissions checked again? | <a href="../api/server/hashserv_rs/auth/index.html">auth</a> |
| How are login and ongoing access validated? | <a href="../api/server/hashserv_rs/identity/index.html">identity</a> |
| What happens when a token rotates? | <a href="../api/server/hashserv_rs/portal/index.html">portal</a> |

## In-memory model

<a class="md-button" href="../api/model/hashserv_rs/">Open library rustdoc →</a>

The library’s `Store` models the equivalence rules without network or SQL dependencies. Its executable example demonstrates two tasks that share an output. Run `cargo test --locked --doc` to verify the example.

## Generate the references locally

Run the library command from the repository root. Use the site build for the full reference. The library and binary both resolve to `hashserv_rs`. The build creates a temporary server-only manifest with the same dependencies and lockfile so Cargo can document the original server source independently.

```sh
cargo doc --locked --no-deps --lib --target-dir target/model
bash docs/build.sh
```

See the [site build instructions](https://github.com/asappia/hashserv-rs/blob/main/docs/README.md) for the complete guide and browser checks.
