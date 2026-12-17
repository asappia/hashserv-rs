# Rust documentation

The server and the in-memory model share a rustdoc search index. Both references link to the source used to build this guide.

## Server implementation

<a class="md-button md-button--primary" href="../api/hashserv_rs/">Open server rustdoc →</a>

The server reference includes private items so you can follow an RPC from the listener to a transaction. Private interfaces can change between releases.

| Question | Start here |
|---|---|
| How are stream lines, JSON chunks and WebSocket frames decoded? | <a href="../api/hashserv_rs/wire/index.html">wire</a> |
| Which requests can use the upstream? | <a href="../api/hashserv_rs/rpc/index.html">rpc</a> |
| How does storage choose a winning unihash? | <a href="../api/hashserv_rs/db/index.html">db</a> |
| When are permissions checked again? | <a href="../api/hashserv_rs/auth/index.html">auth</a> |
| How are login and ongoing access validated? | <a href="../api/hashserv_rs/identity/index.html">identity</a> |
| What happens when a token rotates? | <a href="../api/hashserv_rs/portal/index.html">portal</a> |

## In-memory model

<a class="md-button" href="../api/hashserv_model/">Open library rustdoc →</a>

The library’s `hashserv_model::Store` models the equivalence rules without network or SQL dependencies. Its executable example demonstrates two tasks that share an output. Run `cargo test --locked --doc` to verify the example.

## Generate the references locally

Run this command from the repository root to generate both references.

```sh
cargo doc --locked --no-deps --lib --bins
```

Open `target/doc/hashserv_rs/index.html` for the server or `target/doc/hashserv_model/index.html` for the library. If you previously imported `hashserv_rs::Store`, use `hashserv_model::Store`. The package and executable are still named `hashserv-rs`.

See the [site build instructions](https://github.com/asappia/hashserv-rs/blob/main/docs/README.md) for the complete guide and browser checks.
