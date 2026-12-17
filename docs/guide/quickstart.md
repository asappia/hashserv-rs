# Run a local hash server

If you already have a database or a running Python server, start with [Replace an existing Python Hashserv](migration.md).

This example runs one process with SQLite on the loopback interface. Use a private test machine. Anyone who can reach this listener can read and report mappings.

## Build and start

Install Rust with Cargo, a C compiler, CMake and pkg-config on Linux. Run these commands from the repository root.

```sh
cargo build --release --locked
target/release/hashserv-rs \
  --bind 127.0.0.1:8686 \
  --database ./hashserv.db \
  --anon-perms @read,@report
```

The first launch creates the schema in `hashserv.db`. Leave the terminal open. The default anonymous policy is `@none` when you omit the permissions flag.

## Check the connection

In a second terminal, enter your BitBake build environment and run the client.

```sh
bitbake-hashclient --address 127.0.0.1:8686 ping
```

A successful ping confirms that the listener speaks the protocol. It does not check that a particular account can write.

## Connect the build

Set the following in `conf/local.conf`. Use the signature handler for hash equivalence supported by your build configuration.

```ini
BB_HASHSERVE = "127.0.0.1:8686"
```

Run a build, then inspect the effective setting with `bitbake -e | grep '^BB_HASHSERVE='`. If the build runs in a container, its loopback address belongs to that container.

## Move to shared storage

For a shared service, choose [a Helm configuration](deploy/index.md) and a protected endpoint. The chart supports internal or external PostgreSQL. Use [personal credentials](tokens.md) over WSS for an SSO deployment.

To stop the local server, press **Ctrl+C**. Restart with the same database path to keep the mappings.
