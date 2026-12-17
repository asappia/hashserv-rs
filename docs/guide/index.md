---
hide:
  - toc
---

<div class="intro" markdown="1">

<span class="kicker">hashserv-rs &nbsp; / &nbsp; OEHASHEQUIV 1.1</span>

# Hash equivalence for BitBake

Different tasks can produce the same output. **hashserv-rs** records that relationship so BitBake can reuse existing build results across machines.

[Run a local server](quickstart.md){ .md-button .md-button--primary }
[Connect with SSO](tokens.md){ .md-button }

</div>

## Already running Python Hashserv?

Keep the same BitBake clients and endpoint. The [server migration guide](migration.md) explains how to preserve hashes and native accounts, update the schema once and verify the switch before reopening writes.

## Choose your starting point

<div class="grid cards" markdown="1">

-   **Build developers**

    Use one credential per device. Connect BitBake, verify your permissions and replace a token before it expires.

    [Create and rotate tokens →](tokens.md)

-   **Portal administrators**

    Decide who can publish mappings. Learn how a token’s scope and the server’s mode affect writes.

    [Manage access →](roles.md)

-   **Platform engineers**

    Run a single endpoint or several services against one PostgreSQL database. Choose how to manage the database and configure SSO.

    [Deploy with Helm →](deploy/index.md)

-   **Contributors**

    Trace a request from the wire to the database, run the executable model and check the 26 commands in the compatibility matrix.

    [Explore the Rust code →](rust.md)

</div>

## What happens to a report?

Suppose two tasks use the same signature method. The first reports output `O` with unihash `A`. The second reports the same output with a different candidate `B`. A writer can map both tasks to `A`. A reader can return `A` without adding the second mapping. Existing task mappings keep their original value.

The hash server stores mappings and metadata. The build still needs access to the corresponding shared-state artifacts.

[Browse the RPC reference](protocol.md) · [Review the test inventory](tests/index.md)
