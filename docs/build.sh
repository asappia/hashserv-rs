#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alessandro Sappia
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ "${1:-}" != "--use-ci-screenshots" ]]; then
    python tests/responsive.py
fi
python docs/prepare.py
python -m mkdocs build --strict

# Both targets are named hashserv_rs. Move each complete rustdoc tree,
# including its search index and source links, before building the next.
export CARGO_TARGET_DIR="$PWD/target/doc-build"
if [[ "${1:-}" == "--use-ci-screenshots" && "${GITHUB_ACTIONS:-}" == "true" ]]; then
    export CARGO_TARGET_DIR="$PWD/target"
fi
# Cargo runs rustdoc in the directory containing each manifest. Pass the
# absolute footer path as a single argument, even when the checkout has spaces.
export CARGO_ENCODED_RUSTDOCFLAGS=$'-Dwarnings\x1f--html-after-content\x1f'"$PWD/docs/rustdoc-footer.html"
cargo test --locked --doc
mkdir -p target/site/api
build_reference() {
    local section="$1"
    shift
    rm -rf "$CARGO_TARGET_DIR/doc"
    cargo "$@"
    test -s "$CARGO_TARGET_DIR/doc/hashserv_rs/index.html"
    mv "$CARGO_TARGET_DIR/doc" "target/site/api/$section"
}
build_reference model doc --locked --no-deps --lib
# Cargo also schedules the same-named library when documenting the binary.
# A standalone manifest points to the original entry point, sharing the lock
# file and build cache but exposing just the server target to rustdoc.
mkdir -p target/doc-server
cp Cargo.lock target/doc-server/
cat Cargo.toml - > target/doc-server/Cargo.toml <<'TOML'

[[bin]]
name = "hashserv-rs"
path = "../../src/main.rs"
TOML
build_reference server doc --locked --no-deps --document-private-items \
    --manifest-path target/doc-server/Cargo.toml
python docs/rustdoc.py
python tests/pages.py
