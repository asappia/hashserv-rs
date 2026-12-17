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

export CARGO_TARGET_DIR="$PWD/target/doc-build"
if [[ "${1:-}" == "--use-ci-screenshots" && "${GITHUB_ACTIONS:-}" == "true" ]]; then
    export CARGO_TARGET_DIR="$PWD/target"
fi
# Keep the footer path intact even when the checkout path contains spaces.
export CARGO_ENCODED_RUSTDOCFLAGS=$'-Dwarnings\x1f--html-after-content\x1f'"$PWD/docs/rustdoc-footer.html"
cargo test --locked --doc
# Check both targets from a clean doc tree so stale pages cannot mask a collision.
rm -rf "$CARGO_TARGET_DIR/doc"
cargo doc --locked --no-deps --lib --bins
test -s "$CARGO_TARGET_DIR/doc/hashserv_rs/index.html"
test -s "$CARGO_TARGET_DIR/doc/hashserv_model/index.html"
mv "$CARGO_TARGET_DIR/doc" target/site/api
python docs/rustdoc.py
python tests/pages.py
