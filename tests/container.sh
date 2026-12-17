#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Alessandro Sappia
# SPDX-License-Identifier: GPL-2.0-only
# Build once. kind and the GHCR publisher consume this exact image archive.
set -euo pipefail
image=hashserv-rs:ci
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml","rb"))["package"]["version"])')
revision=${GITHUB_SHA:-$(git rev-parse HEAD)}
source="https://github.com/${GITHUB_REPOSITORY:-asappia/hashserv-rs}"
docker build --pull --provenance=false -t "$image" \
    --label "org.opencontainers.image.source=$source" \
    --label "org.opencontainers.image.version=$version" \
    --label "org.opencontainers.image.revision=$revision" .
docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}} {{.Size}} bytes' "$image"
test "$(docker image inspect --format '{{.Config.User}}' "$image")" = 65532:65532
flags=(--rm --read-only --network none --cap-drop ALL --security-opt no-new-privileges)
test "$(docker run "${flags[@]}" "$image" --version)" = "hashserv-rs $version"
docker run "${flags[@]}" --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
    "$image" --database /tmp/hashserv.db --migrate-only
container=$(docker create "$image")
trap 'docker rm "$container" >/dev/null' EXIT
docker export "$container" | tar -tf - > target/image-files.txt
grep -Fxq 'etc/ssl/certs/ca-certificates.crt' target/image-files.txt
grep -Fxq 'usr/share/doc/hashserv-rs/LICENSE' target/image-files.txt
if grep -E '(^|/)(sh|bash|dash|busybox|apt|apt-get|dpkg|cargo|rustc)$' target/image-files.txt; then
    echo "Unexpected runtime tool" >&2
    exit 1
fi
docker save -o target/hashserv-rs.tar "$image"
sha256sum target/hashserv-rs.tar

if [[ -n ${GITHUB_OUTPUT:-} ]]; then
    echo "archive_sha256=$(sha256sum target/hashserv-rs.tar | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
    # Backfill a missing image for an existing stable release only when the
    # binary inputs and bundled license still match the tag. Never move a tag.
    tag="refs/tags/v$version"
    if [[ "$GITHUB_REF" == refs/tags/v* && "$GITHUB_REF" != "$tag" ]]; then
        echo "Git tag does not match Cargo.toml" >&2
        exit 1
    fi
    if [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] &&
       git show-ref --verify --quiet "$tag" &&
       git diff --quiet "$tag" HEAD -- .cargo Cargo.toml Cargo.lock build.rs src web deploy/grants.sql LICENSE; then
        echo "release=$version" >> "$GITHUB_OUTPUT"
    fi
fi
