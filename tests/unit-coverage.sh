#!/usr/bin/env bash
# Measure the Rust unit-test harnesses only. No application or integration runs.
set -euo pipefail
cd "$(dirname "$0")/.."
tools="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin"
out="$PWD/target/unit-coverage"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

# Instrument workspace crates without recompiling third-party dependencies.
cat > "$work/instrument" <<'EOF'
#!/bin/sh
exec "$@" -C instrument-coverage
EOF
chmod +x "$work/instrument"
RUSTC_WORKSPACE_WRAPPER="$work/instrument" cargo test --locked --workspace --all-features \
    --lib --bins --no-run --message-format=json-render-diagnostics > "$work/build.json"
mapfile -t binaries < <(jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable != null) | .executable' "$work/build.json")
(( ${#binaries[@]} > 0 ))
objects=("${binaries[0]}")
for binary in "${binaries[@]}"; do
    LLVM_PROFILE_FILE="$work/%m-%p.profraw" "$binary"
    if [[ "$binary" != "${binaries[0]}" ]]; then objects+=(-object "$binary"); fi
done
"$tools/llvm-profdata" merge -sparse "$work"/*.profraw -o "$work/unit.profdata"
args=("${objects[@]}" -instr-profile="$work/unit.profdata" -ignore-filename-regex='(/tests/|/tests\.rs$|/target/|/\.cargo/|^/rustc/)')
"$tools/llvm-cov" report "${args[@]}" | tee "$out/report.txt"
"$tools/llvm-cov" export -summary-only "${args[@]}" > "$out/summary.json"
"$tools/llvm-cov" show -format=html -output-dir="$out/html" "${args[@]}"
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    {
        echo '### Rust unit coverage'
        echo 'Only library and binary unit tests contribute to these counts.'
        echo
        echo '~~~text'
        cat "$out/report.txt"
        echo '~~~'
    } >> "$GITHUB_STEP_SUMMARY"
fi
