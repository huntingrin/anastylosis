#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
tmp="$(mktemp -d)"
tmp_unknown="$(mktemp -d)"
trap 'rm -rf "$tmp" "$tmp_unknown"' EXIT
cargo run -q -p rc-cli -- probe crates/rc-cli/tests/fixtures/sample.elf | grep -q ELF
cargo run -q -p rc-cli -- run crates/rc-cli/tests/fixtures/sample.mp4 --level L2 --yes --out "$tmp"
test -f "$tmp/evidence.jsonl"
test -f "$tmp/spec.md"
test -f "$tmp/report.html"
test -f "$tmp/gate-report.json"
grep -q '"passed": *true' "$tmp/gate-report.json"
cargo run -q -p rc-cli -- run crates/rc-cli/tests/fixtures/unknown.bin --level L2 --yes --out "$tmp_unknown"
test -f "$tmp_unknown/evidence.jsonl"
test -f "$tmp_unknown/spec.md"
test -f "$tmp_unknown/report.html"
test -f "$tmp_unknown/gate-report.json"
grep -q '"passed": *true' "$tmp_unknown/gate-report.json"
rows="$(cargo run -q -p rc-cli -- drivers | grep -c '^rc-driver-')"
test "$rows" -eq 6
real="$(cargo run -q -p rc-cli -- drivers | grep -c 'real$')"
test "$real" -eq 6
cargo run -q -p rc-cli -- doctor
echo "VERIFY OK"
