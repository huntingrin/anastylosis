#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
tmp="$(mktemp -d)"
tmp_unknown="$(mktemp -d)"
tmp_web="$(mktemp -d)"
trap 'rm -rf "$tmp" "$tmp_unknown" "$tmp_web"' EXIT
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

# Ring 2, fully offline: copy the hand-authored fixture, emit, gate, re-emit.
cp -R crates/rc-cli/tests/fixtures/run-web/. "$tmp_web"/
cargo run -q -p rc-cli -- emit "$tmp_web" --stack web
test -f "$tmp_web/rebuilt/index.html"
test -f "$tmp_web/rebuilt/trace.json"
cargo run -q -p rc-cli -- gate "$tmp_web" --level L3
grep -q '"passed": *true' "$tmp_web/gate-report.json"
hashes() {
    (cd "$1" && find rebuilt -type f -exec env LC_ALL=C shasum -a 256 {} + | sort)
}
first="$(hashes "$tmp_web")"
cargo run -q -p rc-cli -- emit "$tmp_web" --stack web
second="$(hashes "$tmp_web")"
test "$first" = "$second"

cargo run -q -p rc-cli -- doctor
echo "VERIFY OK"
