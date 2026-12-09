#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
cargo run --quiet -- identity --output "$T/id.json" >/dev/null 2>/dev/null
printf '{"balance":5,"applied_events":[],"events":[],"disputes":[],"spends":[],"answered_challenges":[],"daily_bucket":null,"daily_issued":0,"monthly_bucket":null,"monthly_issued":0,"identity_issued":{},"content_issued":{}}' > "$T/ledger.json"
H="$(printf test | sha256sum | cut -d' ' -f1)"
cargo run --quiet -- points-spend --content-hash "$H" --points 3 --nonce n1 --identity "$T/id.json" --path "$T/ledger.json" 2>/dev/null | grep -q 'balance: 2'
cargo run --quiet -- points-spend --content-hash "$H" --points 3 --nonce n1 --identity "$T/id.json" --path "$T/ledger.json" 2>/dev/null | grep -q 'applied: false'
if cargo run --quiet -- points-spend --content-hash "$H" --points 3 --nonce n2 --identity "$T/id.json" --path "$T/ledger.json" >/dev/null 2>&1; then exit 1; fi
printf 'POINTS_SPEND_REGRESSION=OK\n'
