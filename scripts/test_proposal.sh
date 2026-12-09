#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
cargo run --quiet -- identity --output "$T/id.json" >/dev/null 2>/dev/null
K="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["public_key"])' "$T/id.json")"
cargo run --quiet -- policy-create --policy-id p --version 1 --rules voting=true --threshold 1 --authorized-key "$K" --identity "$T/id.json" --output "$T/policy.json" >/dev/null 2>/dev/null
cargo run --quiet -- proposal-create --policy "$T/policy.json" --action update --details ativar --expires-in 3600 --identity "$T/id.json" --output "$T/a.json" >/dev/null 2>/dev/null
cargo run --quiet -- proposal-vote "$T/a.json" "$T/policy.json" --approve --identity "$T/id.json" --output "$T/b.json" >/dev/null 2>/dev/null
cargo run --quiet -- proposal-verify "$T/b.json" "$T/policy.json" 2>/dev/null | grep -q 'approved: true'
printf 'PROPOSAL_REGRESSION=OK\n'
