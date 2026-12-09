#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
cargo build --quiet
BIN="$ROOT/target/debug/db-fase0"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
for id in master one two three four; do "$BIN" identity --output "$TMP/$id.json" >/dev/null; done
key() { python3 - "$1" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))['public_key'])
PY
}
"$BIN" network-init --network-id testnet --identity "$TMP/master.json" --output "$TMP/governance.json" >/dev/null
"$BIN" council-add "$TMP/governance.json" --member-id one --member-key "$(key "$TMP/one.json")" --identity "$TMP/master.json" --output "$TMP/governance.json" >/dev/null
"$BIN" council-add "$TMP/governance.json" --member-id two --member-key "$(key "$TMP/two.json")" --identity "$TMP/master.json" --output "$TMP/governance.json" >/dev/null
"$BIN" council-add "$TMP/governance.json" --member-id three --member-key "$(key "$TMP/three.json")" --identity "$TMP/master.json" --output "$TMP/governance.json" >/dev/null
"$BIN" council-activate "$TMP/governance.json" --identity "$TMP/master.json" --output "$TMP/governance.json" >/dev/null
"$BIN" council-propose "$TMP/governance.json" --action add --member-id four --member-key "$(key "$TMP/four.json")" --expires-in 3600 --identity "$TMP/one.json" --output "$TMP/proposal.json" >/dev/null
"$BIN" council-vote "$TMP/proposal.json" "$TMP/governance.json" --approve --identity "$TMP/one.json" --output "$TMP/proposal.json" >/dev/null
"$BIN" council-vote "$TMP/proposal.json" "$TMP/governance.json" --approve --identity "$TMP/two.json" --output "$TMP/proposal.json" >/dev/null
"$BIN" council-apply "$TMP/governance.json" "$TMP/proposal.json" --identity "$TMP/one.json" --output "$TMP/governance.json" >/dev/null
"$BIN" council-status "$TMP/governance.json" | grep -q 'members: 4'
printf 'NETWORK_GOVERNANCE_REGRESSION=OK\n'
rm -rf target
