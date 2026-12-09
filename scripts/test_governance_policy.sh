#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT

cargo run --quiet -- identity --output "$TMP/identity-a.json" >/dev/null
cargo run --quiet -- identity --output "$TMP/identity-b.json" >/dev/null
KEY_A="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["public_key"])' "$TMP/identity-a.json")"
KEY_B="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["public_key"])' "$TMP/identity-b.json")"
cargo run --quiet -- policy-create \
  --policy-id core-rules \
  --version 1 \
  --rules 'download_requires_valid_policy=true;points_enabled=false' \
  --threshold 2 \
  --authorized-key "$KEY_A" \
  --authorized-key "$KEY_B" \
  --identity "$TMP/identity-a.json" \
  --output "$TMP/policy-a.json" >/dev/null
if cargo run --quiet -- policy-verify "$TMP/policy-a.json" >/dev/null 2>&1; then
  echo 'política sem quórum foi aceita' >&2
  exit 1
fi
cargo run --quiet -- policy-sign "$TMP/policy-a.json" --identity "$TMP/identity-b.json" --output "$TMP/policy-final.json" >/dev/null
cargo run --quiet -- policy-verify "$TMP/policy-final.json" >/dev/null

python3 - "$TMP/policy-final.json" <<'PY'
import json, sys
path = sys.argv[1]
data = json.load(open(path))
data["rules"] = "download_requires_valid_policy=false"
json.dump(data, open(path, "w"))
PY
if cargo run --quiet -- policy-verify "$TMP/policy-final.json" >/dev/null 2>&1; then
  echo 'política adulterada foi aceita' >&2
  exit 1
fi
printf 'GOVERNANCE_QUORUM_REGRESSION=OK\n'
