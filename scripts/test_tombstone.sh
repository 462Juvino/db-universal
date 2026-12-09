#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
cargo run --quiet -- identity --output "$TMP/identity.json" >/dev/null
HASH="$(printf test | sha256sum | cut -d' ' -f1)"
cargo run --quiet -- tombstone-create --policy-id core-rules --content-hash "$HASH" --reason 'remoção solicitada' --identity "$TMP/identity.json" --output "$TMP/tombstone.json" >/dev/null
cargo run --quiet -- tombstone-verify "$TMP/tombstone.json" >/dev/null
python3 - "$TMP/tombstone.json" <<'PY'
import json, sys
path = sys.argv[1]
data = json.load(open(path))
data["reason"] = "adulterado"
json.dump(data, open(path, "w"))
PY
if cargo run --quiet -- tombstone-verify "$TMP/tombstone.json" >/dev/null 2>&1; then
  echo 'tombstone adulterado foi aceito' >&2
  exit 1
fi
printf 'TOMBSTONE_REGRESSION=OK\n'
