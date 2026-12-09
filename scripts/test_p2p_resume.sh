#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"

cargo build --quiet
TMP="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT

python3 - "$TMP/input.bin" <<'PY'
import sys
with open(sys.argv[1], "wb") as f:
    f.write(bytes(range(256)) * 20000)
PY

BIN="$ROOT/target/debug/db-fase0"
"$BIN" pack "$TMP/input.bin" --output "$TMP/package" >/dev/null
"$BIN" identity --output "$TMP/server-identity.json" >/dev/null
"$BIN" serve "$TMP/package" --bind 127.0.0.1:18768 --identity "$TMP/server-identity.json" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 50); do
  grep -q 'server_started' "$TMP/server.log" && break
  sleep 0.1
done
grep -q 'server_started' "$TMP/server.log"

python3 - "$TMP/package/manifest.json" "$TMP/package/chunks/00000000.chunk" "$TMP/downloaded.p2p.state.json" <<'PY'
import json, sys
manifest_path, chunk_path, state_path = sys.argv[1:]
manifest = json.load(open(manifest_path))
chunk = list(open(chunk_path, "rb").read())
state = {
    "content_hash": manifest["content_hash"],
    "chunk_hashes": manifest["chunk_hashes"],
    "received": {"0": chunk},
    "expected_size": manifest["size"],
}
json.dump(state, open(state_path, "w"), separators=(",", ":"))
PY

"$BIN" download 127.0.0.1:18768 --output "$TMP/downloaded.bin" >"$TMP/client.log" 2>&1
cmp "$TMP/input.bin" "$TMP/downloaded.bin"
test ! -e "$TMP/downloaded.p2p.state.json"
grep -q 'P2P autenticado' "$TMP/client.log"
printf 'P2P_RESUME_PROCESS_TEST=OK\n'
