#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --quiet
TMP="$(mktemp -d)"
PID=""
cleanup() { if [[ -n "$PID" ]]; then kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; fi; rm -rf "$TMP"; }
trap cleanup EXIT
BIN="$ROOT/target/debug/db-fase0"
printf 'DB Universal peer audit\n%.0s' {1..30000} > "$TMP/input.bin"
"$BIN" pack "$TMP/input.bin" --output "$TMP/source" >/dev/null
"$BIN" identity --output "$TMP/server-identity.json" >/dev/null
"$BIN" serve "$TMP/source" --bind 127.0.0.1:18780 --identity "$TMP/server-identity.json" >"$TMP/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do grep -q 'server_started' "$TMP/server.log" && break; sleep 0.1; done
grep -q 'server_started' "$TMP/server.log"
(
  cd "$TMP"
  "$BIN" audit-peers 127.0.0.1:18781,127.0.0.1:18780 --output "$TMP/report.json" >"$TMP/audit.log"
)
python3 - "$TMP/report.json" "$TMP/peer-quarantine.json" <<'PY'
import json, sys, time
r = json.load(open(sys.argv[1]))
assert r["healthy"] == 1 and r["degraded"] == 1, r
assert len(r["peers"]) == 2, r
q = json.load(open(sys.argv[2]))
assert len(q) == 1 and q[0]["address"] == "127.0.0.1:18781", q
assert int(time.time()) < q[0]["until"] <= int(time.time()) + 300, q
PY
grep -q 'audit_peers: OK' "$TMP/audit.log"
printf 'PEER_AUDIT_TEST=OK\n'
