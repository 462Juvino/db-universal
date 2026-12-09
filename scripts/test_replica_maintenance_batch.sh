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
printf 'DB Universal batch maintenance\n%.0s' {1..90000} > "$TMP/input.bin"
"$BIN" pack "$TMP/input.bin" --output "$TMP/source" >/dev/null
cp -a "$TMP/source" "$TMP/degraded"
cp -a "$TMP/source" "$TMP/healthy"
printf 'degradado\n' >> "$TMP/degraded/chunks/00000000.chunk"
"$BIN" identity --output "$TMP/server-identity.json" >/dev/null
"$BIN" serve "$TMP/source" --bind 127.0.0.1:18779 --identity "$TMP/server-identity.json" >"$TMP/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do grep -q 'server_started' "$TMP/server.log" && break; sleep 0.1; done
grep -q 'server_started' "$TMP/server.log"
"$BIN" maintain-replicas 127.0.0.1:18778,127.0.0.1:18779 "$TMP/degraded" "$TMP/healthy" --output "$TMP/report.json" >"$TMP/maintenance.log"
"$BIN" verify "$TMP/degraded" >/dev/null
"$BIN" verify "$TMP/healthy" >/dev/null
python3 - "$TMP/report.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["healthy"] == 2 and r["degraded"] == 0, r
assert len(r["replicas"]) == 2, r
PY
grep -q 'maintain_replicas: OK' "$TMP/maintenance.log"
printf 'REPLICA_BATCH_MAINTENANCE_TEST=OK\n'
