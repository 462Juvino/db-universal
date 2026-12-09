#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --quiet
TMP="$(mktemp -d)"
PID=""
cleanup() {
  if [[ -n "$PID" ]]; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT
printf 'DB Universal Fase 6 descoberta\n%.0s' {1..12000} > "$TMP/input.bin"
BIN="$ROOT/target/debug/db-fase0"
"$BIN" pack "$TMP/input.bin" --output "$TMP/package" >/dev/null
"$BIN" identity --output "$TMP/identity.json" >/dev/null
"$BIN" serve "$TMP/package" --bind 127.0.0.1:18774 --identity "$TMP/identity.json" >"$TMP/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do
  grep -q 'server_started' "$TMP/server.log" && break
  sleep 0.1
done
grep -q 'server_started' "$TMP/server.log"
(
  cd "$TMP"
  "$BIN" replicate discover --output "$TMP/replica" >"$TMP/client.log" 2>&1
)
"$BIN" verify "$TMP/replica" >/dev/null
grep -q 'replicação concluída' "$TMP/client.log"
printf 'PHASE6_DISCOVERY_REPLICATION=OK\n'
