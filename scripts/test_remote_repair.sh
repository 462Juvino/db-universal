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
BIN="$ROOT/target/debug/db-fase0"
printf 'DB Universal remote repair\n%.0s' {1..90000} > "$TMP/input.bin"
"$BIN" pack "$TMP/input.bin" --output "$TMP/source" >/dev/null
cp -a "$TMP/source" "$TMP/target"
printf 'corrompido\n' >> "$TMP/target/chunks/00000000.chunk"
"$BIN" identity --output "$TMP/server-identity.json" >/dev/null
"$BIN" serve "$TMP/source" --bind 127.0.0.1:18775 --identity "$TMP/server-identity.json" >"$TMP/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do
  grep -q 'server_started' "$TMP/server.log" && break
  sleep 0.1
done
grep -q 'server_started' "$TMP/server.log"
if "$BIN" verify "$TMP/target" >/dev/null 2>&1; then
  echo 'destino corrompido foi aceito' >&2
  exit 1
fi
"$BIN" repair-from-peers 127.0.0.1:18774,127.0.0.1:18775 "$TMP/target" >"$TMP/repair.log"
"$BIN" verify "$TMP/target" >/dev/null
grep -q 'repair_from_peers: OK' "$TMP/repair.log"
test ! -e "$TMP/target.remote-repair.backup"
test ! -e "$TMP/target.remote-repair.staging"
printf 'REMOTE_REPAIR_FAILOVER_TEST=OK\n'
