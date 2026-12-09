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
printf 'DB Universal descoberta assinada\n%.0s' {1..10000} > "$TMP/input.bin"
BIN="$ROOT/target/debug/db-fase0"
"$BIN" pack "$TMP/input.bin" --output "$TMP/package" >/dev/null
"$BIN" identity --output "$TMP/server-identity.json" >/dev/null
"$BIN" serve "$TMP/package" --bind 127.0.0.1:18770 --identity "$TMP/server-identity.json" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 50); do
  grep -q 'server_started' "$TMP/server.log" && break
  sleep 0.1
done
grep -q 'server_started' "$TMP/server.log"
(
  cd "$TMP"
  "$BIN" download discover --output "$TMP/discovered.bin" >"$TMP/client.log" 2>&1
)
cmp "$TMP/input.bin" "$TMP/discovered.bin"
grep -q 'P2P autenticado' "$TMP/client.log"
printf 'P2P_DISCOVERY_TEST=OK\n'
