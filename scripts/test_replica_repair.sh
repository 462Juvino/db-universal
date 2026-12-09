#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --quiet
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BIN="$ROOT/target/debug/db-fase0"
printf 'DB Universal repair replica\n%.0s' {1..90000} > "$TMP/input.bin"
"$BIN" pack "$TMP/input.bin" --output "$TMP/source" >/dev/null
cp -a "$TMP/source" "$TMP/target"
printf 'corrupcao\n' >> "$TMP/target/chunks/00000000.chunk"
if "$BIN" verify "$TMP/target" >/dev/null 2>&1; then
  echo 'destino corrompido foi aceito' >&2
  exit 1
fi
"$BIN" repair-replica "$TMP/source" "$TMP/target" >"$TMP/repair.log"
"$BIN" verify "$TMP/target" >/dev/null
grep -q 'repair_replica: OK' "$TMP/repair.log"
test ! -e "$TMP/target.degraded.backup"
test ! -e "$TMP/target.repair.staging"
printf 'REPLICA_REPAIR_TEST=OK\n'
