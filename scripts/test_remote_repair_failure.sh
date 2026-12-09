#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --quiet
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BIN="$ROOT/target/debug/db-fase0"
printf 'DB Universal failed remote repair\n%.0s' {1..90000} > "$TMP/input.bin"
"$BIN" pack "$TMP/input.bin" --output "$TMP/target" >/dev/null
printf 'corrompido\n' >> "$TMP/target/chunks/00000000.chunk"
if "$BIN" repair-from-peers 127.0.0.1:18776,127.0.0.1:18777 "$TMP/target" >"$TMP/failure.log" 2>&1; then
  echo 'recuperação sem peers deveria falhar' >&2
  exit 1
fi
test -d "$TMP/target"
test ! -e "$TMP/target.remote-repair.staging"
test ! -e "$TMP/target.remote-repair.backup"
if "$BIN" verify "$TMP/target" >/dev/null 2>&1; then
  echo 'falha alterou o destino corrompido' >&2
  exit 1
fi
printf 'REMOTE_REPAIR_FAILURE_CLEANUP=OK\n'
