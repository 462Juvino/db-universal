#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --quiet
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BIN="$ROOT/target/debug/db-fase0"
printf '{"profile":"padrao","max_connections":4,"max_memory_bytes":268435456,"max_upload_bytes_per_sec":131072,"max_storage_bytes":5368709120,"allowed_hours_utc":[0,12,23]}' > "$TMP/good.json"
"$BIN" security-check --config "$TMP/good.json" | grep -q 'security_check: OK'
printf '{"max_connections":0}' > "$TMP/bad.json"
if "$BIN" security-check --config "$TMP/bad.json" >/dev/null 2>&1; then exit 1; fi
printf 'safe\n' > "$TMP/README.md"
"$ROOT/scripts/check_export_safety.sh" "$TMP" | grep -q 'EXPORT_SAFETY=OK'
printf 'private\n' > "$TMP/peer-quarantine.json"
if "$ROOT/scripts/check_export_safety.sh" "$TMP" >/dev/null 2>&1; then exit 1; fi
printf 'PHASE7_GUARDS=OK\n'
