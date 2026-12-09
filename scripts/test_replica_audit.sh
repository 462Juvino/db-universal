#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --quiet
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
BIN="$ROOT/target/debug/db-fase0"
printf 'DB Universal replica audit\n%.0s' {1..90000} > "$TMP/input.bin"
"$BIN" pack "$TMP/input.bin" --output "$TMP/healthy" >/dev/null
cp -a "$TMP/healthy" "$TMP/degraded"
printf 'corrompido' >> "$TMP/degraded/chunks/00000000.chunk"
"$BIN" audit-replicas "$TMP/healthy" "$TMP/degraded" --output "$TMP/report.json" >"$TMP/audit.log"
python3 - "$TMP/report.json" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
assert report["healthy"] == 1, report
assert report["degraded"] == 1, report
assert len(report["replicas"]) == 2, report
assert sorted(item["healthy"] for item in report["replicas"]) == [False, True]
PY
grep -q 'audit_replicas: OK' "$TMP/audit.log"
printf 'REPLICA_AUDIT_TEST=OK\n'
