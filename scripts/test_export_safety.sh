#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
printf 'codigo\n' > "$TMP/main.rs"
printf 'privado\n' > "$TMP/peer-quarantine.json"
if "$ROOT/scripts/check_export_safety.sh" "$TMP" >/dev/null 2>&1; then
  echo 'guardião aceitou estado privado' >&2
  exit 1
fi
rm "$TMP/peer-quarantine.json"
printf 'estado local\n' > "$TMP/accounts.json"
if "$ROOT/scripts/check_export_safety.sh" "$TMP" >/dev/null 2>&1; then
  echo 'guardião aceitou registro local de contas' >&2
  exit 1
fi
rm "$TMP/accounts.json"
printf 'conteudo\n' > "$TMP/README.md"
"$ROOT/scripts/check_export_safety.sh" "$TMP" | grep -q 'EXPORT_SAFETY=OK'
printf 'EXPORT_SAFETY_TEST=OK\n'
