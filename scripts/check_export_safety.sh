#!/usr/bin/env bash
set -euo pipefail
ROOT="${1:-.}"
forbidden='node-identity.json|accounts.json|peers.json|peer-quarantine.json|local-settings.json|local-stats.json|admin-governance.json|chat.json|catalog-records.json|item-metas.json|banlist.json|credit-receipts.json|auto-replicas.json|profiles.json|community.json|follows.json|db-universal-minha-conta.*\.json|\.pem$|\.key$|\.secret$|\.vault$'
found=()
while IFS= read -r -d '' file; do
  rel="${file#"$ROOT"/}"
  case "$rel" in
    target/*|.git/*) continue ;;
    data/*|*/data/*) found+=("$rel"); continue ;;
  esac
  if [[ "$(basename "$file")" =~ ^($forbidden) ]]; then
    found+=("$rel")
  fi
done < <(find "$ROOT" -type f -print0)
if ((${#found[@]})); then
  printf 'ARQUIVOS_SENSIVEIS_ENCONTRADOS:\n' >&2
  printf ' - %s\n' "${found[@]}" >&2
  exit 1
fi
printf 'EXPORT_SAFETY=OK\n'
