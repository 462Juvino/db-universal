#!/usr/bin/env bash
set -euo pipefail
SOURCE="$(cd "${1:-.}" && pwd)"
DEST="${2:?uso: prepare_delivery_tree.sh <origem> <destino> }"
DEST="$(realpath -m "$DEST")"
if [[ "$SOURCE" == "$DEST" || "$DEST" == "$SOURCE"/* ]]; then
  echo 'destino deve ficar fora da origem' >&2
  exit 1
fi
if [[ -e "$DEST" ]]; then
  echo "destino já existe: $DEST" >&2
  exit 1
fi
STAGING="$(mktemp -d "${DEST}.staging.XXXXXX")"
cleanup() { rm -rf "$STAGING"; }
trap cleanup EXIT

tar -C "$SOURCE" \
  --exclude='./target' \
  --exclude='./.git' \
  --exclude='./node-identity.json' \
  --exclude='./accounts.json' \
  --exclude='./peers.json' \
  --exclude='./peer-quarantine.json' \
  --exclude='./data' --exclude='*.vault' --exclude='local-settings.json' --exclude='local-stats.json' --exclude='admin-governance.json' --exclude='chat.json' --exclude='catalog-records.json' --exclude='item-metas.json' --exclude='banlist.json' --exclude='credit-receipts.json' --exclude='auto-replicas.json' --exclude='profiles.json' --exclude='db-universal-minha-conta*.json' \
  --exclude='*.pem' --exclude='*.key' --exclude='*.secret' \
  -cf - . | tar -C "$STAGING" -xf -

(cd "$STAGING" && ./scripts/static_security_audit.sh >/dev/null && ./scripts/check_release_readiness.sh >/dev/null)
rm -rf "$STAGING/target"
mv "$STAGING" "$DEST"
trap - EXIT
printf 'DELIVERY_TREE_READY=%s\n' "$DEST"
