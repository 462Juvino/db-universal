#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
# Estados locais e chaves nunca podem ser tratados como código de entrega.
if find . -path './target' -prune -o -path './.git' -prune -o -type f \( -name 'node-identity.json' -o -name 'accounts.json' -o -name 'peers.json' -o -name 'peer-quarantine.json' -o -name '*.vault' -o -name 'local-settings.json' -o -name 'local-stats.json' -o -name 'admin-governance.json' -o -name 'chat.json' -o -name 'catalog-records.json' -o -name 'item-metas.json' -o -name 'banlist.json' -o -name 'credit-receipts.json' -o -name 'auto-replicas.json' -o -name 'profiles.json' -o -name 'db-universal-minha-conta*.json' -o -name '*.pem' -o -name '*.key' -o -name '*.secret' \) -print -quit | grep -q .; then
  echo 'estado privado encontrado na árvore de trabalho' >&2
  exit 1
fi
# Evita segredos literais acidentais no código/documentação.
if grep -RInE --exclude-dir=target --exclude-dir=.git --exclude='*.lock' 'BEGIN (RSA|OPENSSH|EC|PRIVATE) KEY|secret[[:space:]]*=[[:space:]]*"[0-9a-fA-F]{64}"' . >/dev/null; then
  echo 'possível segredo literal encontrado' >&2
  exit 1
fi
# Confirma que o binário não depende de rede insegura sem a camada existente.
grep -q 'ed25519-dalek' Cargo.toml
grep -q 'validate_storage_proof' src/main.rs
grep -q 'validate_manifest' src/main.rs
printf 'STATIC_SECURITY_AUDIT=OK\n'
