#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"

printf '%s\n' '[1/5] Fase 6 consolidada'
./scripts/test_phase6.sh >/tmp/db-universal-phase6-final.log
tail -1 /tmp/db-universal-phase6-final.log
printf '%s\n' '[2/5] guardiões Fase 7'
./scripts/test_phase7_guards.sh
./scripts/test_governance_policy.sh
./scripts/test_tombstone.sh
./scripts/test_proposal.sh
./scripts/test_points_spend.sh
./scripts/test_accounts.sh
./scripts/test_api_readonly.sh
./scripts/test_local_control.sh
printf '%s\n' '[3/5] preparar árvore limpa'
BASE="$(mktemp -d)"
DEST="$BASE/delivery"
cleanup() { rm -rf "$BASE"; }
trap cleanup EXIT
./scripts/prepare_delivery_tree.sh . "$DEST" >/dev/null
printf '%s\n' '[4/5] regressão dentro da árvore limpa'
(cd "$DEST" && ./scripts/test_phase6.sh >/tmp/db-universal-clean-phase6.log)
rm -rf "$DEST/target" "$DEST/node-identity.json" "$DEST/peers.json" "$DEST/peer-quarantine.json"
printf '%s\n' '[5/5] auditoria final da entrega limpa'
(cd "$DEST" && ./scripts/static_security_audit.sh && ./scripts/check_release_readiness.sh)
printf '%s\n' 'FINAL_VALIDATION=OK'
