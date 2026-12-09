#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"

printf '%s\n' '[1/7] cargo fmt --check'
cargo fmt --check
printf '%s\n' '[2/7] cargo test'
cargo test --quiet
printf '%s\n' '[3/7] descoberta e replicação'
./scripts/test_phase6_discovery.sh
printf '%s\n' '[4/7] auditoria de réplicas locais'
./scripts/test_replica_audit.sh
printf '%s\n' '[5/7] reparo local e remoto'
./scripts/test_replica_repair.sh
./scripts/test_remote_repair.sh
printf '%s\n' '[6/7] manutenção individual e em lote'
./scripts/test_replica_maintenance.sh
./scripts/test_replica_maintenance_batch.sh
printf '%s\n' '[7/7] auditoria remota e falha limpa'
./scripts/test_peer_audit.sh
./scripts/test_remote_repair_failure.sh
printf '%s\n' 'PHASE6_REGRESSION=OK'
