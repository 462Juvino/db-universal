#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"

printf '%s\n' '[1/5] cargo fmt --check'
cargo fmt --check
printf '%s\n' '[2/5] cargo test'
cargo test --quiet
printf '%s\n' '[3/5] retomada persistente entre processos'
./scripts/test_p2p_resume.sh >/tmp/db-universal-phase5-resume.log
cat /tmp/db-universal-phase5-resume.log
printf '%s\n' '[4/5] failover entre peers'
./scripts/test_p2p_failover.sh >/tmp/db-universal-phase5-failover.log
cat /tmp/db-universal-phase5-failover.log
printf '%s\n' '[5/5] descoberta e auditoria remotas'
./scripts/test_p2p_discovery.sh >/tmp/db-universal-phase5-discovery.log
./scripts/test_p2p_audit.sh >/tmp/db-universal-phase5-audit.log
cat /tmp/db-universal-phase5-discovery.log
cat /tmp/db-universal-phase5-audit.log
printf '%s\n' 'PHASE5_REGRESSION=OK'
