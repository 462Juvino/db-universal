#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
required=(Cargo.toml src/main.rs ROADMAP.md STATUS-CONTINUIDADE.md THREAT-MODEL.md RELEASE-POLICY.md INCIDENT-RESPONSE.md GOVERNANCE-ARCHITECTURE.md BLOCKCHAIN-DECISION.md LAUNCH-GATE.md scripts/test_phase6.sh scripts/test_phase7_guards.sh scripts/test_governance_policy.sh scripts/test_tombstone.sh scripts/test_proposal.sh scripts/test_points_spend.sh scripts/test_api_readonly.sh API-READONLY.md scripts/check_export_safety.sh)
for file in "${required[@]}"; do
  test -f "$file" || { echo "arquivo essencial ausente: $file" >&2; exit 1; }
done
scripts/check_export_safety.sh "$ROOT" >/dev/null
cargo fmt --check
cargo test --quiet >/dev/null
printf 'RELEASE_READINESS=OK\n'
