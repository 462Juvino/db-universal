#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$HOME/.cargo/env"
cd "$ROOT"
python3 -m json.tool "$ROOT/node-config.example.json" >/dev/null
test -x "$ROOT/scripts/run_node.sh"
test -x "$ROOT/scripts/check_continuity.sh"

echo "[1/3] testes unitários"
./scripts/check_continuity.sh
cargo test --quiet

echo "[2/3] armazenamento e recuperação"
./scripts/test_replication.sh
./scripts/test_replication_resume.sh
./scripts/test_replication_failover.sh

echo "[3/3] transporte e segurança"
./scripts/test_inspect.sh
./scripts/test_launcher_guard.sh
./scripts/test_launcher_start.sh
./scripts/test_contribution_off.sh
./scripts/test_identity_guard.sh
./scripts/test_signed_discovery.sh
./scripts/test_signature_proxy.sh
./scripts/test_corruption.sh
./scripts/test_connections.sh

echo "Suíte completa DB Universal: OK"
