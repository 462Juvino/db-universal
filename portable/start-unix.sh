#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/db-fase0"
DATA="$ROOT/data"
PACKAGE="$DATA/package"
VAULT="$DATA/master-identity.vault"
UI="$ROOT/ui/index.html"
mkdir -p "$DATA"
if [[ ! -x "$BIN" ]]; then echo "Executável não encontrado. Baixe o pacote portátil correto."; exit 1; fi
if [[ ! -f "$PACKAGE/manifest.json" ]]; then
  echo "Primeiro uso: informe o caminho do arquivo que deseja preservar."
  read -r -p "Arquivo: " INPUT
  [[ -f "$INPUT" ]] || { echo "Arquivo não encontrado."; exit 1; }
  "$BIN" pack "$INPUT" "$PACKAGE"
fi
if [[ ! -f "$VAULT" ]]; then
  "$BIN" identity-secure-init --output "$VAULT"
fi
"$BIN" serve "$PACKAGE" --bind 127.0.0.1:7000 --identity "$VAULT" &
PID=$!
trap 'kill "$PID" 2>/dev/null || true' EXIT
sleep 2
if command -v xdg-open >/dev/null 2>&1; then xdg-open "$UI" >/dev/null 2>&1 &
elif command -v open >/dev/null 2>&1; then open "$UI"
else echo "Abra no navegador: file://$UI"; fi
echo "DB Universal iniciado. A senha master será solicitada pelo núcleo. Pressione Ctrl+C para encerrar."
wait "$PID"
