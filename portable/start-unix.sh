#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/db-fase0"
DATA="$ROOT/data"
PACKAGE="$DATA/package"
VAULT="$DATA/master-identity.vault"
URL="http://127.0.0.1:7000/"
mkdir -p "$DATA"

echo
echo "========================================"
echo "  DB Universal - seus arquivos guardados"
echo "========================================"
echo

if [[ ! -x "$BIN" ]]; then
  echo "Não encontrei o programa nesta pasta."
  echo "Baixe o pacote do seu sistema, extraia tudo para uma pasta e abra de novo."
  exit 1
fi

if [[ ! -f "$PACKAGE/manifest.json" ]]; then
  echo "Primeira vez por aqui? Vamos deixar tudo pronto."
  WELCOME="$DATA/Bem-vindo ao DB Universal.txt"
  cat > "$WELCOME" <<'TXT'
Bem-vindo ao DB Universal!

Este é o seu primeiro arquivo guardado.
Na tela que vai abrir, você pode:
- baixar arquivos da loja;
- arrastar um arquivo seu para guardar;
- ver quanto do seu PC está sendo usado e pausar quando quiser.

Sem comandos. Sem complicação.
TXT
  "$BIN" pack "$WELCOME" --output "$PACKAGE" >/dev/null
  rm -f "$WELCOME"
fi

if [[ ! -f "$VAULT" ]]; then
  echo
  echo "Crie sua senha master (pelo menos 12 caracteres)."
  echo "Ela protege sua conta e não fica salva em lugar nenhum. Guarde bem!"
  "$BIN" identity-secure-init "$VAULT"
fi

echo
echo "Digite sua senha master para abrir o DB Universal."
echo "A loja abre sozinha no navegador em seguida: $URL"
echo "Para fechar o programa, aperte Ctrl+C nesta janela."
echo

# Espera o programa responder e abre a loja no navegador.
(
  for _ in $(seq 1 120); do
    if command -v curl >/dev/null 2>&1; then
      curl -fsS --max-time 2 "${URL}api/v1/health" >/dev/null 2>&1 && break
    else
      sleep 2; break
    fi
    sleep 0.5
  done
  if command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL" >/dev/null 2>&1 || true
  elif command -v open >/dev/null 2>&1; then open "$URL" || true
  else echo "Abra no navegador: $URL"; fi
) &

exec "$BIN" serve "$PACKAGE" --bind 127.0.0.1:7000 --identity "$VAULT"
