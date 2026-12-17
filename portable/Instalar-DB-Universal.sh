#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LAUNCHER="$ROOT/portable/start-unix.sh"
chmod +x "$LAUNCHER" "$ROOT/db-fase0" 2>/dev/null || true
APPS="$HOME/.local/share/applications"
mkdir -p "$APPS"
cat > "$APPS/db-universal.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=DB Universal
Comment=Seus arquivos guardados, sem complicação
Exec=$LAUNCHER
Path=$ROOT
Terminal=true
Categories=Utility;FileTools;
DESKTOP
chmod +x "$APPS/db-universal.desktop"
if [[ -d "$HOME/Desktop" ]]; then
  cp "$APPS/db-universal.desktop" "$HOME/Desktop/DB Universal.desktop"
  chmod +x "$HOME/Desktop/DB Universal.desktop"
fi
echo "Pronto! Criei o atalho 'DB Universal' nos aplicativos (e na Área de Trabalho, se existir)."
echo "Agora é só abrir o atalho, criar sua senha e usar."
