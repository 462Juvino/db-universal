#!/usr/bin/env bash
# Abertura automática: padrão ligado, interruptor na tela Meu PC,
# caminho do exe atualizado e bandeja esperando sem pedir senha.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
cd "$(dirname "$0")/.."
grep -q 'id="autostartToggle"' ui/index.html
grep -q 'Abrir o DB Universal quando ligar o PC' ui/index.html
grep -q '/local/v1/autostart' ui/index.html
grep -q 'a rede só vê você depois de entrar' ui/index.html
grep -q 'wait_in_tray' src/main.rs
grep -q 'CurrentVersion' src/main.rs
node -e 'const fs=require("fs");const html=fs.readFileSync("ui/index.html","utf8");const m=[...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];for(const x of m)new Function(x[1]);console.log("JS_OK")'
echo AUTOSTART_OK
