#!/usr/bin/env bash
# Pasta inteira como item único: pack -> serve -> download P2P restaura
# estrutura (subpasta vazia, arquivo vazio, acentos). Dedup: chunk já
# guardado na biblioteca local não é pedido de novo ao peer.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"

cargo build --release --quiet
mkdir -p "$ROOT/target/test-tmp"
TMP="$(mktemp -d -p "$ROOT/target/test-tmp")"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'cat "$TMP/server.log" "$TMP/client.log" 2>/dev/null; cleanup' ERR

mkdir -p "$TMP/Minha Pasta/sub pasta/vazia"
printf 'conteudo com acento' > "$TMP/Minha Pasta/olá mundo.txt"
: > "$TMP/Minha Pasta/vazio.bin"
python3 -c "
import hashlib
with open('$TMP/Minha Pasta/sub pasta/grande.bin','wb') as f:
    for i in range(3): f.write(hashlib.sha256(f'pasta-{i}'.encode()).digest()*32768)
"

BIN="$ROOT/target/release/db-fase0"
"$BIN" pack "$TMP/Minha Pasta" --output "$TMP/package" >/dev/null
grep -q '"kind": "folder"' "$TMP/package/manifest.json"
"$BIN" identity --output "$TMP/server-identity.json" >/dev/null
"$BIN" serve "$TMP/package" --bind 127.0.0.1:18771 --identity "$TMP/server-identity.json" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 50); do
  grep -q 'server_started' "$TMP/server.log" && break
  sleep 0.1
done
grep -q 'server_started' "$TMP/server.log"

# Biblioteca local do cliente já tem o arquivo grande (outra pasta):
# os chunks dele devem ser reaproveitados (dedup).
mkdir -p "$TMP/client/data/library"
"$BIN" pack "$TMP/Minha Pasta/sub pasta/grande.bin" --output "$TMP/client/data/library/compartilhado" >/dev/null

cd "$TMP/client"
"$BIN" download 127.0.0.1:18771 --output "$TMP/client/restaurada" >"$TMP/client.log" 2>&1
diff -r "$TMP/Minha Pasta" "$TMP/client/restaurada"
test -d "$TMP/client/restaurada/sub pasta/vazia"
grep -q 'P2P autenticado' "$TMP/client.log"
grep -q 'dedup:' "$TMP/client.log"
printf 'FOLDER_TRANSFER_DEDUP=OK\n'
