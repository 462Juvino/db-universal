#!/usr/bin/env bash
# Conta antiga em pasta irmã (cenário Rafael v0.5.0): versão nova em
# pasta nova, lugar atual vazio — o programa acha a conta antiga,
# oferece usar ela e NÃO pede criar senha nova nem sobrescreve nada.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/account-discovery-test.XXXXXX")"
cleanup() { [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT

PORT="$(python3 - <<'PY'
import socket
s=socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()
PY
)"

run_app() { # $1=log; env já exportado; responde oferta com Enter e a senha
  python3 - "$ROOT/target/release/db-fase0" "$1" <<'PY' &
import os, pty, sys, time
binary, log = sys.argv[1], sys.argv[2]
pid, fd = pty.fork()
if pid == 0:
    os.execv(binary, [binary])
with open(log, "wb") as out:
    sent = 0
    answered = False
    deadline = time.time() + 60
    while time.time() < deadline:
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        out.write(data); out.flush()
        text = data.decode("utf-8", "ignore")
        if "Usar essa conta?" in text and not answered:
            os.write(fd, b"\n")
            answered = True
        if "só Enter para criar conta nova" in text and not answered:
            os.write(fd, b"\n")
            answered = True
        if "não aparece na tela" in text and sent < 2:
            os.write(fd, b"senha-de-teste-123\n")
            sent += 1
PY
  PID=$!
}

wait_health() {
  for _ in $(seq 1 100); do
    curl -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1 && return 0
    sleep 0.2
  done
  echo "app não subiu"; cat "$1"; exit 1
}

# 1) Conta antiga criada na pasta da "versão anterior" em Downloads.
mkdir -p "$TMP/Downloads/db-universal-windows-x64"
export DB_UNIVERSAL_HOME="$TMP/Downloads/db-universal-windows-x64"
export DB_UNIVERSAL_PORT="$PORT" DB_UNIVERSAL_NO_BROWSER=1
run_app "$TMP/old.log"
wait_health "$TMP/old.log"
kill "$PID" 2>/dev/null || true; PID=""; sleep 1
test -f "$TMP/Downloads/db-universal-windows-x64/data/master-identity.vault"
cp "$TMP/Downloads/db-universal-windows-x64/data/master-identity.vault" "$TMP/vault-original"

# 2) Versão nova: lugar atual vazio, procura em Downloads. Tem que
#    oferecer a conta antiga em vez de pedir criar senha nova.
export DB_UNIVERSAL_HOME="$TMP/lugar-fixo"
export DB_UNIVERSAL_SEARCH_DIRS="$TMP/Downloads"
run_app "$TMP/new.log"
wait_health "$TMP/new.log"
grep -q "Achamos sua conta antiga" "$TMP/new.log"
grep -q "Conta antiga trazida" "$TMP/new.log"
if grep -q "Crie sua senha master" "$TMP/new.log"; then
  echo "ERRO: pediu criar senha nova tendo conta antiga"; cat "$TMP/new.log"; exit 1
fi
# Conta trazida é a mesma (bytes iguais) e a origem ficou intacta.
cmp "$TMP/vault-original" "$TMP/lugar-fixo/data/master-identity.vault"
cmp "$TMP/vault-original" "$TMP/Downloads/db-universal-windows-x64/data/master-identity.vault"
kill "$PID" 2>/dev/null || true; PID=""
echo "ACCOUNT_DISCOVERY_OK"
