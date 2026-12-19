#!/usr/bin/env bash
# Atualização sozinha + lugar fixo + escolha de disco, ponta a ponta local.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}"
cargo build --release --quiet --offline
TMP="$(mktemp -d "$ROOT/target/update-storage-test.XXXXXX")"
cleanup() { [[ -n "${SERVER:-}" ]] && kill "$SERVER" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT

# Pacote "versão nova" local: tar.gz com programa falso (ELF + tamanho).
python3 - "$TMP" <<'PY'
import hashlib, io, json, sys, tarfile
tmp = sys.argv[1]
program = b"\x7fELF" + b"programa-novo-" * 10000
with tarfile.open(f"{tmp}/db-universal-linux-x64.tar.gz", "w:gz") as tar:
    info = tarfile.TarInfo("DB Universal")
    info.size = len(program)
    tar.addfile(info, io.BytesIO(program))
    readme = b"oi"
    info = tarfile.TarInfo("LEIA-ME.md")
    info.size = len(readme)
    tar.addfile(info, io.BytesIO(readme))
data = open(f"{tmp}/db-universal-linux-x64.tar.gz", "rb").read()
release = {
    "tag_name": "v99.0.0",
    "html_url": "http://127.0.0.1/release",
    "assets": [{
        "name": "db-universal-linux-x64.tar.gz",
        "browser_download_url": "PLACEHOLDER",
        "size": len(data),
        "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
    }],
}
open(f"{tmp}/release-template.json", "w").write(json.dumps(release))
PY

PORT="$(python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()")"
APPPORT="$(python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()")"
python3 - "$TMP" "$PORT" <<'PY' &
import http.server, json, sys
tmp, port = sys.argv[1], int(sys.argv[2])
release = json.load(open(f"{tmp}/release-template.json"))
release["assets"][0]["browser_download_url"] = f"http://127.0.0.1:{port}/db-universal-linux-x64.tar.gz"
open(f"{tmp}/release.json", "w").write(json.dumps(release))
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=tmp, **kwargs)
    def log_message(self, *args):
        pass
http.server.HTTPServer(("127.0.0.1", port), Handler).serve_forever()
PY
SERVER=$!
sleep 0.5

run_app() { # $1=log, resto: env extras via variáveis já exportadas
  python3 - "$ROOT/target/release/db-fase0" "$1" <<'PY' &
import os, pty, sys, time
binary, log = sys.argv[1], sys.argv[2]
pid, fd = pty.fork()
if pid == 0:
    os.execv(binary, [binary])
with open(log, "wb") as out:
    sent = 0
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        out.write(data); out.flush()
        text = data.decode("utf-8", "ignore")
        if "só Enter para criar conta nova" in text and not globals().get("entered"):
            os.write(fd, b"\n")
            globals()["entered"] = True
        if "não aparece na tela" in text and sent < 2:
            os.write(fd, b"senha-de-teste-123\n")
            sent += 1
PY
  APP_PID=$!
}
wait_health() {
  for _ in $(seq 1 60); do
    curl -H "X-DB-Local-Token: test-token-local" -sf "http://127.0.0.1:$APPPORT/api/v1/health" >/dev/null && return 0
    sleep 0.5
  done
  echo "app não subiu"; cat "$1"; exit 1
}

# --- 1) Atualização sozinha troca o exe e preserva a conta ---
mkdir -p "$TMP/programa"
printf 'programa-antigo' > "$TMP/programa/DB Universal"
export DB_UNIVERSAL_HOME="$TMP/casa" DB_UNIVERSAL_PORT="$APPPORT" DB_UNIVERSAL_NO_BROWSER=1
export DB_UNIVERSAL_UPDATE_URL="http://127.0.0.1:$PORT/release.json"
export DB_UNIVERSAL_EXE_PATH="$TMP/programa/DB Universal" DB_UNIVERSAL_UPDATE_NO_RESTART=1
run_app "$TMP/app1.log"
wait_health "$TMP/app1.log"
curl -H "X-DB-Local-Token: test-token-local" -sf "http://127.0.0.1:$APPPORT/local/v1/update-check" | grep -q '"update_available":true'
curl -H "X-DB-Local-Token: test-token-local" -sf -X POST -H 'Content-Type: application/json' -d '{}' \
  "http://127.0.0.1:$APPPORT/local/v1/update-now" | grep -q '"ok":true'
wait "$APP_PID" 2>/dev/null || true
sleep 1
head -c 4 "$TMP/programa/DB Universal" | grep -q "$(printf '\177ELF')"
grep -q "programa-novo" "$TMP/programa/DB Universal"
test -f "$TMP/casa/data/master-identity.vault"
echo "UPDATE_OK"

# --- 2) Mudar de lugar pela tela: copia, confere, lembra a escolha ---
unset DB_UNIVERSAL_UPDATE_URL DB_UNIVERSAL_EXE_PATH DB_UNIVERSAL_UPDATE_NO_RESTART
export DB_UNIVERSAL_POINTER_DIR="$TMP/fixo"
run_app "$TMP/app2.log"
wait_health "$TMP/app2.log"
curl -H "X-DB-Local-Token: test-token-local" -sf "http://127.0.0.1:$APPPORT/local/v1/storage" | grep -q "$TMP/casa"
curl -H "X-DB-Local-Token: test-token-local" -sf -X POST -H 'Content-Type: application/json' \
  -d "{\"path\":\"$TMP/disco-grande\"}" \
  "http://127.0.0.1:$APPPORT/local/v1/storage/move" | grep -q '"ok":true'
wait "$APP_PID" 2>/dev/null || true
test -f "$TMP/disco-grande/data/master-identity.vault"
grep -q "$TMP/disco-grande" "$TMP/fixo/storage-location.txt"
test -f "$TMP/casa/data/master-identity.vault"  # reserva antiga intacta
echo "STORAGE_MOVE_OK"

# --- 3) Reabrir sem HOME: usa o lugar escolhido, conta reconhecida ---
unset DB_UNIVERSAL_HOME
run_app "$TMP/app3.log"
wait_health "$TMP/app3.log"
curl -H "X-DB-Local-Token: test-token-local" -sf "http://127.0.0.1:$APPPORT/local/v1/storage" | grep -q "$TMP/disco-grande"
grep -q "Bem-vindo de volta" "$TMP/app3.log"
kill "$APP_PID" 2>/dev/null || true
echo "STORAGE_REMEMBERED_OK"

# --- 4) Migração: conta antiga ao lado do exe vai pro lugar fixo ---
mkdir -p "$TMP/exe-antigo"
cp "$ROOT/target/release/db-fase0" "$TMP/exe-antigo/DB Universal"
export DB_UNIVERSAL_HOME="$TMP/exe-antigo" DB_UNIVERSAL_POINTER_DIR="$TMP/fixo2"
run_app "$TMP/app4.log"
wait_health "$TMP/app4.log"
kill "$APP_PID" 2>/dev/null || true
sleep 1
test -f "$TMP/exe-antigo/data/master-identity.vault"
unset DB_UNIVERSAL_HOME
python3 - "$TMP/exe-antigo/DB Universal" "$TMP/app5.log" <<'PY' &
import os, pty, sys, time
binary, log = sys.argv[1], sys.argv[2]
pid, fd = pty.fork()
if pid == 0:
    os.execv(binary, [binary])
with open(log, "wb") as out:
    sent = 0
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        out.write(data); out.flush()
        text = data.decode("utf-8", "ignore")
        if "só Enter para criar conta nova" in text and not globals().get("entered"):
            os.write(fd, b"\n")
            globals()["entered"] = True
        if "não aparece na tela" in text and sent < 2:
            os.write(fd, b"senha-de-teste-123\n")
            sent += 1
PY
APP_PID=$!
wait_health "$TMP/app5.log"
grep -q "Conta migrada" "$TMP/app5.log"
test -f "$TMP/fixo2/data/master-identity.vault"
test -f "$TMP/exe-antigo/data/master-identity.vault"  # origem vira reserva
kill "$APP_PID" 2>/dev/null || true
echo "MIGRATION_OK"
echo "UPDATE_STORAGE_OK"
