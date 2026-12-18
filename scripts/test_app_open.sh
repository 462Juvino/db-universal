#!/usr/bin/env bash
# Abertura de leigo: executável sem argumentos sobe tudo sozinho.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/app-open-test.XXXXXX")"
cleanup() { [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null || true; [[ -n "${BLOCKER:-}" ]] && kill "$BLOCKER" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT

PORT="$(python3 - <<'PY'
import socket
s=socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()
PY
)"
# Porta preferida ocupada por outro programa: deve trocar pra próxima.
python3 -c "
import socket, time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', $PORT)); s.listen(1); time.sleep(120)
" &
BLOCKER=$!
sleep 0.3

# Abre sem argumentos num ambiente limpo, respondendo a senha no terminal.
DB_UNIVERSAL_HOME="$TMP/casa" DB_UNIVERSAL_PORT="$PORT" DB_UNIVERSAL_NO_BROWSER=1 \
python3 - "$ROOT/target/release/db-fase0" "$TMP/app.log" <<'PY' &
import os, pty, sys, time
binary, log = sys.argv[1], sys.argv[2]
pid, fd = pty.fork()
if pid == 0:
    os.execv(binary, [binary])
with open(log, "wb") as out:
    sent = 0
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
        if ("senha master" in text) and sent < 2:
            os.write(fd, b"senha-de-teste-123\n")
            sent += 1
PY
PID=$!

NEXT=$((PORT + 1))
for _ in $(seq 1 100); do
  curl -fsS "http://127.0.0.1:$NEXT/api/v1/health" >/dev/null 2>&1 && break
  sleep 0.2
done
curl -fsS "http://127.0.0.1:$NEXT/api/v1/health" >/dev/null
curl -fsS "http://127.0.0.1:$NEXT/" > "$TMP/ui.html"
grep -qi "DB Universal" "$TMP/ui.html"
[[ -f "$TMP/casa/data/master-identity.vault" ]]
[[ -f "$TMP/casa/data/package/manifest.json" ]]
grep -q "estava ocupada" "$TMP/app.log"
kill "$PID" 2>/dev/null || true
PID=""
echo "APP_OPEN_OK"
