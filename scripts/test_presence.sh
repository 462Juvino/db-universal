#!/usr/bin/env bash
# Presença automática no quadro de encontro: abrir o programa anuncia
# sozinho (mesmo com ajustes migrados sem o quadro atual), a tela mostra
# "visível", e o anúncio expira sozinho depois de fechar.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
export DB_UNIVERSAL_STUN_SERVERS="off" NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
export DB_UNIVERSAL_PUBLIC_IP_URLS="off"
BIN="$ROOT/target/release/db-fase0"
TMP="$(mktemp -d "$ROOT/target/presence-test.XXXXXX")"
PIDS=()
cleanup() { for pid in "${PIDS[@]:-}"; do [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true; done; rm -rf "$TMP"; }
trap cleanup EXIT
free_port() { python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()"; }
BOARD_PORT="$(free_port)"
SERVE_PORT="$(free_port)"
DEAD_PORT="$(free_port)"

# Quadro falso estilo Firebase: PUT/GET /rendezvous/<node>.json e /rendezvous.json
cat > "$TMP/board.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
port, path = int(sys.argv[1]), sys.argv[2]
board = {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_PUT(self):
        size = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(size) or b"{}")
        node = self.path.split("/")[2].removesuffix(".json")
        board[node] = data
        json.dump(board, open(path, "w"))
        self.reply(data)
    def do_GET(self):
        if self.path.startswith("/rendezvous.json"):
            self.reply(board if board else None)
        else:
            self.reply(None)
HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
python3 "$TMP/board.py" "$BOARD_PORT" "$TMP/board.json" >"$TMP/board.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 50); do curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$BOARD_PORT/rendezvous.json" >/dev/null 2>&1 && break; sleep 0.1; done
curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$BOARD_PORT/rendezvous.json" >/dev/null || { cat "$TMP/board.log"; echo "PRESENCE_FAIL quadro falso nao subiu"; exit 1; }

mkdir -p "$TMP/data"
python3 -c "open('$TMP/jogo.bin','wb').write(b'DB-PRESENCA-'*1000)"
"$BIN" pack "$TMP/jogo.bin" --output "$TMP/data/package" >/dev/null
"$BIN" identity --output "$TMP/data/identity.json" >/dev/null
# Ajustes migrados de versão antiga: lista SEM o quadro atual.
cat > "$TMP/data/local-settings.json" <<JSON
{"disk_limit_bytes":null,"rendezvous_servers":["127.0.0.1:$DEAD_PORT"]}
JSON

DB_UNIVERSAL_ENSURE_BOOTSTRAP=1 \
DB_UNIVERSAL_BOOTSTRAP_SERVERS="http://127.0.0.1:$BOARD_PORT" \
  "$BIN" serve "$TMP/data/package" --bind "127.0.0.1:$SERVE_PORT" \
  --identity "$TMP/data/identity.json" >"$TMP/server.log" 2>&1 &
PIDS+=($!)
BASE="http://127.0.0.1:$SERVE_PORT"
for _ in $(seq 1 100); do curl -H "X-DB-Local-Token: test-token-local" -fsS "$BASE/api/v1/health" >/dev/null 2>&1 && break; sleep 0.1; done

# Abrir -> anúncio aparece no quadro, sem ação do usuário.
FOUND=""
for _ in $(seq 1 75); do
  FOUND="$(curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$BOARD_PORT/rendezvous.json" || true)"
  [[ "$FOUND" == *"$((SERVE_PORT+1))"* ]] && break
  sleep 0.2
done
[[ "$FOUND" == *"$((SERVE_PORT+1))"* ]] || { cat "$TMP/server.log"; echo "PRESENCE_FAIL sem anuncio"; exit 1; }

python3 - "$BASE" "$TMP/board.json" <<'PY'
import json, sys, time, urllib.request
base, board_path = sys.argv[1], sys.argv[2]
with urllib.request.urlopen(base + "/local/v1/status") as r:
    status = json.loads(r.read())
assert status["presence_state"] == "visivel", status
assert status["presence_last_announce_at"], status
board = json.load(open(board_path))
assert len(board) == 1, board
ann = next(iter(board.values()))
now = int(time.time())
assert ann["issued_at"] <= now < ann["expires_at"] <= ann["issued_at"] + 600, ann
# Sem consentimento de super peer: presença básica, rendezvous_address vazio.
assert not ann.get("rendezvous_address"), ann
print("PRESENCE_VISIBLE_OK")
PY

# Tela mostra o estado claro.
curl -H "X-DB-Local-Token: test-token-local" -fsS "$BASE/" > "$TMP/ui.html"
grep -q "Você está visível na rede" "$TMP/ui.html"

# Fechar -> anúncio expira sozinho (validade curta, sem renovação).
kill "${PIDS[-1]}" 2>/dev/null || true
python3 - "$TMP/board.json" <<'PY'
import json, sys
board = json.load(open(sys.argv[1]))
ann = next(iter(board.values()))
# Depois de expires_at o anúncio é inválido pra quem lê (expiração
# conferida na leitura); nada fica preso no quadro pra sempre.
assert ann["expires_at"] - ann["issued_at"] <= 540, ann
print("PRESENCE_EXPIRY_OK")
PY
echo "PRESENCE_OK"
