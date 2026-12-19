#!/usr/bin/env bash
# Furo coordenado pelo quadro (caminho principal sem roteador):
# dois nós atrás de NAT simulado (redes de casa diferentes, sem
# UPnP, sem STUN) anunciam candidate público, A deixa recado de
# furo assinado na caixa do quadro, B lê e fura de volta, A
# sincroniza e baixa conferindo hash. Recado forjado na caixa é
# ignorado. Relay como reserva já é provado em test_portmap_relay.sh.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
BIN="$ROOT/target/release/db-fase0"
TMP="$(mktemp -d "$ROOT/target/punch-test.XXXXXX")"
PIDS=()
cleanup() { for pid in "${PIDS[@]:- }"; do [[ -n "${pid// }" ]] && kill "$pid" 2>/dev/null || true; done; rm -rf "$TMP"; }
trap cleanup EXIT
free_port() { python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()"; }
BOARD_PORT="$(free_port)"; PORT_A="$(free_port)"; PORT_B="$(free_port)"

cat > "$TMP/board.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
port, log_path = int(sys.argv[1]), sys.argv[2]
board, punch = {}, {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def do_PUT(self):
        size = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(size) or b"{}")
        parts = [p.removesuffix(".json") for p in self.path.split("/") if p]
        with open(log_path, "a") as log:
            log.write(json.dumps({"put": parts}) + "\n")
        if parts[0] == "rendezvous":
            board[parts[1]] = data
        elif parts[0] == "punch":
            punch.setdefault(parts[1], {})[parts[2]] = data
        self.reply(data)
    def do_GET(self):
        parts = [p.removesuffix(".json") for p in self.path.split("/") if p]
        if parts == ["rendezvous"]:
            self.reply(board if board else None)
        elif len(parts) == 2 and parts[0] == "punch":
            self.reply(punch.get(parts[1]) or None)
        else:
            self.reply(None)
HTTPServer(("127.0.0.1", port), H).serve_forever()
PY

python3 "$TMP/board.py" "$BOARD_PORT" "$TMP/board.log" >"$TMP/board-server.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 50); do curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$BOARD_PORT/rendezvous.json" >/dev/null 2>&1 && break; sleep 0.1; done

for node in a b; do
  mkdir -p "$TMP/$node/data"
  python3 -c "open('$TMP/$node/jogo-$node.bin','wb').write(b'DB-PUNCH-$node-'*5000)"
  "$BIN" pack "$TMP/$node/jogo-$node.bin" --output "$TMP/$node/data/package" >/dev/null
  "$BIN" identity --output "$TMP/$node/data/identity.json" >/dev/null
done

export DB_UNIVERSAL_STUN_SERVERS="off"
export DB_UNIVERSAL_PUBLIC_IP_URLS="off"
export DB_UNIVERSAL_PORTMAP=off
export NO_PROXY="127.0.0.1,127.0.0.2,127.0.0.3,localhost"
export no_proxy="$NO_PROXY"
export DB_UNIVERSAL_ALLOW_LOOPBACK_CANDIDATES=1
export DB_UNIVERSAL_BOOTSTRAP_SERVERS="http://127.0.0.1:$BOARD_PORT"
export DB_UNIVERSAL_ENSURE_BOOTSTRAP=1

# A e B atrás de NAT: casa em redes diferentes, candidate público
# anunciado (127.0.0.2/.3 simulam o IP público de cada casa).
DB_UNIVERSAL_LAN_ADDRESS="192.168.98.5" DB_UNIVERSAL_PUBLIC_ADDRESS="127.0.0.2:$((PORT_A+1))" \
  "$BIN" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT_A" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 & PIDS+=($!)
DB_UNIVERSAL_LAN_ADDRESS="192.168.99.5" DB_UNIVERSAL_PUBLIC_ADDRESS="127.0.0.3:$((PORT_B+1))" \
  "$BIN" serve "$TMP/b/data/package" --bind "127.0.0.1:$PORT_B" --identity "$TMP/b/data/identity.json" >"$TMP/b.log" 2>&1 & PIDS+=($!)

for port in "$PORT_A" "$PORT_B"; do
  for _ in $(seq 1 100); do curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null 2>&1 && break; sleep 0.1; done
  curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null
done
sleep 3 # presença anuncia candidates nos dois lados

python3 - "$PORT_A" "$PORT_B" "$BOARD_PORT" "$TMP" <<'PY'
import hashlib, json, pathlib, sys, time, urllib.error, urllib.request
port_a, port_b, board_port = (int(x) for x in sys.argv[1:4])
root = pathlib.Path(sys.argv[4])

def call(base, method, path, body=None, raw=False):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
            return r.status, data if raw else json.loads(data or b"{}")
    except urllib.error.HTTPError as e:
        data = e.read()
        return e.code, data if raw else json.loads(data or b"{}")

def wait_for(label, check, timeout=60):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = check()
            if last:
                return last
        except Exception as error:
            last = error
        time.sleep(0.5)
    raise AssertionError(f"{label}: {last}")

node_b = json.loads((root / "b/data/identity.json").read_text())["node_id"]
node_a = json.loads((root / "a/data/identity.json").read_text())["node_id"]

# Recado forjado (sem assinatura válida, candidate SSRF) na caixa
# de B: tem que ser ignorado, B continua vivo.
forged = {"version": "db-punch/1", "from_node_id": "f" * 64,
          "public_key": "e" * 64, "candidates": ["169.254.169.254:80"],
          "issued_at": int(time.time()), "expires_at": int(time.time()) + 60,
          "nonce": "x" * 32, "signature": "d" * 128}
call(f"http://127.0.0.1:{board_port}", "PUT",
     f"/punch/{node_b}/{'f' * 64}.json", json.dumps(forged).encode())
time.sleep(6)  # B lê a caixa (5s) e ignora o forjado
code, _ = call(f"http://127.0.0.1:{port_b}", "GET", "/api/v1/health", raw=True)
assert code == 200
print("FORGED_PUNCH_IGNORED_OK")

# A sincroniza sozinho: quadro -> recado de furo -> B fura de volta
# -> caminho direto -> catálogo com o item de B.
base_a = f"http://127.0.0.1:{port_a}"
def sync_and_find():
    call(base_a, "POST", "/local/v1/sync", b"{}")
    _, catalog = call(base_a, "GET", "/api/v1/catalog")
    items = [i for i in catalog["items"] if i["title"] == "jogo-b.bin"]
    return items or None
items = wait_for("a catalog via punch", sync_and_find, timeout=90)

# O recado de furo de A pra B passou pela caixa do quadro.
log = (root / "board.log").read_text()
assert f'"punch", "{node_b}", "{node_a}"' in log, log
print("PUNCH_MAILBOX_OK")

content_hash = items[0]["content_hash"]
_, manifest = call(base_a, "GET", f"/api/v1/manifest?content_hash={content_hash}")
data = b""
for index in range(manifest["chunks"]):
    code, chunk = call(base_a, "GET", f"/api/v1/chunks/{index}?content_hash={content_hash}", raw=True)
    assert code == 200, code
    assert hashlib.sha256(chunk).hexdigest() == manifest["chunk_hashes"][index]
    data += chunk
assert data == (root / "b/jogo-b.bin").read_bytes()
print("PUNCH_DOWNLOAD_OK")
PY
echo "PUNCH_OK"
