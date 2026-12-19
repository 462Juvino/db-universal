#!/usr/bin/env bash
# Rede real simulada: STUN falso devolve endereço "público" observado
# (127.0.0.2:porta de pares), quadro falso estilo Firebase, dois nós
# sincronizam e baixam pelo candidate anunciado; depois um super peer
# com consentimento vira relay e o mesmo download passa por ele.
# Também confere: anúncio nunca traz 127.0.0.1 e a porta de pares
# recusa tela/controle local.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
BIN="$ROOT/target/release/db-fase0"
TMP="$(mktemp -d "$ROOT/target/nat-relay-test.XXXXXX")"
PIDS=()
cleanup() { for pid in "${PIDS[@]:- }"; do [[ -n "${pid// }" ]] && kill "$pid" 2>/dev/null || true; done; rm -rf "$TMP"; }
trap cleanup EXIT
free_port() { python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()"; }
BOARD_PORT="$(free_port)"; STUN_PORT="$(free_port)"
PORT_A="$(free_port)"; PORT_B="$(free_port)"; PORT_R="$(free_port)"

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
        self.end_headers(); self.wfile.write(body)
    def do_PUT(self):
        size = int(self.headers.get("Content-Length", 0))
        data = json.loads(self.rfile.read(size) or b"{}")
        node = self.path.split("/")[2].removesuffix(".json")
        board[node] = data
        json.dump(board, open(path, "w"))
        self.reply(data)
    def do_GET(self):
        self.reply(board if board else None)
HTTPServer(("127.0.0.1", port), H).serve_forever()
PY
cat > "$TMP/stun.py" <<'PY'
# STUN falso: devolve XOR-MAPPED-ADDRESS 127.0.0.2:<porta de origem>,
# simulando o endereço público que o NAT mostraria pro mundo.
import socket, struct, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", int(sys.argv[1])))
while True:
    data, addr = sock.recvfrom(512)
    if len(data) < 20:
        continue
    txn = data[8:20]
    ip = bytes([127, 0, 0, 2])
    cookie = struct.pack(">I", 0x2112A442)
    xip = bytes(a ^ b for a, b in zip(ip, cookie))
    xport = addr[1] ^ 0x2112
    attr = struct.pack(">HHBBH", 0x0020, 8, 0, 1, xport) + xip
    packet = struct.pack(">HHI", 0x0101, len(attr), 0x2112A442) + txn + attr
    sock.sendto(packet, addr)
PY
python3 "$TMP/board.py" "$BOARD_PORT" "$TMP/board.json" >"$TMP/board.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 50); do curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$BOARD_PORT/rendezvous.json" >/dev/null 2>&1 && break; sleep 0.1; done

for node in a b r; do
  mkdir -p "$TMP/$node/data"
  python3 -c "open('$TMP/$node/jogo-$node.bin','wb').write(b'DB-NAT-$node-'*5000)"
  "$BIN" pack "$TMP/$node/jogo-$node.bin" --output "$TMP/$node/data/package" >/dev/null
  "$BIN" identity --output "$TMP/$node/data/identity.json" >/dev/null
done
# Relay (super peer) só com consentimento salvo.
cat > "$TMP/r/data/local-settings.json" <<JSON
{"disk_limit_bytes":null,"rendezvous_servers":["http://127.0.0.1:$BOARD_PORT"],"rendezvous_consent":true}
JSON

export DB_UNIVERSAL_STUN_SERVERS="off"
export DB_UNIVERSAL_PUBLIC_IP_URLS="off"
export NO_PROXY="127.0.0.1,127.0.0.2,localhost"
export no_proxy="$NO_PROXY"
export DB_UNIVERSAL_ALLOW_LOOPBACK_CANDIDATES=1
export DB_UNIVERSAL_BOOTSTRAP_SERVERS="http://127.0.0.1:$BOARD_PORT"
export DB_UNIVERSAL_ENSURE_BOOTSTRAP=1

DB_UNIVERSAL_PUBLIC_ADDRESS="127.0.0.2:$((PORT_R+1))" "$BIN" serve "$TMP/r/data/package" --bind "127.0.0.1:$PORT_R" --identity "$TMP/r/data/identity.json" >"$TMP/r.log" 2>&1 & PIDS+=($!)
sleep 2
DB_UNIVERSAL_PUBLIC_ADDRESS="127.0.0.2:$((PORT_A+1))" "$BIN" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT_A" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 & PIDS+=($!)
DB_UNIVERSAL_PUBLIC_ADDRESS="127.0.0.2:$((PORT_B+1))" "$BIN" serve "$TMP/b/data/package" --bind "127.0.0.1:$PORT_B" --identity "$TMP/b/data/identity.json" >"$TMP/b.log" 2>&1 & PIDS+=($!)
for port in "$PORT_A" "$PORT_B" "$PORT_R"; do
  for _ in $(seq 1 100); do curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null 2>&1 && break; sleep 0.1; done
  curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null
done
sleep 3

python3 - "$PORT_A" "$PORT_B" "$PORT_R" "$TMP" <<'PY'
import hashlib, json, pathlib, sys, urllib.error, urllib.request
port_a, port_b, port_r = (int(x) for x in sys.argv[1:4])
root = pathlib.Path(sys.argv[4])
base_a, base_b = f"http://127.0.0.1:{port_a}", f"http://127.0.0.1:{port_b}"

def call(base, method, path, body=None, raw=False):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            data = r.read()
            return r.status, data if raw else json.loads(data or b"{}")
    except urllib.error.HTTPError as e:
        data = e.read()
        return e.code, data if raw else json.loads(data or b"{}")

def post(base, path, payload):
    return call(base, "POST", path, json.dumps(payload).encode())

board = json.load(open(root / "board.json"))
node_a = json.loads((root / "a/data/identity.json").read_text())["node_id"]
ann_a = board[node_a]
candidates = ann_a["candidates"]
print("candidates A:", candidates)
assert candidates, ann_a
assert not any(c.startswith("127.0.0.1:") for c in candidates), candidates
p2p_a = port_a + 1
assert f"127.0.0.2:{p2p_a}" in candidates, candidates
print("STUN_CANDIDATE_OK")

# Porta de pares recusa tela e controle local.
code, _ = call(f"http://127.0.0.2:{p2p_a}", "GET", "/local/v1/status")
assert code == 403, code
code, _ = call(f"http://127.0.0.2:{p2p_a}", "GET", "/", raw=True)
assert code == 403, code
print("P2P_PORT_GUARD_OK")

def sync_and_download(peer_address, label):
    code, data = post(base_b, "/local/v1/sync", {"peer": peer_address})
    assert code == 200, (label, data)
    code, catalog = call(base_b, "GET", "/api/v1/catalog")
    items = [i for i in catalog["items"] if i["title"] == "jogo-a.bin"]
    assert items, (label, catalog)
    content_hash = items[0]["content_hash"]
    code, manifest = call(base_b, "GET", f"/api/v1/manifest?content_hash={content_hash}")
    assert code == 200, (label, manifest)
    data_bytes = b""
    for index in range(manifest["chunks"]):
        code, chunk = call(base_b, "GET",
                           f"/api/v1/chunks/{index}?content_hash={content_hash}", raw=True)
        assert code == 200, (label, code)
        assert hashlib.sha256(chunk).hexdigest() == manifest["chunk_hashes"][index]
        data_bytes += chunk
    assert data_bytes == (root / "a/jogo-a.bin").read_bytes(), label
    print(label)

# Direto pelo candidate público anunciado.
sync_and_download(f"127.0.0.2:{p2p_a}", "DIRECT_SYNC_DOWNLOAD_OK")

# Relay: A se registrou no super peer; B chama A por ele.
code, status_a = call(base_a, "GET", "/local/v1/status")
assert "ligado" in status_a["relay_state"], status_a
assert status_a["p2p_public_address"] == f"127.0.0.2:{p2p_a}", status_a
relay_candidates = [c for c in candidates if c.startswith("relay:")]
assert relay_candidates, candidates
relay_address = f"relay://{relay_candidates[0][len('relay:'): ]}/{node_a}"
sync_and_download(relay_address, "RELAY_SYNC_DOWNLOAD_OK")
PY
echo "NAT_RELAY_OK"
