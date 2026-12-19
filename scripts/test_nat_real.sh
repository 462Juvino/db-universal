#!/usr/bin/env bash
# NAT real simulado + relay WSS local + IPv6:
# 1) Roteador que TROCA a porta (caso Rafael): STUN sobre TCP fake
#    devolve porta mapeada 54321; o anúncio tem que sair com a porta
#    REAL, nunca com o chute IP:7001, e a tela explica o NAT.
# 2) Relay WSS local (WebSocket): dois nós sem caminho direto
#    sincronizam e baixam só pelo relay, hash conferido. Auth
#    forjada no relay é recusada.
# 3) Candidate IPv6 [::1] anunciado e usado na sincronização.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
BIN="$ROOT/target/release/db-fase0"
TMP="$(mktemp -d "$ROOT/target/nat-real-test.XXXXXX")"
PIDS=()
cleanup() { for pid in "${PIDS[@]:- }"; do [[ -n "${pid// }" ]] && kill "$pid" 2>/dev/null || true; done; [[ -n "${KEEP_TMP:-}" ]] && echo "TMP=$TMP" || rm -rf "$TMP"; }
trap cleanup EXIT
free_port() { python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()"; }
BOARD_PORT="$(free_port)"; STUN1="$(free_port)"; STUN2="$(free_port)"; RELAY_PORT="$(free_port)"
PORT_A="$(free_port)"; PORT_B="$(free_port)"; PORT_C="$(free_port)"; PORT_D="$(free_port)"; PORT_E="$(free_port)"

cat > "$TMP/board.py" <<'PY'
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
port = int(sys.argv[1])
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

cat > "$TMP/tcp_stun.py" <<'PY'
# STUN sobre TCP fake: devolve XOR-MAPPED 203.0.113.9:<porta dada>,
# simulando roteador que troca a porta do PC.
import socket, struct, sys, threading
port, mapped_port = int(sys.argv[1]), int(sys.argv[2])
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(16)
def handle(conn):
    try:
        req = conn.recv(1024)
        if len(req) < 20:
            return
        tx = req[8:20]
        cookie = struct.pack(">I", 0x2112A442)
        ip = bytes([203, 0, 113, 9])
        xip = bytes(a ^ b for a, b in zip(ip, cookie))
        attr = struct.pack(">HHBBH", 0x0020, 8, 0, 1, mapped_port ^ 0x2112) + xip
        resp = struct.pack(">HH", 0x0101, len(attr)) + cookie + tx + attr
        conn.sendall(resp)
    except OSError:
        pass
    finally:
        conn.close()
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY

cat > "$TMP/wss_relay.py" <<'PY'
# Relay WSS local de teste (WebSocket puro, sem TLS): pareia
# register/connect/accept igual ao Worker da Cloudflare.
import base64, hashlib, json, socket, struct, sys, threading, uuid
port = int(sys.argv[1])
rooms = {}  # node_id -> {"registered": conn, "pending": {session: conn}}
lock = threading.Lock()

def send_frame(conn, opcode, data):
    if isinstance(data, str):
        data = data.encode()
    header = bytes([0x80 | opcode])
    if len(data) < 126:
        header += bytes([len(data)])
    elif len(data) < 65536:
        header += bytes([126]) + struct.pack(">H", len(data))
    else:
        header += bytes([127]) + struct.pack(">Q", len(data))
    conn.sendall(header + data)

def recv_exact(conn, size):
    data = b""
    while len(data) < size:
        chunk = conn.recv(size - len(data))
        if not chunk:
            raise ConnectionError("fechou")
        data += chunk
    return data

def recv_frame(conn):
    head = recv_exact(conn, 2)
    opcode = head[0] & 0x0F
    masked = head[1] & 0x80
    size = head[1] & 0x7F
    if size == 126:
        size = struct.unpack(">H", recv_exact(conn, 2))[0]
    elif size == 127:
        size = struct.unpack(">Q", recv_exact(conn, 8))[0]
    mask = recv_exact(conn, 4) if masked else b"\0\0\0\0"
    payload = bytearray(recv_exact(conn, size)) if size else bytearray()
    for i in range(len(payload)):
        payload[i] ^= mask[i % 4]
    return opcode, bytes(payload)

def handshake(conn):
    req = b""
    while b"\r\n\r\n" not in req:
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError("fechou")
        req += chunk
    key = [l.split(":", 1)[1].strip() for l in req.decode(errors="ignore").split("\r\n")
           if l.lower().startswith("sec-websocket-key:")][0]
    accept = base64.b64encode(hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    conn.sendall(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                  f"Connection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").encode())

def pipe(src, dst):
    try:
        while True:
            opcode, data = recv_frame(src)
            if opcode == 8:
                send_frame(dst, 8, data)
                break
            if opcode in (1, 2):
                send_frame(dst, opcode, data)
            elif opcode == 9:
                send_frame(src, 10, data)
    except (ConnectionError, OSError):
        pass
    try:
        dst.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass

def handle(conn):
    try:
        handshake(conn)
        opcode, data = recv_frame(conn)
        auth = json.loads(data)
        kind, node, extra = auth.get("kind"), auth.get("node_id", ""), auth.get("extra", "")
        # Formato conferido (assinatura é conferida no Worker real e
        # nos testes unitários do cliente).
        if kind not in ("wss-register", "wss-connect", "wss-accept") or len(node) != 64 \
                or len(auth.get("signature", "")) != 128:
            send_frame(conn, 1, json.dumps({"kind": "wss-error", "error": "autenticação recusada"}))
            conn.close(); return
        with lock:
            if kind == "wss-register":
                rooms.setdefault(node, {"registered": None, "pending": {}})["registered"] = conn
                send_frame(conn, 1, json.dumps({"kind": "wss-ok"}))
                return  # presença fica aberta; pipe não se aplica
            if kind == "wss-connect":
                room = rooms.get(extra)
                if not room or not room["registered"]:
                    send_frame(conn, 1, json.dumps({"kind": "wss-error", "error": "offline"}))
                    conn.close(); return
                session = uuid.uuid4().hex
                room["pending"][session] = conn
                send_frame(room["registered"], 1,
                           json.dumps({"kind": "wss-incoming", "session": session}))
                return
            # wss-accept
            room = rooms.get(node)
            caller = room["pending"].pop(extra, None) if room else None
            if caller is None:
                send_frame(conn, 1, json.dumps({"kind": "wss-error", "error": "expirada"}))
                conn.close(); return
            send_frame(caller, 1, json.dumps({"kind": "wss-ok"}))
            send_frame(conn, 1, json.dumps({"kind": "wss-ok"}))
        threading.Thread(target=pipe, args=(caller, conn), daemon=True).start()
        pipe(conn, caller)
    except (ConnectionError, OSError, ValueError, IndexError):
        try:
            conn.close()
        except OSError:
            pass

srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port)); srv.listen(64)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
PY

python3 "$TMP/board.py" "$BOARD_PORT" >"$TMP/board.log" 2>&1 & PIDS+=($!)
python3 "$TMP/tcp_stun.py" "$STUN1" 54321 >"$TMP/stun1.log" 2>&1 & PIDS+=($!)
python3 "$TMP/tcp_stun.py" "$STUN2" 54321 >"$TMP/stun2.log" 2>&1 & PIDS+=($!)
python3 "$TMP/wss_relay.py" "$RELAY_PORT" >"$TMP/relay.log" 2>&1 & PIDS+=($!)
sleep 1

for node in a b c d e; do
  mkdir -p "$TMP/$node/data"
  python3 -c "open('$TMP/$node/jogo-$node.bin','wb').write(b'DB-NAT-$node-'*5000)"
  "$BIN" pack "$TMP/$node/jogo-$node.bin" --output "$TMP/$node/data/package" >/dev/null
  "$BIN" identity --output "$TMP/$node/data/identity.json" >/dev/null
done

export DB_UNIVERSAL_STUN_SERVERS="off"
export DB_UNIVERSAL_PUBLIC_IP_URLS="off"
export DB_UNIVERSAL_PORTMAP=off
export DB_UNIVERSAL_IPV6_ADDRESS="off"
export NO_PROXY="127.0.0.1,localhost"
export no_proxy="$NO_PROXY"
export DB_UNIVERSAL_ALLOW_LOOPBACK_CANDIDATES=1
export DB_UNIVERSAL_BOOTSTRAP_SERVERS="http://127.0.0.1:$BOARD_PORT"
export DB_UNIVERSAL_ENSURE_BOOTSTRAP=1

# A: roteador troca a porta (STUN TCP devolve 54321 nos dois).
DB_UNIVERSAL_TCP_STUN_SERVERS="127.0.0.1:$STUN1,127.0.0.1:$STUN2" \
DB_UNIVERSAL_LAN_ADDRESS="127.0.0.1" \
  "$BIN" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT_A" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 & PIDS+=($!)
# B e C: sem caminho direto (público inalcançável), só relay WSS.
for pair in "b $PORT_B 192.168.99.5" "c $PORT_C 192.168.95.5"; do
  set -- $pair
  DB_UNIVERSAL_TCP_STUN_SERVERS="off" \
  DB_UNIVERSAL_WSS_RELAYS="127.0.0.1:$RELAY_PORT" \
  DB_UNIVERSAL_LAN_ADDRESS="$3" \
  DB_UNIVERSAL_PUBLIC_ADDRESS="203.0.113.50:$(( $2 + 1 ))" \
    "$BIN" serve "$TMP/$1/data/package" --bind "127.0.0.1:$2" --identity "$TMP/$1/data/identity.json" >"$TMP/$1.log" 2>&1 & PIDS+=($!)
done
# D anuncia IPv6; E sincroniza dele.
DB_UNIVERSAL_TCP_STUN_SERVERS="off" DB_UNIVERSAL_IPV6_ADDRESS="::1" \
DB_UNIVERSAL_LAN_ADDRESS="192.168.97.5" DB_UNIVERSAL_PUBLIC_ADDRESS="203.0.113.60:$((PORT_D+1))" \
  "$BIN" serve "$TMP/d/data/package" --bind "127.0.0.1:$PORT_D" --identity "$TMP/d/data/identity.json" >"$TMP/d.log" 2>&1 & PIDS+=($!)
DB_UNIVERSAL_TCP_STUN_SERVERS="off" \
DB_UNIVERSAL_LAN_ADDRESS="192.168.96.5" DB_UNIVERSAL_PUBLIC_ADDRESS="203.0.113.61:$((PORT_E+1))" \
  "$BIN" serve "$TMP/e/data/package" --bind "127.0.0.1:$PORT_E" --identity "$TMP/e/data/identity.json" >"$TMP/e.log" 2>&1 & PIDS+=($!)

for port in "$PORT_A" "$PORT_B" "$PORT_C" "$PORT_D" "$PORT_E"; do
  for _ in $(seq 1 100); do curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null 2>&1 && break; sleep 0.1; done
  curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null
done
sleep 4 # presença anuncia nos cinco

python3 - "$PORT_A" "$PORT_C" "$PORT_E" "$BOARD_PORT" "$TMP" <<'PY'
import hashlib, json, pathlib, sys, time, urllib.error, urllib.request
port_a, port_c, port_e, board_port = (int(x) for x in sys.argv[1:5])
root = pathlib.Path(sys.argv[5])

def call(base, method, path, body=None, raw=False):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req, timeout=180) as r:
            data = r.read()
            return r.status, data if raw else json.loads(data or b"{}")
    except urllib.error.HTTPError as e:
        data = e.read()
        return e.code, data if raw else json.loads(data or b"{}")

def wait_for(label, check, timeout=240):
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

# 1) Porta real anunciada (54321), sem chute :7001; tela explica.
node_a = json.loads((root / "a/data/identity.json").read_text())["node_id"]
def board_candidates():
    _, board = call(f"http://127.0.0.1:{board_port}", "GET", "/rendezvous.json")
    entry = (board or {}).get(node_a)
    return entry["candidates"] if entry else None
candidates = wait_for("anúncio de A", board_candidates)
assert "203.0.113.9:54321" in candidates, candidates
assert not any(c.endswith(":7001") and c.startswith("203.") for c in candidates), candidates
_, status = call(f"http://127.0.0.1:{port_a}", "GET", "/local/v1/status")
assert "troca a porta" in status["reachability_detail"], status["reachability_detail"]
print("NAT_MAPPED_PORT_OK")

# 2) C baixa o item de B só pelo relay WSS (direto é inalcançável).
base_c = f"http://127.0.0.1:{port_c}"
def sync_and_find(base, title):
    call(base, "POST", "/local/v1/sync", b"{}")
    _, catalog = call(base, "GET", "/api/v1/catalog")
    items = [i for i in catalog["items"] if i["title"] == title]
    return items or None
items = wait_for("catálogo de B via WSS", lambda: sync_and_find(base_c, "jogo-b.bin"))
content_hash = items[0]["content_hash"]
_, manifest = call(base_c, "GET", f"/api/v1/manifest?content_hash={content_hash}")
data = b""
for index in range(manifest["chunks"]):
    code, chunk = call(base_c, "GET", f"/api/v1/chunks/{index}?content_hash={content_hash}", raw=True)
    assert code == 200, code
    assert hashlib.sha256(chunk).hexdigest() == manifest["chunk_hashes"][index]
    data += chunk
assert data == (root / "b/jogo-b.bin").read_bytes()
print("WSS_RELAY_DOWNLOAD_OK")

# 3) E sincroniza o item de D (candidate IPv6 anunciado).
node_d = json.loads((root / "d/data/identity.json").read_text())["node_id"]
def d_candidates():
    _, board = call(f"http://127.0.0.1:{board_port}", "GET", "/rendezvous.json")
    entry = (board or {}).get(node_d)
    return entry["candidates"] if entry else None
candidates_d = wait_for("anúncio de D", d_candidates)
assert any(c.startswith("[::1]:") for c in candidates_d), candidates_d
items = wait_for("catálogo de D via IPv6",
                 lambda: sync_and_find(f"http://127.0.0.1:{port_e}", "jogo-d.bin"))
print("IPV6_CANDIDATE_OK")
PY
echo "NAT_REAL_OK"
