#!/usr/bin/env bash
# Abertura de caminho pra internet, com roteador simulado:
# 1) UPnP: nó pede mapeamento TCP+UDP só pro próprio IP/porta de
#    pares, confere no roteador e anuncia o endereço externo;
#    tela diz "alcançável da internet".
# 2) NAT-PMP/PCP: gateway simulado em teste unitário (o sandbox
#    bloqueia resposta UDP, então não dá pra provar via socket aqui).
# 3) Dois nós atrás de NAT (endereços de casa em redes diferentes,
#    sem endereço público): sincronizam e baixam SÓ pelo relay
#    (super peer com consentimento), estado "relay" na tela.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
BIN="$ROOT/target/release/db-fase0"
TMP="$(mktemp -d "$ROOT/target/portmap-test.XXXXXX")"
PIDS=()
cleanup() { for pid in "${PIDS[@]:- }"; do [[ -n "${pid// }" ]] && kill "$pid" 2>/dev/null || true; done; rm -rf "$TMP"; }
trap cleanup EXIT
free_port() { python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()"; }
BOARD_PORT="$(free_port)"; ROUTER_PORT="$(free_port)"
PORT_A="$(free_port)"; PORT_B="$(free_port)"; PORT_R="$(free_port)"
PORT_C="$(free_port)"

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

cat > "$TMP/router.py" <<'PY'
# Roteador UPnP simulado: descrição + SOAP WANIPConnection.
import json, re, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
port, log_path = int(sys.argv[1]), sys.argv[2]
mappings = {}
DESC = """<?xml version="1.0"?><root><device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></root>"""
def tag(body, name):
    m = re.search(rf"<{name}>([^<]*)</{name}>", body)
    return m.group(1) if m else ""
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_body(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        self.send_body(200, DESC)
    def do_POST(self):
        size = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(size).decode()
        action = self.headers.get("SOAPACTION", "").split("#")[-1].strip('"')
        with open(log_path, "a") as log:
            log.write(json.dumps({"action": action, "body": body}) + "\n")
        def ok(inner):
            self.send_body(200, f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:{action}Response xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">{inner}</u:{action}Response></s:Body></s:Envelope>')
        if action == "GetExternalIPAddress":
            ok("<NewExternalIPAddress>203.0.113.10</NewExternalIPAddress>")
        elif action == "AddPortMapping":
            key = (tag(body, "NewProtocol"), tag(body, "NewExternalPort"))
            mappings[key] = (tag(body, "NewInternalClient"), tag(body, "NewInternalPort"))
            ok("")
        elif action == "GetSpecificPortMappingEntry":
            key = (tag(body, "NewProtocol"), tag(body, "NewExternalPort"))
            if key in mappings:
                client, iport = mappings[key]
                ok(f"<NewInternalClient>{client}</NewInternalClient><NewInternalPort>{iport}</NewInternalPort><NewEnabled>1</NewEnabled>")
            else:
                self.send_body(500, "<s:Fault><detail><UPnPError><errorCode>714</errorCode></UPnPError></detail></s:Fault>")
        elif action == "DeletePortMapping":
            mappings.pop((tag(body, "NewProtocol"), tag(body, "NewExternalPort")), None)
            ok("")
        else:
            self.send_body(500, "<s:Fault/>")
HTTPServer(("127.0.0.1", port), H).serve_forever()
PY


python3 "$TMP/board.py" "$BOARD_PORT" "$TMP/board.json" >"$TMP/board.log" 2>&1 & PIDS+=($!)
python3 "$TMP/router.py" "$ROUTER_PORT" "$TMP/router.log" >"$TMP/router-server.log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 50); do curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$BOARD_PORT/rendezvous.json" >/dev/null 2>&1 && break; sleep 0.1; done

for node in a b r c; do
  mkdir -p "$TMP/$node/data"
  python3 -c "open('$TMP/$node/jogo-$node.bin','wb').write(b'DB-PORTMAP-$node-'*5000)"
  "$BIN" pack "$TMP/$node/jogo-$node.bin" --output "$TMP/$node/data/package" >/dev/null
  "$BIN" identity --output "$TMP/$node/data/identity.json" >/dev/null
done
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

# Relay alcançável (super peer com consentimento).
DB_UNIVERSAL_PORTMAP=off DB_UNIVERSAL_PUBLIC_ADDRESS="127.0.0.2:$((PORT_R+1))" \
  "$BIN" serve "$TMP/r/data/package" --bind "127.0.0.1:$PORT_R" --identity "$TMP/r/data/identity.json" >"$TMP/r.log" 2>&1 & PIDS+=($!)
sleep 2
# A e B atrás de NAT: só endereço de casa, em redes diferentes.
DB_UNIVERSAL_PORTMAP=off DB_UNIVERSAL_LAN_ADDRESS="192.168.98.5" \
  "$BIN" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT_A" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 & PIDS+=($!)
DB_UNIVERSAL_PORTMAP=off DB_UNIVERSAL_LAN_ADDRESS="192.168.99.5" \
  "$BIN" serve "$TMP/b/data/package" --bind "127.0.0.1:$PORT_B" --identity "$TMP/b/data/identity.json" >"$TMP/b.log" 2>&1 & PIDS+=($!)
# C via UPnP.
DB_UNIVERSAL_NATPMP=off DB_UNIVERSAL_PCP=off \
  DB_UNIVERSAL_UPNP_LOCATION="http://127.0.0.1:$ROUTER_PORT/desc.xml" \
  "$BIN" serve "$TMP/c/data/package" --bind "127.0.0.1:$PORT_C" --identity "$TMP/c/data/identity.json" >"$TMP/c.log" 2>&1 & PIDS+=($!)

for port in "$PORT_A" "$PORT_B" "$PORT_R" "$PORT_C"; do
  for _ in $(seq 1 100); do curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null 2>&1 && break; sleep 0.1; done
  curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null
done

python3 - "$PORT_A" "$PORT_B" "$PORT_C" "$TMP" <<'PY'
import hashlib, json, pathlib, re, sys, time, urllib.error, urllib.request
port_a, port_b, port_c = (int(x) for x in sys.argv[1:4])
root = pathlib.Path(sys.argv[4])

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

def status(port):
    return call(f"http://127.0.0.1:{port}", "GET", "/local/v1/status")[1]

def board_candidates(node):
    board = json.load(open(root / "board.json"))
    node_id = json.loads((root / f"{node}/data/identity.json").read_text())["node_id"]
    return board.get(node_id, {}).get("candidates", [])

def wait_for(label, check, timeout=40):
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

# 1) UPnP: candidate externo anunciado + veredito internet.
wait_for("upnp candidate", lambda: f"203.0.113.10:{port_c + 1}" in board_candidates("c"))
st = wait_for("upnp status", lambda: status(port_c) if status(port_c).get("reachability_state") == "internet" else None)
assert "Alcançável da internet" in st["reachability_detail"], st
print("UPNP_MAPPING_OK", board_candidates("c"))

# O roteador só recebeu pedidos pro IP deste PC e pra porta de pares.
lan = [c for c in board_candidates("c") if not c.startswith(("203.", "relay:"))][0]
lan_ip = lan.rsplit(":", 1)[0]
adds = [json.loads(line) for line in open(root / "router.log") if '"AddPortMapping"' in line]
assert adds, "nenhum AddPortMapping"
protocols = set()
for entry in adds:
    body = entry["body"]
    assert f"<NewInternalClient>{lan_ip}</NewInternalClient>" in body, body
    assert f"<NewInternalPort>{port_c + 1}</NewInternalPort>" in body, body
    assert "DB Universal" in body, body
    protocols.add(re.search(r"<NewProtocol>(\w+)</NewProtocol>", body).group(1))
assert protocols == {"TCP", "UDP"}, protocols
print("UPNP_ONLY_OWN_PC_OK", lan_ip, protocols)


# 2) A e B atrás de NAT: sem candidate público, estado relay.
wait_for("a relay candidate", lambda: any(c.startswith("relay:") for c in board_candidates("a")))
cands_a = board_candidates("a")
assert any(c.startswith("192.168.98.5:") for c in cands_a), cands_a
assert not any(c.startswith("203.") for c in cands_a), cands_a
st_a = wait_for("a relay state", lambda: status(port_a) if status(port_a).get("reachability_state") == "relay" else None)
print("BEHIND_NAT_RELAY_STATE_OK", cands_a)

# B sincroniza sozinho (quadro -> candidates -> relay) e baixa o item
# de A conferindo hash: o único caminho possível é o ajudante.
base_b = f"http://127.0.0.1:{port_b}"
relay_a = [c for c in board_candidates("a") if c.startswith("relay:")][0]
node_a = json.loads((root / "a/data/identity.json").read_text())["node_id"]
relay_address_a = f"relay://{relay_a[len('relay:'): ]}/{node_a}"
def sync_and_find():
    # B (atrás de NAT) chama A (atrás de NAT) pelo ajudante: é o único
    # caminho, os endereços de casa são de redes diferentes.
    call(base_b, "POST", "/local/v1/sync",
         json.dumps({"peer": relay_address_a}).encode())
    _, catalog = call(base_b, "GET", "/api/v1/catalog")
    items = [i for i in catalog["items"] if i["title"] == "jogo-a.bin"]
    return items or None
items = wait_for("b catalog via relay", sync_and_find, timeout=60)
content_hash = items[0]["content_hash"]
_, manifest = call(base_b, "GET", f"/api/v1/manifest?content_hash={content_hash}")
data = b""
for index in range(manifest["chunks"]):
    code, chunk = call(base_b, "GET", f"/api/v1/chunks/{index}?content_hash={content_hash}", raw=True)
    assert code == 200, code
    assert hashlib.sha256(chunk).hexdigest() == manifest["chunk_hashes"][index]
    data += chunk
assert data == (root / "a/jogo-a.bin").read_bytes()
print("RELAY_TWO_NAT_DOWNLOAD_OK")
PY
echo "PORTMAP_RELAY_OK"
