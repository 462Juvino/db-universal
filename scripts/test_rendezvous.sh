#!/usr/bin/env bash
# Servidores de encontro: registro, failover, dois nós se achando e
# transferindo, super peer com consentimento e endpoint da tela.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
export DB_UNIVERSAL_STUN_SERVERS="off" DB_UNIVERSAL_ALLOW_LOOPBACK_CANDIDATES=1 NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
export DB_UNIVERSAL_PUBLIC_IP_URLS="off"
BIN="$ROOT/target/release/db-fase0"
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/rendezvous-test.XXXXXX")"
PIDS=()
cleanup() { for pid in "${PIDS[@]:-}"; do [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true; done; rm -rf "$TMP"; }
trap cleanup EXIT
free_port() { python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()"; }
RENDEZVOUS_PORT="$(free_port)"
SERVE_PORT="$(free_port)"
DEAD_PORT="$(free_port)"

# Servidor de encontro fixo (bootstrap) rodando do próprio binário.
"$BIN" rendezvous --bind "127.0.0.1:$RENDEZVOUS_PORT" >"$TMP/rendezvous.log" 2>&1 &
PIDS+=($!)

mkdir -p "$TMP/data"
python3 -c "open('$TMP/jogo.bin','wb').write(b'DB-UNIVERSAL-'*100000)"
"$BIN" pack "$TMP/jogo.bin" --output "$TMP/data/package" >/dev/null
"$BIN" identity --output "$TMP/data/identity.json" >/dev/null
# Lista reserva: primeiro um servidor morto, depois o de verdade (failover).
cat > "$TMP/data/local-settings.json" <<JSON
{"disk_limit_bytes":null,"rendezvous_servers":["127.0.0.1:$DEAD_PORT","127.0.0.1:$RENDEZVOUS_PORT"]}
JSON
DB_UNIVERSAL_ALLOW_LOOPBACK_CANDIDATES=1 DB_UNIVERSAL_PUBLIC_ADDRESS="127.0.0.2:$((SERVE_PORT+1))" "$BIN" serve "$TMP/data/package" --bind "127.0.0.1:$SERVE_PORT" --identity "$TMP/data/identity.json" >"$TMP/server.log" 2>&1 &
PIDS+=($!)
BASE="http://127.0.0.1:$SERVE_PORT"
for _ in $(seq 1 100); do curl -H "X-DB-Local-Token: test-token-local" -fsS "$BASE/api/v1/health" >/dev/null 2>&1 && break; sleep 0.1; done

# O nó se registrou (mesmo com o primeiro servidor morto) e é encontrado.
FOUND=""
for _ in $(seq 1 50); do
  FOUND="$("$BIN" rendezvous-peers --server "127.0.0.1:$DEAD_PORT" --server "127.0.0.1:$RENDEZVOUS_PORT" 2>/dev/null || true)"
  [[ "$FOUND" == *"$((SERVE_PORT+1))"* ]] && break
  sleep 0.2
done
[[ "$FOUND" == *"$((SERVE_PORT+1))"* ]]

# Download achando o outro PC só pelo encontro (failover incluso).
DB_RENDEZVOUS_SERVERS="127.0.0.1:$DEAD_PORT,127.0.0.1:$RENDEZVOUS_PORT" \
  "$BIN" download rendezvous --output "$TMP/baixado.bin" >/dev/null
cmp "$TMP/jogo.bin" "$TMP/baixado.bin"

# Tela: área de servidores, estado online/caiu, adicionar/remover/testar.
curl -H "X-DB-Local-Token: test-token-local" -fsS "$BASE/" > "$TMP/ui.html"
grep -q "Servidores de encontro" "$TMP/ui.html"
grep -q "só apresenta os computadores" "$TMP/ui.html"
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -H 'Origin: https://evil.example' "$BASE/local/v1/rendezvous")"
[[ "$CODE" == "403" ]]
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/metadata")"
[[ "$CODE" == "405" ]]

python3 - "$BASE" "$RENDEZVOUS_PORT" "$DEAD_PORT" <<'PY'
import json, sys, urllib.request
base, alive, dead = sys.argv[1], sys.argv[2], sys.argv[3]
def call(method, path, body=None):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read() or b"{}")
data = call("GET", "/local/v1/rendezvous")
states = {s["address"]: s["online"] for s in data["servers"]}
assert states[f"127.0.0.1:{dead}"] is False, data
assert states[f"127.0.0.1:{alive}"] is True, data
# Super peer: sem consentimento não serve; a rede precisa (só 1 online).
sp = data["super_peer"]
assert sp["consent"] is None and sp["serving"] is False, sp
# Aceitar liga o papel neste PC.
r = call("POST", "/local/v1/rendezvous", json.dumps({"action": "consent", "accept": True}).encode())
assert r["serving"] is True, r
data = call("GET", "/local/v1/rendezvous")
assert data["super_peer"]["serving"] is True, data
# Sair do papel graciosamente.
r = call("POST", "/local/v1/rendezvous", json.dumps({"action": "step-down"}).encode())
assert r["serving"] is False, r
# Adicionar/testar/remover servidor reserva.
r = call("POST", "/local/v1/rendezvous", json.dumps({"action": "test", "address": f"127.0.0.1:{alive}"}).encode())
assert r["online"] is True, r
r = call("POST", "/local/v1/rendezvous", json.dumps({"action": "add", "address": "encontro.exemplo.com:7002"}).encode())
assert "encontro.exemplo.com:7002" in r["servers"], r
r = call("POST", "/local/v1/rendezvous", json.dumps({"action": "remove", "address": "encontro.exemplo.com:7002"}).encode())
assert "encontro.exemplo.com:7002" not in r["servers"], r
print("RENDEZVOUS_OK")
PY
