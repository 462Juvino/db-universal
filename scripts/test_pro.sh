#!/usr/bin/env bash
# Selo Pro via HTTP: convite aceita com um clique (encontro + cópias
# com limite), sair desliga papéis/selo/vantagem e a saída assinada
# chega no outro computador pela sincronização. API pública segue 405.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/pro-test.XXXXXX")"
PORTS="$(python3 - <<'PY'
import socket
ports=[]
for _ in range(2):
    s=socket.socket(); s.bind(('127.0.0.1', 0)); ports.append(s.getsockname()[1]); s.close()
print(*ports)
PY
)"
read -r PORT_A PORT_B <<<"$PORTS"
cleanup() {
  for pid in "${PID_A:-}" "${PID_B:-}"; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT
for node in a b; do
  mkdir -p "$TMP/$node/data"
  printf 'conteudo de %s\n' "$node" > "$TMP/$node/arquivo-$node.zip"
  "$ROOT/target/release/db-fase0" pack "$TMP/$node/arquivo-$node.zip" --output "$TMP/$node/data/package" >/dev/null
  "$ROOT/target/release/db-fase0" identity --output "$TMP/$node/data/identity.json" >/dev/null
done
wait_port() {
  for _ in $(seq 1 50); do
    curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$1/api/v1/health" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  return 1
}
"$ROOT/target/release/db-fase0" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT_A" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 &
PID_A=$!
"$ROOT/target/release/db-fase0" serve "$TMP/b/data/package" --bind "127.0.0.1:$PORT_B" --identity "$TMP/b/data/identity.json" >"$TMP/b.log" 2>&1 &
PID_B=$!
wait_port "$PORT_A"; wait_port "$PORT_B"
curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT_A/" > "$TMP/ui.html"
grep -q "Ajudar a rede e virar Pro" "$TMP/ui.html"
grep -q "Aceito ajudar e virar Pro" "$TMP/ui.html"
grep -q "Sair do papel de ajudante" "$TMP/ui.html"
grep -q "prova assinada" "$TMP/ui.html"
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT_A/api/v1/pro")"
[[ "$CODE" == "405" ]]
python3 - "http://127.0.0.1:$PORT_A" "http://127.0.0.1:$PORT_B" \
  "127.0.0.1:$PORT_A" "127.0.0.1:$PORT_B" <<'PY'
import json, sys, urllib.error, urllib.request
base_a, base_b, peer_a, peer_b = sys.argv[1:5]

def call(base, method, path, body=None):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def post(base, path, payload):
    return call(base, "POST", path, json.dumps(payload).encode())

# Sem prova de ajuda: sem selo, sem vantagem, nada ligado sozinho.
code, view = call(base_a, "GET", "/local/v1/pro")
assert code == 200, view
assert view["status"]["level"] == 0 and view["active"] is False, view
assert view["rendezvous_consent"] is None and view["replica_consent"] is None, view
assert "prova assinada" in view["how"], view

# Aceitar com um clique liga encontro + cópias com o limite escolhido.
code, view = post(base_a, "/local/v1/pro",
                  {"action": "accept", "replica_limit_bytes": 64 * 1024 * 1024})
assert code == 200, view
assert view["rendezvous_consent"] is True and view["replica_consent"] is True, view
assert view["replica_limit_bytes"] == 64 * 1024 * 1024, view
# Aceitar sozinho não fabrica selo: ainda falta prova de ajuda.
assert view["status"]["level"] == 0 and view["active"] is False, view

# Download continua sem bloqueio e informa a fila.
code, catalog = call(base_a, "GET", "/api/v1/catalog")
item = catalog["items"][0]
assert "publisher_pro_level" in item, item
code, plan = post(base_a, "/local/v1/download-plan",
                  {"content_hash": item["content_hash"]})
assert code == 200 and plan["priority"] in ("pro", "fast", "slow"), plan

# Sair com um clique desliga os dois papéis.
code, view = post(base_a, "/local/v1/pro", {"action": "leave"})
assert code == 200, view
assert view["rendezvous_consent"] is False and view["replica_consent"] is False, view
assert view["active"] is False and view["status"]["level"] == 0, view

# A saída assinada chega no outro computador pela sincronização.
code, data = post(base_b, "/local/v1/sync", {"peer": peer_a})
assert code == 200, data
assert data["report"]["help_optouts"] >= 1, data

# Créditos mostram o estado Pro e a regra do dobro.
code, credits = call(base_a, "GET", "/local/v1/credits")
assert code == 200 and "pro" in credits and "dobro" in credits["how"], credits
print("PRO_OK")
PY
