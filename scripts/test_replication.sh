#!/usr/bin/env bash
# Distribuição automática de cópias + backup da conta via HTTP:
# sem consentimento não copia; com consentimento e limite, o item raro
# ganha cópia conferida, crédito por guardar entra e o recibo paga a
# origem; backup exporta cifrado, senha errada falha e substituir
# conta existente exige confirmação explícita.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/replication-test.XXXXXX")"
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
grep -q "Cópias na rede" "$TMP/ui.html"
grep -q "Guardar cópia da minha conta" "$TMP/ui.html"
grep -qi "esqueceu a senha" "$TMP/ui.html"
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT_A/api/v1/replication")"
[[ "$CODE" == "405" ]]
python3 - "http://127.0.0.1:$PORT_A" "http://127.0.0.1:$PORT_B" \
  "127.0.0.1:$PORT_A" "127.0.0.1:$PORT_B" "$TMP" <<'PY'
import json, pathlib, sys, urllib.error, urllib.request
base_a, base_b, peer_a, peer_b = sys.argv[1:5]
root = pathlib.Path(sys.argv[5])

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

def catalog(base):
    code, data = call(base, "GET", "/api/v1/catalog")
    assert code == 200, data
    return data["items"]

item_a = catalog(base_a)[0]
hash_a = item_a["content_hash"]
assert item_a["copies_on_network"] >= 1 and item_a["replica_target"] == 3, item_a

# B sincroniza e vê o item raro; sem consentimento, rodada não copia.
code, data = post(base_b, "/local/v1/sync", {"peer": peer_a})
assert code == 200, data
remote = [i for i in catalog(base_b) if i["content_hash"] == hash_a]
assert remote and remote[0]["remote"] is True, remote
code, data = post(base_b, "/local/v1/replication", {"action": "run"})
assert code == 200 and data["report"]["copied"] == 0, data

# Com consentimento + limite, guarda cópia conferida e ganha crédito.
code, view = post(base_b, "/local/v1/replication",
                  {"action": "settings", "consent": True, "limit_bytes": 64 * 1024 * 1024})
assert code == 200 and view["consent"] is True, view
code, data = post(base_b, "/local/v1/replication", {"action": "run"})
assert code == 200 and data["report"]["copied"] == 1, data
assert data["report"]["credits"] >= 1, data
local = [i for i in catalog(base_b) if i["content_hash"] == hash_a]
assert local and local[0]["remote"] is False and local[0]["auto_replica"] is True, local
assert local[0]["copies_on_network"] >= 2, local
code, credits = call(base_b, "GET", "/local/v1/credits")
assert credits["balance"] >= 1, credits
assert any("cópia" in e["reason"] for e in credits["entries"]), credits

# Recibo assinado por B paga a origem A ao sincronizar.
code, data = post(base_a, "/local/v1/sync", {"peer": peer_b})
assert code == 200, data
code, credits_a = call(base_a, "GET", "/local/v1/credits")
assert credits_a["balance"] >= 1, credits_a

# Backup da conta de A: cifrado, sem segredo/nick em texto claro.
identity_a = json.loads((root / "a/data/identity.json").read_text())
code, data = post(base_a, "/local/v1/identity-backup", {"password": "curta"})
assert code == 400, data
code, data = post(base_a, "/local/v1/identity-backup",
                  {"password": "senha-master-forte"})
assert code == 200 and data["backup"]["version"] == "db-account-backup/1", data
assert identity_a["secret"] not in json.dumps(data)
backup = data["backup"]

# Restaurar em B: senha errada falha; sem confirmação não substitui;
# com confirmação explícita restaura e pede reabrir o DB.
code, data = post(base_b, "/local/v1/identity-restore",
                  {"backup": backup, "password": "senha-errada-demais",
                   "confirm_replace": True})
assert code == 400, data
code, data = post(base_b, "/local/v1/identity-restore",
                  {"backup": backup, "password": "senha-master-forte",
                   "confirm_replace": False})
assert code == 409, data
code, data = post(base_b, "/local/v1/identity-restore",
                  {"backup": backup, "password": "senha-master-forte",
                   "confirm_replace": True})
assert code == 200 and data["restart_required"] is True, data
assert data["node_id"] == identity_a["node_id"], data
restored = json.loads((root / "b/data/identity.json").read_text())
assert restored["node_id"] == identity_a["node_id"]
print("REPLICATION_OK")
PY
