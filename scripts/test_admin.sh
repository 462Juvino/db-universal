#!/usr/bin/env bash
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/admin-test.XXXXXX")"
PORT="$(python3 - <<'PY'
import socket
s=socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()
PY
)"
cleanup() { [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT
mkdir -p "$TMP/data"
printf 'arquivo para despublicar\n' > "$TMP/inicial.txt"
"$ROOT/target/release/db-fase0" pack "$TMP/inicial.txt" --output "$TMP/data/package" >/dev/null
"$ROOT/target/release/db-fase0" identity --output "$TMP/data/identity.json" >/dev/null
"$ROOT/target/release/db-fase0" serve "$TMP/data/package" --bind "127.0.0.1:$PORT" --identity "$TMP/data/identity.json" >"$TMP/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do
  curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1 && break
  sleep 0.1
done
BASE="http://127.0.0.1:$PORT"
curl -H "X-DB-Local-Token: test-token-local" -fsS "$BASE/" > "$TMP/ui.html"
grep -q "Administração" "$TMP/ui.html"
grep -q "só ADM vota" "$TMP/ui.html"
# Site externo não controla a administração
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -H 'Origin: https://evil.example' "$BASE/local/v1/admin")"
[[ "$CODE" == "403" ]]
# API pública continua somente leitura
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/metadata")"
[[ "$CODE" == "405" ]]
python3 - "$BASE" "$TMP" <<'PY'
import json, pathlib, sys, urllib.error, urllib.request
base, root = sys.argv[1], pathlib.Path(sys.argv[2])
def call(method, path, body=None):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")
code, admin = call("GET", "/local/v1/admin")
assert code == 200 and admin["mode"] == "founder" and admin["my_role"] == "master", admin
assert admin["can_vote"] is True and admin["threshold"] == 1
# Ativar conselho sem ADMs suficientes falha com explicação
code, err = call("POST", "/local/v1/admin/activate", b"{}")
assert code == 400 and "pelo menos 2 ADMs" in err["error"], err
# Fundador adiciona ADM por proposta (voto dele já é o quórum)
code, proposal = call("POST", "/local/v1/admin/propose", json.dumps({
    "kind": "add_adm", "title": "Adicionar Bia como ADM", "details": "ajuda na rede",
    "member_id": "bia", "member_key": "11" * 32, "days": 7}).encode())
assert code == 200 and proposal["status"] == "applied", proposal
code, admin = call("GET", "/local/v1/admin")
assert [m["member_id"] for m in admin["council"]] == ["bia"], admin
assert admin["history"][0]["result"] == "applied"
# Despublicar o item inicial tira do catálogo
with urllib.request.urlopen(base + "/api/v1/catalog") as r:
    items = json.loads(r.read())["items"]
assert len(items) == 1
code, proposal = call("POST", "/local/v1/admin/propose", json.dumps({
    "kind": "tombstone", "title": "Despublicar inicial.txt", "details": "teste",
    "content_hash": items[0]["content_hash"], "reason": "denúncia confirmada",
    "days": 7}).encode())
assert code == 200 and proposal["status"] == "applied", proposal
with urllib.request.urlopen(base + "/api/v1/catalog") as r:
    assert json.loads(r.read())["items"] == []
# Estado assinado persistiu
saved = json.loads((root / "data" / "admin-governance.json").read_text())
assert saved["version"] == "db-admin/1" and len(saved["history"]) == 2
assert len(saved["tombstones"]) == 1
print("ADMIN_UI_OK")
PY
