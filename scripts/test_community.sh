#!/usr/bin/env bash
# Comunidade entre 2 nós via HTTP: pedido de arquivo sincroniza, outro
# atende com item dele, autor confirma e o crédito entra no atendente;
# coleção e comentário (com nota) sincronizam; seguir por nick sem
# avisar item antigo; verificação de atualização com servidor local de
# mentira (nova versão avisa, rede morta fica em silêncio); API pública
# continua somente leitura; logo novo na tela servida.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/community-test.XXXXXX")"
PORTS="$(python3 - <<'PY'
import socket
ports=[]
for _ in range(3):
    s=socket.socket(); s.bind(('127.0.0.1', 0)); ports.append(s.getsockname()[1]); s.close()
print(*ports)
PY
)"
read -r PORT_A PORT_B PORT_UPD <<<"$PORTS"
cleanup() {
  for pid in "${PID_A:-}" "${PID_B:-}" "${PID_UPD:-}"; do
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
# Release de mentira: versão bem maior que a do programa.
mkdir -p "$TMP/release"
cat > "$TMP/release/latest.json" <<JSON
{"tag_name":"v9.9.9","html_url":"https://example.invalid/releases/v9.9.9",
 "assets":[{"name":"db-universal-windows-x64.zip","browser_download_url":"https://example.invalid/win.zip"},
           {"name":"db-universal-linux-x64.tar.gz","browser_download_url":"https://example.invalid/linux.tar.gz"}]}
JSON
python3 -m http.server "$PORT_UPD" --bind 127.0.0.1 --directory "$TMP/release" >"$TMP/upd.log" 2>&1 &
PID_UPD=$!
wait_port() {
  for _ in $(seq 1 50); do
    curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$1/api/v1/health" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  return 1
}
DB_UNIVERSAL_UPDATE_URL="http://127.0.0.1:$PORT_UPD/latest.json" \
  "$ROOT/target/release/db-fase0" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT_A" \
  --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 &
PID_A=$!
DB_UNIVERSAL_UPDATE_URL="http://127.0.0.1:1/latest.json" \
  "$ROOT/target/release/db-fase0" serve "$TMP/b/data/package" --bind "127.0.0.1:$PORT_B" \
  --identity "$TMP/b/data/identity.json" >"$TMP/b.log" 2>&1 &
PID_B=$!
wait_port "$PORT_A"; wait_port "$PORT_B"
curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT_A/" > "$TMP/ui.html"
grep -q "5ee7d1" "$TMP/ui.html"          # logo autoral embutido
grep -q 'data-nav="pedidos"' "$TMP/ui.html"
grep -q 'data-nav="colecoes"' "$TMP/ui.html"
grep -q "Coleções da comunidade" "$TMP/ui.html"
grep -q "Comentários" "$TMP/ui.html"
grep -q "Verificar atualização" "$TMP/ui.html"
# API pública continua somente leitura, inclusive rota nova imaginada.
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT_A/api/v1/community")"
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

def sync(base, peer):
    code, data = post(base, "/local/v1/sync", {"peer": peer})
    assert code == 200, data
    return data["report"]

def community(base):
    code, data = call(base, "GET", "/local/v1/community")
    assert code == 200, data
    return data

def catalog(base):
    code, data = call(base, "GET", "/api/v1/catalog")
    assert code == 200, data
    return data["items"]

# Nicks e primeiro contato (catálogo + perfis dos dois lados).
assert post(base_a, "/local/v1/profile", {"nick": "rafael"})[0] == 200
assert post(base_b, "/local/v1/profile", {"nick": "bia"})[0] == 200
sync(base_b, peer_a); sync(base_a, peer_b)
hash_a = [i for i in catalog(base_a) if not i["remote"]][0]["content_hash"]
hash_b = [i for i in catalog(base_b) if not i["remote"]][0]["content_hash"]

# A pede um arquivo; B sincroniza e vê o pedido com o nick do autor.
code, data = post(base_a, "/local/v1/requests",
                  {"title": "Pack de ROMs do SNES", "description": "Os clássicos, por favor"})
assert code == 200, data
request_id = data["request"]["id"]
report = sync(base_b, peer_a)
assert report["requests"] >= 1, report
seen = [r for r in community(base_b)["requests"] if r["id"] == request_id]
assert len(seen) == 1 and seen[0]["status"] == "open", seen
assert seen[0]["author_nick"] == "rafael", seen

# B atende com o item dele; A sincroniza, vê e confirma.
code, data = post(base_b, "/local/v1/requests/fulfill",
                  {"request_id": request_id, "content_hash": hash_b})
assert code == 200, data
fulfiller = data["fulfillment"]["fulfiller"]
report = sync(base_a, peer_b)
assert report["fulfillments"] >= 1, report
seen = [r for r in community(base_a)["requests"] if r["id"] == request_id][0]
assert len(seen["fulfillments"]) == 1, seen
assert seen["fulfillments"][0]["fulfiller_nick"] == "bia", seen
code, credits_before = call(base_b, "GET", "/local/v1/credits")
code, data = post(base_a, "/local/v1/requests/update",
                  {"id": request_id, "action": "confirm",
                   "content_hash": hash_b, "fulfilled_by": fulfiller})
assert code == 200 and data["request"]["status"] == "fulfilled", data

# B sincroniza a confirmação: pedido atendido e crédito de 10 com motivo.
sync(base_b, peer_a)
seen = [r for r in community(base_b)["requests"] if r["id"] == request_id][0]
assert seen["status"] == "fulfilled" and seen["fulfilled_item_hash"] == hash_b, seen
code, credits = call(base_b, "GET", "/local/v1/credits")
assert any(e["amount"] == 10 and "Pedido de arquivo" in e["reason"]
           for e in credits["entries"]), credits
assert credits["balance"] >= credits_before["balance"] + 10, (credits_before, credits)
# Sincronizar de novo não paga duas vezes.
balance = credits["balance"]
sync(base_b, peer_a)
code, credits = call(base_b, "GET", "/local/v1/credits")
assert credits["balance"] == balance, credits

# A monta coleção; B sincroniza e vê com os itens.
code, data = post(base_a, "/local/v1/collections",
                  {"title": "Pack SNES completo", "description": "Pra começar",
                   "items": [hash_a, hash_b]})
assert code == 200, data
collection_id = data["collection"]["id"]
report = sync(base_b, peer_a)
assert report["collections"] >= 1, report
cols = [c for c in community(base_b)["collections"] if c["id"] == collection_id]
assert len(cols) == 1 and cols[0]["item_count"] == 2, cols
assert cols[0]["author_nick"] == "rafael", cols

# B comenta no item do A com nota; A sincroniza e lê o comentário.
code, data = post(base_b, "/local/v1/comments",
                  {"content_hash": hash_a, "body": "Muito bom, baixei rapidinho", "stars": 5})
assert code == 200, data
report = sync(base_a, peer_b)
assert report["comments"] >= 1, report
code, data = call(base_a, "GET", f"/local/v1/comments?content_hash={hash_a}")
assert code == 200, data
assert len(data["comments"]) == 1, data
assert data["comments"][0]["author_nick"] == "bia", data
assert data["comments"][0]["stars"] == 5, data

# B segue o rafael pelo nick: item antigo não vira novidade.
code, data = post(base_b, "/local/v1/follows", {"action": "follow", "nick": "rafael"})
assert code == 200, data
assert any(f["nick"] == "rafael" for f in data["follows"]), data
assert data["notifications"] == [], data
code, data = post(base_b, "/local/v1/follows", {"action": "follow", "nick": "ninguem"})
assert code == 400, data
code, data = post(base_b, "/local/v1/follows", {"action": "seen"})
assert code == 200 and data["notifications"] == [], data

# Atualização: A aponta pra release de mentira v9.9.9 e avisa com link;
# B aponta pra rede morta e fica em silêncio (200, sem erro assustador).
code, data = call(base_a, "GET", "/local/v1/update-check")
assert code == 200 and data["checked"] is True, data
assert data["update_available"] is True and data["latest"] == "9.9.9", data
import re as _re, pathlib as _pl
_expected = _re.search(r'^version = "([^"]+)"', _pl.Path("Cargo.toml").read_text(), _re.M).group(1)
assert data["current"] == _expected, data
assert data["download_url"] and "example.invalid" in data["download_url"], data
code, data = call(base_b, "GET", "/local/v1/update-check")
assert code == 200 and data["checked"] is False, data
assert data["update_available"] is False, data
print("COMMUNITY_OK")
PY