#!/usr/bin/env bash
# Categoria do item: catalogar ao publicar (assinado pelo dono), selo e
# filtro na loja, coleção automática por categoria, coleção manual com
# filtro, outro nó importa e não consegue trocar a categoria.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/category-test.XXXXXX")"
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
  [[ -n "${PID_A:-}" ]] && kill "$PID_A" 2>/dev/null || true
  [[ -n "${PID_B:-}" ]] && kill "$PID_B" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
for node in a b; do
  mkdir -p "$TMP/$node/data"
  printf 'rom de teste\n' > "$TMP/$node/3-ninjas.sfc"
  "$ROOT/target/release/db-fase0" pack "$TMP/$node/3-ninjas.sfc" --output "$TMP/$node/data/package" >/dev/null
  "$ROOT/target/release/db-fase0" identity --output "$TMP/$node/data/identity.json" >/dev/null
done
"$ROOT/target/release/db-fase0" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT_A" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 &
PID_A=$!
"$ROOT/target/release/db-fase0" serve "$TMP/b/data/package" --bind "127.0.0.1:$PORT_B" --identity "$TMP/b/data/identity.json" >"$TMP/b.log" 2>&1 &
PID_B=$!
for port in "$PORT_A" "$PORT_B"; do
  for _ in $(seq 1 50); do
    curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$port/api/v1/health" >/dev/null 2>&1 && break
    sleep 0.1
  done
done
curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT_A/" > "$TMP/ui.html"
grep -q "Jogo de Super Nintendo" "$TMP/ui.html"
grep -q "categoryFilter" "$TMP/ui.html"
grep -q "Coleção automática" "$TMP/ui.html"
python3 - "http://127.0.0.1:$PORT_A" "http://127.0.0.1:$PORT_B" <<'PY'
import json, sys, urllib.error, urllib.request
base_a, base_b = sys.argv[1], sys.argv[2]

def call(base, method, path, body=None):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def catalog(base):
    code, data = call(base, "GET", "/api/v1/catalog")
    assert code == 200, data
    return data["items"]

items = catalog(base_a)
assert len(items) == 1 and items[0]["category"] == "", items
content_hash = items[0]["content_hash"]

# Categoria fora da lista é recusada.
code, err = call(base_a, "POST", "/local/v1/item-meta", json.dumps({
    "content_hash": content_hash, "description": "", "category": "inventada"}).encode())
assert code == 400, err

# Dono cataloga: selo na loja + coleção automática junta sozinha.
code, saved = call(base_a, "POST", "/local/v1/item-meta", json.dumps({
    "content_hash": content_hash, "description": "jogo de ninja",
    "category": "snes"}).encode())
assert code == 200 and saved["category"] == "snes", saved
items = catalog(base_a)
assert items[0]["category"] == "snes", items
assert items[0]["category_label"] == "Jogo de Super Nintendo", items
code, community = call(base_a, "GET", "/local/v1/community")
assert code == 200, community
auto = [c for c in community["collections"] if c["id"] == "auto:snes"]
assert len(auto) == 1 and auto[0]["title"] == "Super Nintendo", community
assert auto[0]["item_count"] == 1 and auto[0]["items"] == [content_hash], auto

# Coleção manual com filtro de categoria puxa o item sem escolher à mão.
code, saved = call(base_a, "POST", "/local/v1/collections", json.dumps({
    "title": "Meus SNES", "description": "", "items": [],
    "category_filter": "snes"}).encode())
assert code == 200, saved
code, community = call(base_a, "GET", "/local/v1/community")
manual = [c for c in community["collections"] if c["title"] == "Meus SNES"]
assert len(manual) == 1 and manual[0]["item_count"] == 1, community
assert manual[0]["category_filter_label"] == "Jogo de Super Nintendo", manual

# Outro nó importa o registro assinado e vê a categoria; não troca.
code, record = call(base_a, "GET", f"/api/v1/item-meta?content_hash={content_hash}")
assert code == 200 and record["category"] == "snes", record
code, imported = call(base_b, "POST", "/local/v1/item-meta/import",
                      json.dumps({"record": record}).encode())
assert code == 200, imported
items_b = catalog(base_b)
assert items_b[0]["category"] == "snes" and items_b[0]["can_edit_meta"] is False, items_b
code, err = call(base_b, "POST", "/local/v1/item-meta", json.dumps({
    "content_hash": content_hash, "description": "eu troco",
    "category": "ps4"}).encode())
assert code == 400, err
forged = dict(record, category="ps4")
code, err = call(base_b, "POST", "/local/v1/item-meta/import",
                 json.dumps({"record": forged}).encode())
assert code == 400, err
print("CATEGORY_OK")
PY
