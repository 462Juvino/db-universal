#!/usr/bin/env bash
# Capa de loja: publicar com capa, outro nó importar conferindo hash,
# disfarçado/adulterado recusado, editar, despublicar tira a capa.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/cover-test.XXXXXX")"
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
  printf 'conteudo do jogo de teste\n' > "$TMP/$node/jogo.zip"
  "$ROOT/target/release/db-fase0" pack "$TMP/$node/jogo.zip" --output "$TMP/$node/data/package" >/dev/null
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
grep -q "Capa e descrição" "$TMP/ui.html"
grep -q "Content-Security-Policy" "$TMP/ui.html"
grep -q "Editar capa e descrição" "$TMP/ui.html"
# API pública continua somente leitura
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT_A/api/v1/cover")"
[[ "$CODE" == "405" ]]
python3 - "http://127.0.0.1:$PORT_A" "http://127.0.0.1:$PORT_B" "$TMP" <<'PY'
import base64, hashlib, json, pathlib, sys, urllib.error, urllib.request
base_a, base_b, root = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=")
JPEG = bytes([0xFF, 0xD8, 0xFF, 0xE0, 0, 16]) + b"JFIF\x00" + bytes([0xFF, 0xD9])

def call(base, method, path, body=None, raw=False):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req) as r:
            data = r.read()
            return r.status, dict(r.headers), data if raw else json.loads(data or b"{}")
    except urllib.error.HTTPError as e:
        data = e.read()
        return e.code, dict(e.headers), data if raw else json.loads(data or b"{}")

def catalog(base):
    code, _, data = call(base, "GET", "/api/v1/catalog")
    assert code == 200, data
    return data["items"]

# Sem capa: visual atual (sem cover_url), um item só.
items = catalog(base_a)
assert len(items) == 1 and items[0]["cover_url"] is None and items[0]["description"] == ""
content_hash = items[0]["content_hash"]

# Arquivo disfarçado de imagem é recusado.
code, _, err = call(base_a, "POST", "/local/v1/item-meta", json.dumps({
    "content_hash": content_hash, "description": "x",
    "cover_base64": base64.b64encode(b"<script>alert(1)</script>").decode()}).encode())
assert code == 400, err

# Publicar capa + descrição.
code, _, saved = call(base_a, "POST", "/local/v1/item-meta", json.dumps({
    "content_hash": content_hash, "description": "Jogo de corrida com amigos",
    "cover_base64": base64.b64encode(PNG).decode()}).encode())
assert code == 200 and saved["revision"] == 1, saved
assert saved["cover_hash"] == hashlib.sha256(PNG).hexdigest()
items = catalog(base_a)
assert len(items) == 1, items  # capa não vira item da vitrine
assert items[0]["description"] == "Jogo de corrida com amigos"
# API pública não expõe flag de edição (auditoria v0.5.9); a tela usa o catálogo local.
assert items[0]["cover_url"] and items[0]["can_edit_meta"] is False
code, headers, cover = call(base_a, "GET", items[0]["cover_url"], raw=True)
assert code == 200 and cover == PNG
assert headers.get("Content-Type") == "image/png", headers
assert headers.get("X-Content-Type-Options") == "nosniff"
assert "sandbox" in headers.get("Content-Security-Policy", "")

# Editar capa/descrição: nova versão assinada.
code, _, saved = call(base_a, "POST", "/local/v1/item-meta", json.dumps({
    "content_hash": content_hash, "description": "Descrição nova",
    "cover_base64": base64.b64encode(JPEG).decode()}).encode())
assert code == 200 and saved["revision"] == 2, saved
code, _, record = call(base_a, "GET", f"/api/v1/item-meta?content_hash={content_hash}")
assert code == 200 and record["revision"] == 2 and record["version"] == "db-item-meta/1"

# Outro nó importa registro + capa conferidos por hash e passa a exibir.
code, _, imported = call(base_b, "POST", "/local/v1/item-meta/import", json.dumps({
    "record": record, "cover_base64": base64.b64encode(JPEG).decode()}).encode())
assert code == 200, imported
items_b = catalog(base_b)
assert len(items_b) == 1 and items_b[0]["description"] == "Descrição nova"
assert items_b[0]["cover_url"] and items_b[0]["can_edit_meta"] is False
code, headers, cover = call(base_b, "GET", items_b[0]["cover_url"], raw=True)
assert code == 200 and cover == JPEG and headers.get("Content-Type") == "image/jpeg"
# Quem não publicou não edita; registro adulterado não importa.
code, _, err = call(base_b, "POST", "/local/v1/item-meta", json.dumps({
    "content_hash": content_hash, "description": "eu troco",
    "cover_base64": base64.b64encode(PNG).decode()}).encode())
assert code == 400, err
forged = dict(record, description="adulterado")
code, _, err = call(base_b, "POST", "/local/v1/item-meta/import", json.dumps({
    "record": forged, "cover_base64": base64.b64encode(JPEG).decode()}).encode())
assert code == 400, err

# Capa adulterada no disco do nó B não é servida.
cover_chunk = (root / "b" / "data" / "library" / record["cover_hash"]
               / "chunks" / "00000000.chunk")
cover_chunk.write_bytes(b"adulterado")
code, _, _ = call(base_b, "GET", items_b[0]["cover_url"], raw=True)
assert code == 404

# Despublicar (tombstone do fundador) tira item e capa da vitrine.
code, _, proposal = call(base_a, "POST", "/local/v1/admin/propose", json.dumps({
    "kind": "tombstone", "title": "Despublicar jogo.zip", "details": "teste",
    "content_hash": content_hash, "reason": "denúncia confirmada", "days": 7}).encode())
assert code == 200 and proposal["status"] == "applied", proposal
assert catalog(base_a) == []
code, _, _ = call(base_a, "GET", f"/api/v1/cover?content_hash={content_hash}", raw=True)
assert code == 404
code, _, _ = call(base_a, "GET", f"/api/v1/item-meta?content_hash={content_hash}", raw=True)
assert code == 404
print("COVER_OK")
PY
