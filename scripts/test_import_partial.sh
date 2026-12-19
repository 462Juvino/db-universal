#!/usr/bin/env bash
# Importar em lote (ROMs + capas casadas pelo nome) e ver dentro da
# pasta / baixar só parte: prévia sem publicar, importação com
# progresso, capa disfarçada e atalho recusados, índice da pasta
# conferido e pedaço do arquivo escolhido com hash/slice certos.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/import-test.XXXXXX")"
PORT="$(python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()")"
cleanup() {
  [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
mkdir -p "$TMP/a/data"
printf 'base\n' > "$TMP/a/base.bin"
"$ROOT/target/release/db-fase0" pack "$TMP/a/base.bin" --output "$TMP/a/data/package" >/dev/null
"$ROOT/target/release/db-fase0" identity --output "$TMP/a/data/identity.json" >/dev/null
mkdir -p "$TMP/ROMs/Super Nintendo/capas" "$TMP/Pack/sub"
printf 'rom ninjas' > "$TMP/ROMs/Super Nintendo/3 Ninjas Kick Back.sfc"
printf 'rom sonic' > "$TMP/ROMs/Sonic.gen"
printf '<script>alert(1)</script>' > "$TMP/ROMs/Sonic.png"
python3 - "$TMP/ROMs/Super Nintendo/capas/3 ninjas kick back.png" <<'PY'
import sys
png = b"\x89PNG\r\n\x1a\n" + (13).to_bytes(4, "big") + b"IHDR" + (1).to_bytes(4, "big") * 2 + bytes([8,2,0,0,0,0,0,0,0]) + b"IEND\xaeB`\x82"
open(sys.argv[1], "wb").write(png)
PY
printf 'segredo' > "$TMP/segredo.txt"
ln -s "$TMP/segredo.txt" "$TMP/ROMs/atalho.sfc" 2>/dev/null || true
printf 'aaaa' > "$TMP/Pack/a.txt"
python3 -c "open('$TMP/Pack/sub/b.txt','wb').write(bytes([7])*3000)"
"$ROOT/target/release/db-fase0" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do
  curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT/" > "$TMP/ui.html"
grep -q "Importar uma pasta inteira" "$TMP/ui.html"
grep -q "Ver arquivos dentro" "$TMP/ui.html"
grep -q "Baixar selecionados" "$TMP/ui.html"
grep -q "Não consegui varrer essa pasta" "$TMP/ui.html"
grep -q "import/preview/status" "$TMP/ui.html"
python3 - "http://127.0.0.1:$PORT" "$TMP" <<'PY'
import hashlib, json, os, sys, time, urllib.error, urllib.request
base, tmp = sys.argv[1], sys.argv[2]

def call(method, path, body=None, raw=False):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json",
                                          "X-DB-Local-Control": "1", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req) as r:
            data = r.read()
            return r.status, data if raw else json.loads(data or b"{}")
    except urllib.error.HTTPError as e:
        data = e.read()
        return e.code, data if raw else json.loads(data or b"{}")

roms = os.path.join(tmp, "ROMs")
def preview_of(path):
    # Prévia roda em segundo plano: POST devolve na hora e o
    # resultado/erro ficam no status (não somem da tela).
    code, started = call("POST", "/local/v1/import/preview", json.dumps({"path": path}).encode())
    assert code == 200 and started["running"], started
    for _ in range(200):
        code, status = call("GET", "/local/v1/import/preview/status")
        if status["finished"]:
            return status
        time.sleep(0.05)
    raise AssertionError("prévia não terminou")

status = preview_of(roms)
assert not status["error"], status
preview = status["result"]
assert preview["items"] == 2, preview
assert preview["covers_matched"] == 1 and preview["covers_invalid"] == 1, preview
assert preview["skipped_symlinks"] >= 1, preview
# Pasta que dá erro: o erro fica guardado no status pra tela mostrar
# dentro da caixa (antes ia pro aviso do topo e sumia no redesenho).
status = preview_of(os.path.join(tmp, "nao-existe"))
assert status["finished"] and "não achei essa pasta" in status["error"], status
# E de novo na pasta boa: resultado volta (erro não trava a caixa).
status = preview_of(roms)
assert status["result"]["items"] == 2, status
# Prévia não publica nada.
code, catalog = call("GET", "/local/v1/catalog")
titles = [i["title"] for i in catalog["items"]]
assert not any("Ninjas" in t for t in titles), titles

code, started = call("POST", "/local/v1/import/run",
                     json.dumps({"path": roms, "mode": "original"}).encode())
assert code == 200 and started["running"], started
for _ in range(200):
    code, status = call("GET", "/local/v1/import/status")
    if status["finished"]:
        break
    time.sleep(0.05)
assert status["published"] == 2 and status["covers_applied"] == 1, status
assert status["total"] == 2 and status["done"] == 2 and status["total_bytes"] > 0 and status["bytes_done"] == status["total_bytes"], status
# Muitos arquivos: importa de verdade em segundo plano, progresso vivo
many = os.path.join(tmp, "Many"); os.makedirs(many)
for i in range(600):
    open(os.path.join(many, f"jogo{i:04d}.sfc"), "wb").write(b"rom" + str(i).encode() * 50)
code, started = call("POST", "/local/v1/import/run", json.dumps({"path": many, "mode": "original"}).encode())
assert code == 200 and started["running"], started
for _ in range(3000):
    code, status = call("GET", "/local/v1/import/status")
    if status["finished"]:
        break
    time.sleep(0.05)
assert status["total"] == 600 and status["done"] == 600 and status["published"] == 600, status
assert status["bytes_done"] == status["total_bytes"] and status["started_at"] > 0, status
code, catalog = call("GET", "/local/v1/catalog")
ninjas = [i for i in catalog["items"] if "Ninjas" in i["title"]]
assert ninjas and ninjas[0]["cover_url"], catalog
assert ninjas[0]["category"] == "snes", ninjas

# Pasta: ver dentro e baixar só o b.txt (pedaço conferido + fatia).
code, added = call("POST", "/local/v1/original/add",
                   json.dumps({"path": os.path.join(tmp, "Pack")}).encode())
assert code == 200, added
content_hash = added["content_hash"]
code, view = call("POST", "/local/v1/folder-index",
                  json.dumps({"content_hash": content_hash}).encode())
assert code == 200 and view["file_count"] == 2, view
entry = [e for e in view["entries"] if e["path"] == "sub/b.txt"][0]
code, manifest = call("GET", f"/api/v1/manifest?content_hash={content_hash}")
start = view["payload_start"] + entry["offset"]
index = start // view["chunk_size"]
code, chunk = call("GET", f"/api/v1/chunks/{index}?content_hash={content_hash}", raw=True)
assert hashlib.sha256(chunk).hexdigest() == manifest["chunk_hashes"][index]
from_ = start - index * view["chunk_size"]
piece = chunk[from_:from_ + entry["size"]]
assert piece == bytes([7]) * 3000
assert hashlib.sha256(piece).hexdigest() == entry["sha256"]
# Filtro por tipo: pasta mista, só jogos entram; vídeo ignorado contado
mixed = os.path.join(tmp, "Mixed"); os.makedirs(os.path.join(mixed, "capas"))
open(os.path.join(mixed, "Jogo.sfc"), "wb").write(b"romjogo")
open(os.path.join(mixed, "Jogo-video.mp4"), "wb").write(b"video")
open(os.path.join(mixed, "musica.mp3"), "wb").write(b"som")
png = b"\x89PNG\r\n\x1a\n" + (13).to_bytes(4, "big") + b"IHDR" + (1).to_bytes(4, "big") * 2 + bytes([8,2,0,0,0,0,0,0,0]) + b"IEND\xaeB`\x82"
open(os.path.join(mixed, "capas", "Jogo.png"), "wb").write(png)
code, started = call("POST", "/local/v1/import/preview", json.dumps({"path": mixed, "kind": "game"}).encode())
assert code == 200, started
for _ in range(200):
    code, status = call("GET", "/local/v1/import/preview/status")
    if status["finished"]: break
    time.sleep(0.05)
prev = status["result"]
assert prev["items"] == 1 and prev["skipped_kind"] == 2 and prev["covers_matched"] == 1, prev
code, started = call("POST", "/local/v1/import/run", json.dumps({"path": mixed, "mode": "original", "kind": "game"}).encode())
assert code == 200, started
for _ in range(400):
    code, status = call("GET", "/local/v1/import/status")
    if status["finished"]: break
    time.sleep(0.05)
assert status["published"] == 1, status
code, catalog = call("GET", "/local/v1/catalog")
titles = [i["title"] for i in catalog["items"]]
assert any("Jogo.sfc" in t for t in titles) and not any("video" in t or "musica" in t for t in titles), titles
# Exclusão em massa do ADM: some da loja, original intacto
hashes = [i["content_hash"] for i in catalog["items"] if "Jogo.sfc" in i["title"] or "Ninjas" in i["title"]]
# Este nó de teste não é o fundador oficial: exclusão em massa é
# recusada (só ADM). O caminho do ADM é provado no teste Rust de
# convergência (delete_items_bulk + boletim).
code, res = call("POST", "/local/v1/item/delete-bulk", json.dumps({"hashes": hashes}).encode())
assert code == 400 and "só ADM" in res["error"], res
assert os.path.exists(os.path.join(mixed, "Jogo.sfc"))
print("IMPORT_PARTIAL_OK")
PY
