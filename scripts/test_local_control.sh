#!/usr/bin/env bash
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/local-control-test.XXXXXX")"
PORT="$(python3 - <<'PY'
import socket
s=socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()
PY
)"
cleanup() { [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT
mkdir -p "$TMP/data"
printf 'arquivo inicial do teste local\n' > "$TMP/inicial.txt"
"$ROOT/target/release/db-fase0" pack "$TMP/inicial.txt" --output "$TMP/data/package" >/dev/null
"$ROOT/target/release/db-fase0" identity --output "$TMP/data/identity.json" >/dev/null
"$ROOT/target/release/db-fase0" serve "$TMP/data/package" --bind "127.0.0.1:$PORT" --identity "$TMP/data/identity.json" >"$TMP/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do
  curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1 && break
  sleep 0.1
done
BASE="http://127.0.0.1:$PORT"
# Tela embutida servida pelo núcleo
curl -H "X-DB-Local-Token: test-token-local" -fsS "$BASE/" > "$TMP/ui.html"
grep -q "Meu PC" "$TMP/ui.html"
grep -q "Mini tutorial\|Bem-vindo ao DB Universal" "$TMP/ui.html"
# Status local: RAM/disco/pausa
curl -H "X-DB-Local-Token: test-token-local" -fsS "$BASE/local/v1/status" > "$TMP/status.json"
# Site externo não controla o nó (Origin estranha)
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST -H 'Origin: https://evil.example' "$BASE/local/v1/pause")"
[[ "$CODE" == "403" ]]
# Pausar bloqueia o download de pedaços; continuar libera
curl -H "X-DB-Local-Token: test-token-local" -fsS -X POST "$BASE/local/v1/pause" > "$TMP/paused.json"
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' "$BASE/api/v1/chunks/0")"
[[ "$CODE" == "503" ]]
curl -H "X-DB-Local-Token: test-token-local" -fsS -X POST "$BASE/local/v1/resume" >/dev/null
curl -H "X-DB-Local-Token: test-token-local" -fsS "$BASE/api/v1/chunks/0" > "$TMP/chunk0.bin"
grep -q "arquivo inicial" "$TMP/chunk0.bin"
# Limite de disco persiste em data/local-settings.json
curl -H "X-DB-Local-Token: test-token-local" -fsS -X POST -H 'Content-Type: application/json' -d '{"disk_limit_bytes":10737418240}' "$BASE/local/v1/settings" >/dev/null
grep -q '10737418240' "$TMP/data/local-settings.json"
# Upload pela tela entra no catálogo e baixa pelo hash
printf 'conteudo enviado pela tela\n' > "$TMP/enviado.txt"
curl -H "X-DB-Local-Token: test-token-local" -fsS -X POST --data-binary @"$TMP/enviado.txt" "$BASE/local/v1/upload?name=meu%20arquivo.txt" > "$TMP/upload.json"
curl -H "X-DB-Local-Token: test-token-local" -fsS "$BASE/api/v1/catalog" > "$TMP/catalog.json"
HASH="$(python3 -c "import json;print(json.load(open('$TMP/upload.json'))['content_hash'])")"
curl -H "X-DB-Local-Token: test-token-local" -fsS "$BASE/api/v1/chunks/0?content_hash=$HASH" > "$TMP/uploaded-chunk.bin"
grep -q "conteudo enviado" "$TMP/uploaded-chunk.bin"
# API pública continua somente leitura
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST "$BASE/api/v1/metadata")"
[[ "$CODE" == "405" ]]
python3 - "$TMP" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
status = json.loads((root / 'status.json').read_text())
assert status['paused'] is False
assert status['disk_used_bytes'] > 0
assert status['shared_files'] == 1
paused = json.loads((root / 'paused.json').read_text())
assert paused['paused'] is True
catalog = json.loads((root / 'catalog.json').read_text())
titles = sorted(item['title'] for item in catalog['items'])
assert titles == ['inicial.txt', 'meu arquivo.txt'], titles
upload = json.loads((root / 'upload.json').read_text())
assert upload['ok'] is True and upload['title'] == 'meu arquivo.txt'
PY
# Notas, downloads e upload em partes (arquivo maior que o antigo teto)
python3 - "$BASE" "$TMP" "$PORT" <<'PYEOF'
import hashlib, http.client, json, pathlib, socket, subprocess, sys, urllib.request
base, root, port = sys.argv[1], pathlib.Path(sys.argv[2]), int(sys.argv[3])
def call(method, path, body=None, headers=None):
    req = urllib.request.Request(base + path, data=body, method=method, headers={**(headers or {}), "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")
def catalog():
    with urllib.request.urlopen(base + "/api/v1/catalog") as r:
        return {i["title"]: i for i in json.loads(r.read())["items"]}

items = catalog()
small = items["meu arquivo.txt"]
# Avaliar, mudar a nota: média troca, contagem continua 1
code, _ = call("POST", "/local/v1/rate", json.dumps({"content_hash": small["content_hash"], "stars": 5}).encode(), {"Content-Type": "application/json"})
assert code == 200, code
code, _ = call("POST", "/local/v1/rate", json.dumps({"content_hash": small["content_hash"], "stars": 4}).encode(), {"Content-Type": "application/json"})
assert code == 200
item = catalog()["meu arquivo.txt"]
assert item["rating_average"] == 4.0 and item["rating_count"] == 1 and item["my_rating"] is None, item  # API pública não vaza estado local
code, _ = call("POST", "/local/v1/rate", json.dumps({"content_hash": small["content_hash"], "stars": 9}).encode(), {"Content-Type": "application/json"})
assert code == 400
# Download concluído nesta tela conta 1 (local)
code, _ = call("POST", "/local/v1/download-complete", json.dumps({"content_hash": small["content_hash"]}).encode(), {"Content-Type": "application/json"})
assert code == 200
item = catalog()["meu arquivo.txt"]
assert item["downloads_local"] == 0 and item["original_path"] == "", item  # API pública sem caminho local
# (Downloads servidos a peers são cobertos pelo teste unitário
# download_counts_local_and_fully_served_only: aqui só há loopback.)
# Arquivo de 600 MiB (acima do antigo teto de 512 MB), gerado em fluxo
big = root / "grande.bin"
size = 600 * 1024 * 1024
h = hashlib.sha256()
block = bytes(range(256)) * 4096  # 1 MiB
with open(big, "wb") as f:
    for i in range(600):
        chunk = bytes([i % 256]) + block[1:]
        f.write(chunk); h.update(chunk)
expected_hash = h.hexdigest()

# Cancelamento limpa o staging
code, begin = call("POST", "/local/v1/upload/begin", json.dumps({"name": "cancelado.bin", "size": size}).encode(), {"Content-Type": "application/json"})
assert code == 200, begin
part = begin["part_size"]
with open(big, "rb") as f:
    data = f.read(part)
code, r = call("POST", f"/local/v1/upload/part?upload_id={begin['upload_id']}&offset=0", data)
assert code == 200 and r["received"] == part, r
code, _ = call("POST", f"/local/v1/upload/cancel?upload_id={begin['upload_id']}")
assert code == 200
inbox = root / "data" / "inbox"
assert not any(inbox.iterdir()), list(inbox.iterdir())

# Envio completo em partes, com queda no meio de uma parte e retomada
code, begin = call("POST", "/local/v1/upload/begin", json.dumps({"name": "grande.bin", "size": size}).encode(), {"Content-Type": "application/json"})
assert code == 200 and begin["disk_free_bytes"], begin
uid, part = begin["upload_id"], begin["part_size"]
offset = 0
dropped = False
with open(big, "rb") as f:
    while offset < size:
        f.seek(offset)
        data = f.read(min(part, size - offset))
        if not dropped and offset >= part * 3:
            # Cai no meio da parte: nada dessa parte pode ser aplicado
            sock = socket.create_connection(("127.0.0.1", port))
            head = (f"POST /local/v1/upload/part?upload_id={uid}&offset={offset} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{port}\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n").encode()
            sock.sendall(head + data[:1000]); sock.close()
            dropped = True
            code, st = call("GET", f"/local/v1/upload/status?upload_id={uid}")
            assert code == 200 and st["received"] == offset, st
            continue
        code, r = call("POST", f"/local/v1/upload/part?upload_id={uid}&offset={offset}", data)
        assert code == 200 and r["ok"], (code, r)
        offset = r["received"]
assert dropped
code, done = call("POST", f"/local/v1/upload/finish?upload_id={uid}")
assert code == 200 and done["ok"] and done["size"] == size, done
assert done["content_hash"] == expected_hash, (done["content_hash"], expected_hash)
item = catalog()["grande.bin"]
assert item["size"] == size and item["chunks"] == 600, item
# Baixa de volta pedaço a pedaço conferindo o hash final, sem juntar na RAM
h2 = hashlib.sha256()
for i in range(item["chunks"]):
    with urllib.request.urlopen(base + f"/api/v1/chunks/{i}?content_hash={done['content_hash']}") as r:
        h2.update(r.read())
assert h2.hexdigest() == expected_hash
# Memória do servidor continua baixa mesmo com arquivo de 600 MiB
code, status = call("GET", "/local/v1/status")
assert status["disk_free_bytes"] > 0
if status["process_ram_bytes"] is not None:
    assert status["process_ram_bytes"] < 256 * 1024 * 1024, status["process_ram_bytes"]
print("BIG_UPLOAD_RATING_DOWNLOADS=OK")
PYEOF
printf 'LOCAL_CONTROL_REGRESSION=OK\n'
