#!/usr/bin/env bash
# Modo original ("usar o arquivo onde ele está"): sem cópia no DB,
# outro nó baixa servido direto do original com hash conferido,
# mover deixa indisponível, apontar de novo volta, duplicar depois.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/original-test.XXXXXX")"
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
  printf 'base\n' > "$TMP/$node/base.bin"
  "$ROOT/target/release/db-fase0" pack "$TMP/$node/base.bin" --output "$TMP/$node/data/package" >/dev/null
  "$ROOT/target/release/db-fase0" identity --output "$TMP/$node/data/identity.json" >/dev/null
done
mkdir -p "$TMP/meus jogos"
python3 -c "
import sys
data=bytes((i%251) for i in range(1024*1024+777))
open(sys.argv[1],'wb').write(data)
" "$TMP/meus jogos/jogo.sfc"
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
grep -q "Usar o arquivo onde ele está" "$TMP/ui.html"
grep -q "Duplicar pro DB" "$TMP/ui.html"
grep -q "Apontar de novo" "$TMP/ui.html"
python3 - "http://127.0.0.1:$PORT_A" "http://127.0.0.1:$PORT_B" "$TMP" <<'PY'
import hashlib, json, os, sys, urllib.error, urllib.request
base_a, base_b, tmp = sys.argv[1], sys.argv[2], sys.argv[3]
original = os.path.join(tmp, "meus jogos", "jogo.sfc")
content = open(original, "rb").read()
expected_hash = hashlib.sha256(content).hexdigest()

def call(base, method, path, body=None, raw=False):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req) as r:
            data = r.read()
            return r.status, data if raw else json.loads(data or b"{}")
    except urllib.error.HTTPError as e:
        data = e.read()
        return e.code, data if raw else json.loads(data or b"{}")

# A adiciona no modo original: sem cópia.
code, added = call(base_a, "POST", "/local/v1/original/add",
                   json.dumps({"path": original}).encode())
assert code == 200 and added["original_mode"] is True, added
content_hash = added["content_hash"]
assert content_hash == expected_hash, added
library = os.path.join(tmp, "a", "data", "library", content_hash)
assert not os.path.exists(os.path.join(library, "chunks", "00000000.chunk")), "copiou!"
assert os.path.exists(os.path.join(library, "original.json"))

# Catálogo e status mostram original + espaço economizado.
code, catalog = call(base_a, "GET", "/api/v1/catalog")
item = [x for x in catalog["items"] if x["content_hash"] == content_hash][0]
assert item["original_mode"] and item["original_available"], item
assert item["original_saved_bytes"] == len(content), item
code, status = call(base_a, "GET", "/local/v1/status")
assert status["original_items"] == 1, status
assert status["original_saved_bytes"] == len(content), status
assert status["original_unavailable"] == 0, status

# B baixa os pedaços servidos direto do original de A, hash confere.
joined = b""
for index in range(2):
    code, data = call(base_a, "GET",
                      f"/api/v1/chunks/{index}?content_hash={content_hash}", raw=True)
    assert code == 200, (index, data[:200])
    joined += data
assert joined == content
assert hashlib.sha256(joined).hexdigest() == expected_hash

# Moveu o original: indisponível localmente, com aviso no catálogo.
moved = os.path.join(tmp, "meus jogos", "jogo-movido.sfc")
os.rename(original, moved)
code, catalog = call(base_a, "GET", "/api/v1/catalog")
item = [x for x in catalog["items"] if x["content_hash"] == content_hash][0]
assert item["original_mode"] and not item["original_available"], item
assert item["available_chunks"] == 0, item
code, status = call(base_a, "GET", "/local/v1/status")
assert status["original_unavailable"] == 1, status

# Apontar de novo volta; duplicar depois aposenta o modo original.
code, r = call(base_a, "POST", "/local/v1/original/repoint",
               json.dumps({"content_hash": content_hash, "path": moved}).encode())
assert code == 200 and r["original_available"] is True, r
code, r = call(base_a, "POST", "/local/v1/original/duplicate",
               json.dumps({"content_hash": content_hash}).encode())
assert code == 200 and r["original_mode"] is False, r
assert os.path.exists(os.path.join(library, "chunks", "00000000.chunk"))
assert not os.path.exists(os.path.join(library, "original.json"))
os.remove(moved)
code, data = call(base_a, "GET",
                  f"/api/v1/chunks/1?content_hash={content_hash}", raw=True)
assert code == 200 and data == content[1024*1024:], data[:100]
print("ORIGINAL_OK")
PY
