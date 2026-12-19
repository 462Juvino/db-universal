#!/usr/bin/env bash
# Sincronização automática entre 3 nós via HTTP: governança adotada no
# primeiro contato, item+capa aparecendo na loja do outro, download de
# item da rede com recibo de crédito, voto em outro PC aplicando,
# banimento e despublicação propagando, API pública somente leitura.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/sync-test.XXXXXX")"
PORTS="$(python3 - <<'PY'
import socket
ports=[]
for _ in range(3):
    s=socket.socket(); s.bind(('127.0.0.1', 0)); ports.append(s.getsockname()[1]); s.close()
print(*ports)
PY
)"
read -r PORT_A PORT_B PORT_C <<<"$PORTS"
cleanup() {
  for pid in "${PID_A:-}" "${PID_B:-}" "${PID_C:-}"; do
    [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
  done
  rm -rf "$TMP"
}
trap cleanup EXIT
for node in a b c; do
  mkdir -p "$TMP/$node/data"
  printf 'conteudo de %s\n' "$node" > "$TMP/$node/arquivo-$node.zip"
  "$ROOT/target/release/db-fase0" pack "$TMP/$node/arquivo-$node.zip" --output "$TMP/$node/data/package" >/dev/null
  "$ROOT/target/release/db-fase0" identity --output "$TMP/$node/data/identity.json" >/dev/null
done
"$ROOT/target/release/db-fase0" identity --output "$TMP/offender.json" >/dev/null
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
"$ROOT/target/release/db-fase0" serve "$TMP/c/data/package" --bind "127.0.0.1:$PORT_C" --identity "$TMP/c/data/identity.json" >"$TMP/c.log" 2>&1 &
PID_C=$!
wait_port "$PORT_A"; wait_port "$PORT_B"; wait_port "$PORT_C"
curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT_A/" > "$TMP/ui.html"
grep -q "syncValue" "$TMP/ui.html"
grep -q "Rede sincronizada" "$TMP/ui.html"
grep -q "Banir um usuário da rede" "$TMP/ui.html"
# API pública continua somente leitura.
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT_A/api/v1/sync")"
[[ "$CODE" == "405" ]]
python3 - "http://127.0.0.1:$PORT_A" "http://127.0.0.1:$PORT_B" "http://127.0.0.1:$PORT_C" \
  "127.0.0.1:$PORT_A" "127.0.0.1:$PORT_B" "$TMP" <<'PY'
import base64, hashlib, json, pathlib, sys, urllib.error, urllib.request
base_a, base_b, base_c, peer_a, peer_b, root = sys.argv[1:6] + [pathlib.Path(sys.argv[6])]
PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=")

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

def post(base, path, payload):
    return call(base, "POST", path, json.dumps(payload).encode())

def catalog(base):
    code, data = call(base, "GET", "/api/v1/catalog")
    assert code == 200, data
    return data["items"]

def admin(base):
    code, data = call(base, "GET", "/local/v1/admin")
    assert code == 200, data
    return data

def sync(base, peer):
    code, data = post(base, "/local/v1/sync", {"peer": peer})
    assert code == 200, data
    return data

def pubkey(node):
    return json.loads((root / node / "data" / "identity.json").read_text())["public_key"]

offender_key = json.loads((root / "offender.json").read_text())["public_key"]
offender_node = hashlib.sha256(bytes.fromhex(offender_key)).hexdigest()

# Master monta o conselho (B e C) e ativa; publica capa no item dele.
assert admin(base_a)["master_is_me"] is True
for member_id, node in [("bia", "b"), ("caio", "c")]:
    code, data = post(base_a, "/local/v1/admin/propose", {
        "kind": "add_adm", "title": f"Adicionar {member_id}",
        "member_id": member_id, "member_key": pubkey(node)})
    assert code == 200 and data["status"] == "applied", data
code, data = post(base_a, "/local/v1/admin/activate", {"threshold": 2})
assert code == 200 and data["mode"] == "council", data
item_a = catalog(base_a)[0]
hash_a = item_a["content_hash"]
code, data = post(base_a, "/local/v1/item-meta", {
    "content_hash": hash_a, "description": "Jogo sincronizado com capa",
    "cover_base64": base64.b64encode(PNG).decode()})
assert code == 200, data

# B sincroniza do master: adota governança e vê o item com capa na loja.
report = sync(base_b, peer_a)["report"]
assert report["governance"] >= 1 and report["catalog"] >= 1 and report["metas"] >= 1, report
assert admin(base_b)["my_role"] == "adm"
remote = [i for i in catalog(base_b) if i["content_hash"] == hash_a]
assert len(remote) == 1 and remote[0]["remote"] is True, remote
assert remote[0]["description"] == "Jogo sincronizado com capa"
code, cover = call(base_b, "GET", remote[0]["cover_url"], raw=True)
assert code == 200 and cover == PNG

# B baixa o item da rede pelo próprio nó (proxy conferido por hash) e
# assina o recibo; A sincroniza de B e o crédito entra com origem.
code, manifest = call(base_b, "GET", f"/api/v1/manifest?content_hash={hash_a}")
assert code == 200 and manifest["content_hash"] == hash_a, manifest
data = b""
for index in range(manifest["chunks"]):
    code, chunk = call(base_b, "GET", f"/api/v1/chunks/{index}?content_hash={hash_a}", raw=True)
    assert code == 200
    assert hashlib.sha256(chunk).hexdigest() == manifest["chunk_hashes"][index]
    data += chunk
assert data == b"conteudo de a\n", data
code, credits = call(base_a, "GET", "/local/v1/credits")
assert credits["balance"] == 0, credits
sync(base_a, peer_b)
code, credits = call(base_a, "GET", "/local/v1/credits")
assert credits["balance"] >= 1, credits
assert any(e.get("origin") for e in credits["entries"]), credits

# Banimento: proposta no master, voto no PC do B, aplica e propaga.
code, proposal = post(base_a, "/local/v1/admin/propose", {
    "kind": "ban_user", "title": "Banir abusador", "member_key": offender_key,
    "reason": "spam confirmado"})
assert code == 200 and proposal["status"] == "open", proposal
sync(base_b, peer_a)
code, voted = post(base_b, "/local/v1/admin/vote",
                   {"proposal_id": proposal["proposal_id"], "approve": True})
assert code == 200 and voted["status"] == "applied", voted
assert offender_node in admin(base_b)["banned_node_ids"]
sync(base_a, peer_b)
assert offender_node in admin(base_a)["banned_node_ids"]

# C entra depois e pega governança, banimento e catálogo atuais.
sync(base_c, peer_a)
assert admin(base_c)["my_role"] == "adm"
assert offender_node in admin(base_c)["banned_node_ids"]
assert any(i["content_hash"] == hash_a for i in catalog(base_c))

# Despublicar por votação some da loja de todos.
code, proposal = post(base_a, "/local/v1/admin/propose", {
    "kind": "tombstone", "title": "Despublicar arquivo-a",
    "content_hash": hash_a, "reason": "denúncia confirmada"})
assert code == 200, proposal
sync(base_b, peer_a)
code, voted = post(base_b, "/local/v1/admin/vote",
                   {"proposal_id": proposal["proposal_id"], "approve": True})
assert code == 200 and voted["status"] == "applied", voted
assert not any(i["content_hash"] == hash_a for i in catalog(base_b))
sync(base_c, peer_b)
assert not any(i["content_hash"] == hash_a for i in catalog(base_c))

# Indicador de sincronização no status local.
code, status = call(base_c, "GET", "/local/v1/status")
assert status["sync_state"] == "sincronizado" and status["last_sync_at"], status
print("SYNC_OK")
PY