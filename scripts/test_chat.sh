#!/usr/bin/env bash
# Chat: geral assinado viajando entre dois nós (gossip), aviso oficial
# fixado, sala de ADMs cifrada (comum não lê), moderação propagando
# (apagar + silenciar), API pública somente leitura.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/chat-test.XXXXXX")"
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
wait_port() {
  for _ in $(seq 1 50); do
    curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$1/api/v1/health" >/dev/null 2>&1 && return 0
    sleep 0.1
  done
  return 1
}
# Nó A é o master fundador; a governança dele é copiada pro nó B antes de
# subir (propagação automática de governança ainda é o próximo passo —
# aqui simulamos os dois nós conhecendo o mesmo conselho).
"$ROOT/target/release/db-fase0" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT_A" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 &
PID_A=$!
wait_port "$PORT_A"
curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT_A/local/v1/admin" >/dev/null
kill "$PID_A"; wait "$PID_A" 2>/dev/null || true
cp "$TMP/a/data/admin-governance.json" "$TMP/b/data/admin-governance.json"
"$ROOT/target/release/db-fase0" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT_A" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 &
PID_A=$!
"$ROOT/target/release/db-fase0" serve "$TMP/b/data/package" --bind "127.0.0.1:$PORT_B" --identity "$TMP/b/data/identity.json" >"$TMP/b.log" 2>&1 &
PID_B=$!
wait_port "$PORT_A"; wait_port "$PORT_B"
curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT_A/" > "$TMP/ui.html"
grep -q "<h2>Chat</h2>" "$TMP/ui.html"
grep -q "data-nav=\"chat\"" "$TMP/ui.html"
grep -q "chatTabAdms" "$TMP/ui.html"
grep -q "Histórico de moderação" "$TMP/ui.html"
# Sem campo editável de nick no chat: identidade fixa do perfil.
grep -q "Você fala como" "$TMP/ui.html"
! grep -q 'id="chatNick"' "$TMP/ui.html"
# API pública continua somente leitura; sala de ADMs sem assinatura = 403.
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT_A/api/v1/chat")"
[[ "$CODE" == "405" ]]
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT_A/api/v1/chat-adms")"
[[ "$CODE" == "403" ]]
python3 - "http://127.0.0.1:$PORT_A" "http://127.0.0.1:$PORT_B" "127.0.0.1:$PORT_A" "127.0.0.1:$PORT_B" <<'PY'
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

def post(base, payload):
    return call(base, "POST", "/local/v1/chat", json.dumps(payload).encode())

def view(base):
    code, data = call(base, "GET", "/local/v1/chat")
    assert code == 200, data
    return data

def sync(base, peer):
    code, data = call(base, "POST", "/local/v1/chat/sync", json.dumps({"peer": peer}).encode())
    assert code == 200, data
    return data

# B é usuário comum na governança de A; A é o master.
assert view(base_a)["i_am_master"] is True
assert view(base_b)["i_am_adm"] is False

# Nick se define uma vez no perfil. B posta tentando mandar outro nick
# no envio (fingir ser o rafael): o campo é ignorado, sai o do perfil.
code, prof = call(base_b, "POST", "/local/v1/profile", json.dumps({"nick": "bia"}).encode())
assert code == 200, prof
code, sent = post(base_b, {"room": "geral", "nick": "rafael", "text": "oi pessoal!"})
assert code == 200, sent
assert view(base_b)["nick"] == "bia"
sync(base_a, peer_b)
geral_a = view(base_a)["geral"]
assert [m["text"] for m in geral_a] == ["oi pessoal!"] and geral_a[0]["nick"] == "bia", geral_a

# Aviso oficial só do master, fixado pros dois depois do gossip.
code, err = post(base_b, {"room": "geral", "kind": "notice", "text": "aviso falso"})
assert code == 400, err
code, prof = call(base_a, "POST", "/local/v1/profile", json.dumps({"nick": "rafael"}).encode())
assert code == 200, prof
code, _ = post(base_a, {"room": "geral", "kind": "notice", "text": "versão nova no ar!"})
assert code == 200
sync(base_b, peer_a)
assert view(base_b)["notice"]["text"] == "versão nova no ar!"

# Sala de ADMs cifrada: B não posta, não vê e o pacote público não leva.
code, err = post(base_b, {"room": "adms", "text": "posso entrar?"})
assert code == 400, err
code, _ = post(base_a, {"room": "adms", "text": "segredo do conselho"})
assert code == 200
assert view(base_a)["adms"][0]["text"] == "segredo do conselho"
sync(base_b, peer_a)
assert view(base_b)["adms"] == []
code, bundle = call(base_a, "GET", "/api/v1/chat")
assert code == 200 and all(m["room"] == "geral" for m in bundle["messages"]), bundle
assert "segredo" not in json.dumps(bundle)

# Moderação propaga: A apaga a mensagem de B e silencia B por 1h.
message_id = geral_a[0]["id"]
author_key = geral_a[0]["public_key"]
code, _ = call(base_a, "POST", "/local/v1/chat/moderate", json.dumps({
    "action": "remove_message", "room": "geral", "message_id": message_id,
    "reason": "teste de moderação"}).encode())
assert code == 200
code, _ = call(base_a, "POST", "/local/v1/chat/moderate", json.dumps({
    "action": "mute", "room": "geral", "target_public_key": author_key,
    "reason": "acalma", "duration_secs": 3600}).encode())
assert code == 200
sync(base_b, peer_a)
view_b = view(base_b)
removed = [m for m in view_b["geral"] if m["id"] == message_id]
assert removed and removed[0]["removed"] is True, view_b["geral"]
assert removed[0]["text"] == "mensagem removida pela moderação"
assert view_b["my_block"], view_b
# Silenciado não posta, mas o catálogo/download segue normal.
code, err = post(base_b, {"room": "geral", "text": "ainda falo"})
assert code == 400, err
code, catalog = call(base_b, "GET", "/api/v1/catalog")
assert code == 200 and len(catalog["items"]) == 1, catalog
# Histórico de moderação visível pro ADM.
assert len(view(base_a)["moderation"]) == 2
print("chat http ok")
PY
echo "CHAT_OK"
