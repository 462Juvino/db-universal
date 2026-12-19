#!/usr/bin/env bash
# Perfil público via HTTP: foto assinada, nível/XP e conquistas só de
# prova assinada, perfil sincronizando pro outro computador, foto
# disfarçada recusada e API pública seguindo somente leitura (405).
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/profile-test.XXXXXX")"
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
grep -q "Meu perfil e conquistas" "$TMP/ui.html"
grep -q "Trocar foto do perfil" "$TMP/ui.html"
grep -q "zerar tudo é bem difícil" "$TMP/ui.html"
grep -q "Próxima página" "$TMP/ui.html"
grep -q "achPrev" "$TMP/ui.html"
grep -q "ACH_PAGE_SIZE=48" "$TMP/ui.html"
CODE="$(curl -H "X-DB-Local-Token: test-token-local" -sS -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$PORT_A/api/v1/profile")"
[[ "$CODE" == "405" ]]
python3 - "http://127.0.0.1:$PORT_A" "http://127.0.0.1:$PORT_B" \
  "127.0.0.1:$PORT_A" <<'PY'
import base64, json, sys, urllib.error, urllib.request
base_a, base_b, peer_a = sys.argv[1:4]

def call(base, method, path, body=None):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req) as r:
            raw = r.read()
            try:
                return r.status, json.loads(raw or b"{}")
            except Exception:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"{}")
        except Exception:
            return e.code, raw

def post(base, path, payload):
    return call(base, "POST", path, json.dumps(payload).encode())

jpeg = bytes([0xFF, 0xD8, 0xFF, 0xE0, 0, 16]) + b"JFIF\x00" + bytes([0xFF, 0xD9])

# Foto disfarçada é recusada; foto de verdade entra assinada.
code, view = post(base_a, "/local/v1/profile",
                  {"nick": "rafael",
                   "avatar_base64": base64.b64encode(b"<script>alert(1)</script>").decode()})
assert code == 400, view
code, view = post(base_a, "/local/v1/profile",
                  {"nick": "rafael",
                   "avatar_base64": base64.b64encode(jpeg).decode()})
assert code == 200, view
assert view["nick"] == "rafael" and view["avatar_url"], view
assert view["achievements_total"] >= 1000, view["achievements_total"]
# Item local publicado aparece no perfil sem sincronizar com ninguém.
titles = [i["title"] for i in view["published_items"]]
assert "arquivo-a.zip" in titles, view["published_items"]
assert view["stats"]["published_items"] >= 1, view["stats"]
assert view["level"] >= 1 and "xp" in view, view
key_a = view["public_key"]

# Avatar servido conferido; perfil sem endereço/IP exposto.
code, raw = call(base_a, "GET", f"/local/v1/avatar?public_key={key_a}")
assert code == 200 and raw == jpeg, (code, raw)
assert "127.0.0.1" not in json.dumps(view), view

# Perfil sincroniza pro outro computador (nick + foto + conquistas).
code, data = post(base_b, "/local/v1/sync", {"peer": peer_a})
assert code == 200, data
assert data["report"]["profiles"] >= 1, data
code, view_b = call(base_b, "GET", f"/local/v1/profile?public_key={key_a}")
assert code == 200 and view_b["nick"] == "rafael", view_b
assert view_b["achievements_total"] == view["achievements_total"], view_b
code, raw = call(base_b, "GET", f"/local/v1/avatar?public_key={key_a}")
assert code == 200 and raw == jpeg, (code, raw)
print("PROFILE_OK")
PY
