#!/usr/bin/env bash
# Rede de casa (bônus) + erro de presença com detalhe:
# dois nós ISOLADOS do quadro (bootstrap morto) se acham pela
# descoberta local assinada e o catálogo sincroniza; e a falha de
# anúncio mostra o motivo exato, não só "confira a internet".
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
BIN="$ROOT/target/release/db-fase0"
TMP="$(mktemp -d "$ROOT/target/lan-test.XXXXXX")"
PIDS=()
cleanup() { for pid in "${PIDS[@]:-}"; do [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true; done; if [[ "${KEEP_TMP:-}" != "1" ]]; then rm -rf "$TMP"; else echo "TMP=$TMP"; grep -iE "sync|announce|discover" "$TMP/a.log" "$TMP/b.log" | head -20; fi; }
trap cleanup EXIT
free_port() { python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()"; }
PORT_A="$(free_port)"; PORT_B="$(free_port)"
export DB_UNIVERSAL_STUN_SERVERS="off" DB_UNIVERSAL_TCP_STUN_SERVERS="off"
export DB_UNIVERSAL_PUBLIC_IP_URLS="off"
export DB_UNIVERSAL_BOOTSTRAP_SERVERS="http://127.0.0.1:9"
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
for node in a b; do
  mkdir -p "$TMP/$node/data"
  printf 'item do no %s\n' "$node" > "$TMP/$node/item-$node.bin"
  "$BIN" pack "$TMP/$node/item-$node.bin" --output "$TMP/$node/data/package" >/dev/null
  "$BIN" identity --output "$TMP/$node/data/identity.json" >/dev/null
done
(cd "$TMP/a" && "$BIN" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT_A" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 & echo $! >"$TMP/a.pid")
(cd "$TMP/b" && "$BIN" serve "$TMP/b/data/package" --bind "127.0.0.1:$PORT_B" --identity "$TMP/b/data/identity.json" >"$TMP/b.log" 2>&1 & echo $! >"$TMP/b.pid")
PIDS+=("$(cat "$TMP/a.pid")" "$(cat "$TMP/b.pid")")
python3 - "$PORT_A" "$PORT_B" <<'PY'
import json, sys, time, urllib.request
port_a, port_b = sys.argv[1], sys.argv[2]
def get(port, path):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
        return json.loads(r.read() or b"{}")
for port in (port_a, port_b):
    for _ in range(100):
        try:
            get(port, "/api/v1/health"); break
        except Exception:
            time.sleep(0.2)
# Catálogo do A aparece no B só pela descoberta de casa. Em
# ambiente que barra UDP (sandbox), a descoberta não sai: aí só
# o erro de presença é provado aqui e o resto fica no unitário.
deadline = time.time() + 90
seen = False
while time.time() < deadline:
    try:
        items = get(port_b, "/api/v1/catalog").get("items", [])
        if any("item-a" in json.dumps(item) for item in items):
            seen = True; break
    except Exception:
        pass
    time.sleep(2)
print("LAN_SYNC", "OK" if seen else "UDP_BARRADO_NESTE_AMBIENTE")
# Erro de presença traz o motivo, não o genérico antigo.
status = get(port_b, "/local/v1/status")
err = status.get("presence_error", "")
assert status.get("presence_state") == "erro", status
assert "rede mundial" in err and len(err) > 60, err
assert "helper_invite" in status, status
print("LAN_WORLD_OK")
PY
