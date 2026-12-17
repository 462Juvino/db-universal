#!/usr/bin/env bash
# Arquivo >64 MiB de ponta a ponta entre processos via P2P autenticado,
# com retomada a partir de staging parcial (só chunks faltantes).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"

cargo build --release --quiet
mkdir -p "$ROOT/target/test-tmp"
TMP="$(mktemp -d -p "$ROOT/target/test-tmp")"
SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP"
}
trap cleanup EXIT
# Em falha, mostra os logs antes de limpar.
trap 'echo "--- server.log"; cat "$TMP/server.log" 2>/dev/null; echo "--- client.log"; cat "$TMP/client.log" 2>/dev/null; cleanup' ERR

# 200 MiB + resto: bem acima do teto antigo de 64 MiB do montador.
python3 - "$TMP/input.bin" <<'PY'
import hashlib, sys
with open(sys.argv[1], "wb") as f:
    for i in range(200):
        f.write(hashlib.sha256(f"bloco-{i}".encode()).digest() * 32768)
    f.write(b"resto-final" * 1000)
PY

BIN="$ROOT/target/release/db-fase0"
"$BIN" pack "$TMP/input.bin" --output "$TMP/package" >/dev/null
"$BIN" identity --output "$TMP/server-identity.json" >/dev/null
"$BIN" serve "$TMP/package" --bind 127.0.0.1:18769 --identity "$TMP/server-identity.json" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
for _ in $(seq 1 50); do
  grep -q 'server_started' "$TMP/server.log" && break
  sleep 0.1
done
grep -q 'server_started' "$TMP/server.log"

# Retomada: staging parcial com os 50 primeiros chunks já gravados.
mkdir -p "$TMP/client"
python3 - "$TMP/package" "$TMP/client/downloaded.p2p.state.json" <<'PY'
import json, os, sys
package, state_path = sys.argv[1:]
manifest = json.load(open(os.path.join(package, "manifest.json")))
staging = state_path + ".part"
received = {}
with open(staging, "wb") as out:
    for index in range(50):
        data = open(os.path.join(package, "chunks", f"{index:08d}.chunk"), "rb").read()
        out.seek(index * 1024 * 1024)
        out.write(data)
        received[str(index)] = len(data)
state = {
    "content_hash": manifest["content_hash"],
    "chunk_hashes": manifest["chunk_hashes"],
    "received": {},
    "received_lengths": received,
    "expected_size": manifest["size"],
}
json.dump(state, open(state_path, "w"), separators=(",", ":"))
PY

cd "$TMP/client"
"$BIN" download 127.0.0.1:18769 --output "$TMP/client/downloaded.bin" >"$TMP/client.log" 2>&1
cmp "$TMP/input.bin" "$TMP/client/downloaded.bin"
test ! -e "$TMP/client/downloaded.p2p.state.json"
test ! -e "$TMP/client/downloaded.p2p.state.json.part"
grep -q 'P2P autenticado' "$TMP/client.log"
printf 'P2P_BIG_TRANSFER=OK\n'
