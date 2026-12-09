#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --quiet
TMP="$(mktemp -d)"
PORT="$(python3 - <<'PY'
import socket
s=socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()
PY
)"
cleanup() { [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null || true; rm -rf "$TMP"; }
trap cleanup EXIT
printf 'api-readonly-fixture-%s\n' "$(date +%s)" > "$TMP/input.bin"
"$ROOT/target/debug/db-fase0" pack "$TMP/input.bin" --output "$TMP/package" >/dev/null
"$ROOT/target/debug/db-fase0" identity --output "$TMP/identity.json" >/dev/null
"$ROOT/target/debug/db-fase0" serve "$TMP/package" --bind "127.0.0.1:$PORT" --identity "$TMP/identity.json" >"$TMP/server.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do
  curl -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -fsS -D "$TMP/metadata.headers" -H 'X-DB-Request-ID: api-metadata-1' "http://127.0.0.1:$PORT/api/v1/metadata" > "$TMP/metadata.json"
curl -fsS "http://127.0.0.1:$PORT/api/v1/manifest" > "$TMP/manifest.json"
curl -fsS "http://127.0.0.1:$PORT/api/v1/availability" > "$TMP/availability.json"
curl -fsS "http://127.0.0.1:$PORT/api/v1/storage-proof" > "$TMP/proof.json"
curl -fsS "http://127.0.0.1:$PORT/api/v1/chunks/0" > "$TMP/chunk.bin"
curl -sS -o /dev/null -D "$TMP/post.headers" -X POST "http://127.0.0.1:$PORT/api/v1/metadata"
curl -sS -o /dev/null -D "$TMP/options.headers" -X OPTIONS "http://127.0.0.1:$PORT/api/v1/metadata"
python3 - "$TMP" <<'PY'
import json, pathlib, sys
root=pathlib.Path(sys.argv[1])
metadata=json.loads((root/'metadata.json').read_text())
manifest=json.loads((root/'manifest.json').read_text())
availability=json.loads((root/'availability.json').read_text())
proof=json.loads((root/'proof.json').read_text())
assert metadata['manifest']['content_hash']==manifest['content_hash']
assert availability['content_hash']==manifest['content_hash']
assert proof['content_hash']==manifest['content_hash']
assert (root/'chunk.bin').read_bytes()
PY
grep -qi '^X-DB-Signature:' "$TMP/metadata.headers"
grep -qi '^HTTP/.* 405' "$TMP/post.headers"
grep -qi '^HTTP/.* 204' "$TMP/options.headers"
printf 'API_READONLY_REGRESSION=OK\n'
