#!/usr/bin/env bash
# Adicionar em 3 passos (Rafael, 2026-12-18: "não encontro botão de
# submeter"): escolher/arrastar/colar caminho só PREPARA; quem publica
# é o botão grande "Subir pra rede" do rodapé fixo, nos dois modos.
set -euo pipefail
export DB_UNIVERSAL_LOCAL_TOKEN="${DB_UNIVERSAL_LOCAL_TOKEN:-test-token-local}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export PATH="$HOME/.cargo/bin:${PATH}:/usr/local/rustup/toolchains/1.97.1-aarch64-unknown-linux-gnu/bin"
cargo build --release --quiet
mkdir -p "$ROOT/target"
TMP="$(mktemp -d "$ROOT/target/add-flow-test.XXXXXX")"
PORT="$(python3 -c "import socket;s=socket.socket();s.bind(('127.0.0.1',0));print(s.getsockname()[1]);s.close()")"
cleanup() {
  [[ -n "${PID:-}" ]] && kill "$PID" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT
mkdir -p "$TMP/a/data" "$TMP/meus jogos"
printf 'base\n' > "$TMP/a/base.bin"
"$ROOT/target/release/db-fase0" pack "$TMP/a/base.bin" --output "$TMP/a/data/package" >/dev/null
"$ROOT/target/release/db-fase0" identity --output "$TMP/a/data/identity.json" >/dev/null
printf 'jogo de teste' > "$TMP/meus jogos/jogo.sfc"
"$ROOT/target/release/db-fase0" serve "$TMP/a/data/package" --bind "127.0.0.1:$PORT" --identity "$TMP/a/data/identity.json" >"$TMP/a.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do
  curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT/api/v1/health" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -H "X-DB-Local-Token: test-token-local" -fsS "http://127.0.0.1:$PORT/" > "$TMP/ui.html"
# Tela: 3 passos visíveis, rodapé fixo, botão grande desabilitado com
# motivo, item preparado com trocar/remover, sucesso com 2 saídas.
for marker in "Escolha o arquivo ou a pasta" "Categoria, capa e descrição" \
  "Subir pra rede" "submitWhy" "stagedBox" "Trocar" "Remover" \
  "Arquivo publicado na rede" "Ver na loja" "Adicionar outro" \
  "ainda não subiu" "original/prepare"; do
  grep -q "$marker" "$TMP/ui.html" || { echo "faltou na tela: $marker"; exit 1; }
done
grep -q 'id="submitAdd" type="button" disabled' "$TMP/ui.html"
# Escolher/arrastar/colar só prepara: upload/publicar só dentro do
# clique do botão final (uma chamada de cada caminho).
python3 - "$TMP/ui.html" <<'PY'
import re, sys
ui = open(sys.argv[1], encoding="utf-8").read()
assert ui.count("uploadFiles(item.files)") == 1
assert ui.count("uploadFolder(item.name") == 1
assert ui.count('"/local/v1/original/add"') == 1
assert "stageItem({mode:\"duplicate\"" in ui
assert "if(!staged||submitting)return" in ui  # trava clique duplo
# Nenhum handler de escolha chama envio direto.
for handler in ["input.onchange", "folderInput.onchange"]:
    i = ui.index(handler)
    block = ui[i:i + 320]
    assert "stageItem" in block, block
    assert "uploadFiles(" not in block and "uploadFolder(" not in block, block
print("UI_ADD_FLOW_OK")
PY
python3 - "http://127.0.0.1:$PORT" "$TMP" <<'PY'
import json, os, sys, urllib.error, urllib.request
base, tmp = sys.argv[1], sys.argv[2]
original = os.path.join(tmp, "meus jogos", "jogo.sfc")

def call(method, path, body=None):
    req = urllib.request.Request(base + path, data=body, method=method,
                                 headers={"Content-Type": "application/json", "X-DB-Local-Token": "test-token-local"})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

# Preparar NÃO publica: devolve nome/tamanho e o catálogo segue sem ele.
code, prepared = call("POST", "/local/v1/original/prepare",
                      json.dumps({"path": original}).encode())
assert code == 200, prepared
assert prepared["name"] == "jogo.sfc" and prepared["kind"] == "file", prepared
assert prepared["size"] == len("jogo de teste"), prepared
code, catalog = call("GET", "/api/v1/catalog")
assert not [x for x in catalog["items"] if x["title"] == "jogo.sfc"], catalog
# Caminho inexistente: erro claro já na preparação.
code, err = call("POST", "/local/v1/original/prepare",
                 json.dumps({"path": original + ".nada"}).encode())
assert code == 400 and "não achei" in err["error"], err
# Botão final (original/add com o caminho preparado) publica.
code, added = call("POST", "/local/v1/original/add",
                   json.dumps({"kind": prepared["kind"],
                               "path": prepared["path"]}).encode())
assert code == 200 and added["original_mode"] is True, added
code, catalog = call("GET", "/api/v1/catalog")
assert [x for x in catalog["items"] if x["title"] == "jogo.sfc"], catalog
print("PREPARE_NOT_PUBLISH_OK")
PY
echo "ADD_FLOW_OK"
