#!/usr/bin/env python3
"""Prova de rede real do DB Universal a partir de um PC temporário (CI).

Sobe um nó de teste, anuncia no quadro Firebase, publica um arquivo
pequeno, sincroniza com o nó alvo pelo caminho real (furo/direto/relay),
baixa SOMENTE o conteúdo alvo conferindo o hash de cada pedaço e fica
vivo alguns minutos para o outro lado baixar o item de teste.

Nunca imprime endereços IP (o log do CI é público): qualquer linha de
log do programa passa por sanitização antes de aparecer.
"""
import hashlib
import ipaddress
import json
import os
import socket
import pathlib
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "target" / "release" / "db-fase0"
WORK = ROOT / "target" / "prova-rede"
BOARD = "https://db-universal-encontro-default-rtdb.firebaseio.com/rendezvous.json"
TARGET_NODE_PREFIX = os.environ.get("PROVA_TARGET_NODE", "bc24d47e")
TARGET_HASH_PREFIX = os.environ.get("PROVA_TARGET_HASH", "f0fd2f41")
ALIVE_MINUTES = int(os.environ.get("PROVA_ALIVE_MINUTES", "3"))
PORT = 17000
BASE = f"http://127.0.0.1:{PORT}"

IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b")
# IPv6 entre colchetes, com zona (%eth0) e porta opcionais: [fe80::1%eth0]:7001
IPV6_BRACKET_RE = re.compile(r"\[([0-9A-Fa-f:.]+(?:%[\w.-]+)?)\](?::\d+)?")
# IPv6 solto: forma cheia ou comprimida com ::, zona opcional.
IPV6_BARE_RE = re.compile(
    r"(?<![\w:.])"
    r"(?:[0-9A-Fa-f]{1,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|\d{1,3}(?:\.\d{1,3}){3})"
    r"|(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4})*::"
    r"(?:[0-9A-Fa-f]{0,4}(?::(?:[0-9A-Fa-f]{0,4}|\d{1,3}(?:\.\d{1,3}){3}))*)?"
    r"(?:%[\w.-]+)?"
    r"(?![\w:])"
)
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
# Autoridade de URL (host[:porta]) e candidate relay:/wss: com host.
URL_AUTHORITY_RE = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/'\"<>]+")
RELAY_HOST_RE = re.compile(r"\b(relay|wss):[^\s'\"<>,;]+")


def log(msg):
    print(f"[{time.strftime('%H:%M:%S', time.gmtime())}Z] {msg}", flush=True)


def _is_ipv6(value):
    try:
        return isinstance(
            ipaddress.ip_address(value.split("%", 1)[0]), ipaddress.IPv6Address)
    except ValueError:
        return False


def sanitize(text):
    """Remove qualquer endereço do texto: IPv4, IPv6 (solto, entre
    colchetes, com zona e porta), MAC, host de URL e candidate
    relay:/wss:. O log do CI é público."""
    text = re.sub(
        r"(?<![\w:.])[0-9A-Fa-f:]*::[0-9A-Fa-f:]*"
        r"\d{1,3}(?:\.\d{1,3}){3}(?![\w:.])",
        lambda m: "[ip]" if _is_ipv6(m.group(0)) else m.group(0), text)
    text = IPV6_BRACKET_RE.sub(
        lambda m: "[ip]" if _is_ipv6(m.group(1)) else m.group(0), text)
    text = IPV6_BARE_RE.sub(
        lambda m: "[ip]" if _is_ipv6(m.group(0)) else m.group(0), text)
    text = IPV4_RE.sub("[ip]", text)
    text = MAC_RE.sub("[mac]", text)
    text = URL_AUTHORITY_RE.sub(r"\1[host]", text)
    text = RELAY_HOST_RE.sub(r"\1:[host]", text)
    return text


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def call(method, path, body=None, raw=False, timeout=90):
    req = urllib.request.Request(
        BASE + path,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with OPENER.open(req, timeout=timeout) as r:
            data = r.read()
            return r.status, data if raw else json.loads(data or b"{}")
    except urllib.error.HTTPError as e:
        data = e.read()
        try:
            return e.code, data if raw else json.loads(data or b"{}")
        except json.JSONDecodeError:
            return e.code, data if raw else {}
    except Exception as e:  # timeout, conexão recusada etc.
        return 0, {"error": sanitize(str(e))}


def board():
    try:
        with OPENER.open(BOARD, timeout=30) as r:
            return json.loads(r.read() or b"{}") or {}
    except Exception as e:
        log(f"quadro inacessível: {sanitize(str(e))}")
        return {}


def alive_entry(entries, prefix):
    now = time.time()
    for node_id, entry in entries.items():
        if node_id.startswith(prefix) and entry.get("expires_at", 0) > now:
            return node_id, entry
    return None, None


def catalog_items():
    code, data = call("GET", "/api/v1/catalog", timeout=30)
    if code != 200:
        return []
    return data.get("items", [])


def sync_once(peer=None, timeout=60):
    body = {"peer": peer} if peer else {}
    code, data = call("POST", "/local/v1/sync", body, timeout=timeout)
    report = data.get("report", {}) if isinstance(data, dict) else {}
    numeric = {k: v for k, v in report.items() if isinstance(v, (int, float))}
    return code, numeric


def public_candidate(entry):
    for cand in (entry or {}).get("candidates") or []:
        host, _, port = cand.rpartition(":")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            continue
        if ip.is_global:
            return host, int(port)
    return None


def tcp_probe(label, target):
    """Testa se a porta de pares do alvo aceita conexão da internet.
    Nunca imprime o endereço, só o resultado."""
    if not target:
        log(f"sonda TCP ({label}): sem candidate público")
        return
    sock = socket.socket()
    sock.settimeout(6)
    started = time.time()
    try:
        sock.connect(target)
        log(f"sonda TCP ({label}): CONECTOU em {time.time() - started:.1f}s")
    except Exception as e:
        log(f"sonda TCP ({label}): {type(e).__name__} "
            f"após {time.time() - started:.1f}s")
    finally:
        sock.close()


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    data_dir = WORK / "data"
    data_dir.mkdir(exist_ok=True)
    test_file = WORK / "Teste do PC temporario.txt"
    test_file.write_text(
        "Arquivo de teste do PC temporario do GitHub.\n"
        "Se voce baixou isto na loja do DB Universal, a rede real funcionou!\n",
        encoding="utf-8",
    )
    subprocess.run(
        [str(BIN), "pack", str(test_file), "--output", str(data_dir / "package")],
        check=True, capture_output=True, text=True,
    )
    subprocess.run(
        [str(BIN), "identity", "--output", str(data_dir / "identity.json")],
        check=True, capture_output=True, text=True,
    )
    own_node = json.loads((data_dir / "identity.json").read_text())["node_id"]
    log(f"nó temporário criado: {own_node[:8]}")

    env = dict(os.environ)
    env["DB_UNIVERSAL_ENSURE_BOOTSTRAP"] = "1"
    env["DB_UNIVERSAL_PORTMAP"] = "off"  # CI não tem roteador; furo é o caminho
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    for key in list(env):
        if key.lower().endswith("_proxy") and key.lower() != "no_proxy":
            del env[key]
    log_file = open(WORK / "node.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [str(BIN), "serve", str(data_dir / "package"),
         "--bind", f"127.0.0.1:{PORT}",
         "--identity", str(data_dir / "identity.json")],
        stdout=log_file, stderr=subprocess.STDOUT, env=env,
    )
    def node_log_tail():
        try:
            lines = (WORK / "node.log").read_text(
                encoding="utf-8", errors="replace").splitlines()
            for line in lines[-10:]:
                log(f"node: {sanitize(line)[:200]}")
        except OSError:
            pass

    try:
        deadline = time.time() + 120
        last_error = None
        while time.time() < deadline:
            if proc.poll() is not None:
                log(f"ERRO: nó temporário morreu (código {proc.returncode})")
                node_log_tail()
                return 2
            code, data = call("GET", "/api/v1/health", raw=True, timeout=5)
            if code == 200:
                break
            last_error = data.get("error", code) if isinstance(data, dict) else code
            time.sleep(1)
        else:
            log(f"ERRO: nó temporário não respondeu health em 120s ({last_error})")
            node_log_tail()
            return 2
        log("nó temporário no ar")

        for nick in ("PC temporario GitHub", "PC-temporario-GitHub"):
            code, _ = call("POST", "/local/v1/profile", {"nick": nick}, timeout=30)
            log(f"perfil nick '{nick}': HTTP {code}")
            if code == 200:
                break

        items = catalog_items()
        own = [i for i in items if i.get("title", "").startswith("Teste do PC")]
        if own:
            code, _ = call("POST", "/local/v1/item-meta", {
                "content_hash": own[0]["content_hash"],
                "description": "Arquivo de teste do PC temporario do GitHub - pode baixar, Rafael!",
                "category": "document",
            }, timeout=30)
            log(f"descrição/categoria do item de teste: HTTP {code}")

        # Espera anunciar no quadro e confirma o nó alvo vivo (sem IPs).
        for _ in range(30):
            entries = board()
            _, own_entry = alive_entry(entries, own_node[:8])
            _, target_entry = alive_entry(entries, TARGET_NODE_PREFIX)
            if own_entry:
                log(
                    "anunciado no quadro: "
                    f"{len(own_entry.get('candidates') or [])} candidate(s), "
                    f"{len(own_entry.get('contents') or [])} conteúdo(s)"
                )
                break
            time.sleep(2)
        if target_entry:
            log(
                f"nó alvo {TARGET_NODE_PREFIX} vivo no quadro: "
                f"{len(target_entry.get('candidates') or [])} candidate(s), "
                f"{len(target_entry.get('contents') or [])} conteúdo(s)"
            )
        else:
            log(f"AVISO: nó alvo {TARGET_NODE_PREFIX} não está vivo no quadro agora")

        log("NO TEMPORARIO VIVO - item 'Teste do PC temporario.txt' publicado")

        target = public_candidate(target_entry)
        tcp_probe("antes do furo", target)

        # Sincroniza até o catálogo trazer o conteúdo alvo, alternando
        # sincronização geral e direta com o candidate público do alvo.
        target_item = None
        for attempt in range(1, 9):
            peer = f"{target[0]}:{target[1]}" if target and attempt % 2 == 0 else None
            code, report = sync_once(peer)
            if attempt == 3:
                tcp_probe("depois dos primeiros furos", target)
            items = catalog_items()
            found = [i for i in items
                     if i.get("content_hash", "").startswith(TARGET_HASH_PREFIX)]
            log(
                f"sync {attempt}: HTTP {code}, report={report}, "
                f"catálogo com {len(items)} item(ns), alvo={'sim' if found else 'não'}"
            )
            if found:
                target_item = found[0]
                break
            time.sleep(5)

        proof_ok = False
        if target_item:
            content_hash = target_item["content_hash"]
            log(f"alvo no catálogo: título={target_item.get('title')!r} "
                f"hash={content_hash[:12]}...")
            code, manifest = call(
                "GET", f"/api/v1/manifest?content_hash={content_hash}", timeout=60)
            chunks = manifest.get("chunks", 0)
            chunk_hashes = manifest.get("chunk_hashes", [])
            log(f"manifesto: HTTP {code}, {chunks} pedaço(s)")
            if code == 200 and 0 < chunks <= 64 and len(chunk_hashes) == chunks:
                data = b""
                ok = True
                for index in range(chunks):
                    code, chunk = call(
                        "GET",
                        f"/api/v1/chunks/{index}?content_hash={content_hash}",
                        raw=True, timeout=120)
                    digest = hashlib.sha256(chunk).hexdigest() if code == 200 else ""
                    log(f"pedaço {index}: HTTP {code}, {len(chunk)} bytes, "
                        f"hash {'confere' if digest == chunk_hashes[index] else 'NÃO confere'}")
                    if code != 200 or digest != chunk_hashes[index]:
                        ok = False
                        break
                    data += chunk
                if ok:
                    proof_ok = True
                    log(f"PROVA_OK baixou {len(data)} bytes em {chunks} pedaço(s), "
                        f"hash de todos confere, sha256 do arquivo "
                        f"{hashlib.sha256(data).hexdigest()[:16]}...")
            else:
                log("ERRO: manifesto inesperado, download não tentado")
        else:
            log("PROVA_FALHOU catálogo do alvo não chegou após as tentativas")

        # Linhas do programa sobre o caminho, sanitizadas (sem IP).
        try:
            lines = (WORK / "node.log").read_text(encoding="utf-8", errors="replace")
            interesting = [
                sanitize(line) for line in lines.splitlines()
                if any(k in line.lower() for k in
                       ("punch", "relay", "sync", "peer", "rendezvous", "presence"))
            ]
            for line in interesting[-15:]:
                log(f"node: {line[:200]}")
        except OSError:
            pass

        # Fica vivo para o outro lado baixar o item de teste.
        log(f"ficando vivo por {ALIVE_MINUTES} min para o download do item de teste")
        for minute in range(1, ALIVE_MINUTES + 1):
            time.sleep(60)
            code, report = sync_once(timeout=45)
            log(f"vivo há {minute} min (sync HTTP {code}, report={report})")
        log("encerrando o nó temporário")
        return 0 if proof_ok else 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        log_file.close()


if __name__ == "__main__":
    sys.exit(main())
