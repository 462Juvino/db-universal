#!/usr/bin/env python3
"""Confere a área de doação Pix na tela: payload BR Code válido (CRC16),
chave certa, QR presente e mecanismo "já doei" (localStorage) no lugar."""
import pathlib, re, sys

root = pathlib.Path(__file__).resolve().parent.parent
html = (root / "ui" / "index.html").read_text(encoding="utf-8")
key = "3ab619ff-209d-4017-bc3f-e36bd4ee7624"
assert key in html, "chave Pix não está na tela"

m = re.search(r'PIX_PAYLOAD="([^"]+)"', html)
assert m, "PIX_PAYLOAD não encontrado"
payload = m.group(1)
assert key in payload, "payload sem a chave Pix"
assert "br.gov.bcb.pix" in payload, "payload sem GUI do Pix"
assert payload.startswith("000201"), "payload não começa com 000201"
# Sem campo de valor (54): quem doa escolhe o valor no banco.
assert not re.search(r"530398654\d\d", payload), "payload com valor fixo"

# CRC16-CCITT (0xFFFF, polinômio 0x1021) sobre tudo até "6304".
body, crc_hex = payload[:-4], payload[-4:]
assert body.endswith("6304"), "payload sem marcador de CRC"
crc = 0xFFFF
for b in body.encode():
    crc ^= b << 8
    for _ in range(8):
        crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
assert f"{crc:04X}" == crc_hex, f"CRC inválido: {crc:04X} != {crc_hex}"

for token in ["donateModal", "donateShowQr", "donateCopyKey", "donateAlready",
              "donateClose", "db-universal-doador-nick", "maybeShowDonate",
              "markDonated", "SUPPORTERS", "Apoiar o criador"]:
    assert token in html, f"faltando na tela: {token}"
assert html.count("<svg") >= 2, "QR code (SVG) não encontrado na seção e no modal"
assert (root / "APOIADORES.md").exists(), "APOIADORES.md não existe"
print("DONATION_PIX_OK payload_crc=" + crc_hex)
