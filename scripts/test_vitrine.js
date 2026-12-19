"use strict";
/* Bateria de ataques contra a vitrine (página): assinatura forjada,
   resumo adulterado, capa disfarçada, XSS em título e tetos.
   Rode: node scripts/test_vitrine.js */
const fs = require("fs");
const path = require("path");
const app = require(path.join(__dirname, "..", "docs", "app.js"));

function assert(cond, label) {
  if (!cond) throw new Error("FALHOU: " + label);
  console.log("ok -", label);
}

(async () => {
  // Vetor oficial RFC 8032 (mensagem vazia): o verificador próprio
  // da página precisa aceitar o válido e recusar o adulterado.
  const pub = app.hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
  const sig = app.hexToBytes(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
  assert(await app.ed25519VerifyPure(pub, sig, new Uint8Array(0)), "Ed25519 RFC 8032 válido");
  const badSig = Uint8Array.from(sig); badSig[10] ^= 1;
  assert(!(await app.ed25519VerifyPure(pub, badSig, new Uint8Array(0))), "Ed25519 adulterado recusado");
  assert(!(await app.ed25519VerifyPure(pub, sig, new TextEncoder().encode("x"))), "mensagem trocada recusada");

  // Resumo assinado de verdade (chave do vetor RFC 8032, payload
  // canônico igual ao do programa): entra; adulterado não entra.
  const signed = {"version":"db-vitrine/1","public_key":"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a","issued_at":1797700000,"expires_at":1798304800,"items":[{"hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","title":"3 Ninjas Kick Back","kind":"archive","size":907000,"category":"snes","category_label":"Jogo de Super Nintendo","rating_average":4.3,"rating_count":7,"downloads":42,"description":"Jogo de plataforma"}],"signature":"96c16fba962eeb992ba63c9cba927f14c310aeb98c0e826e5a357b088e005e309b12ede2c9e2dfd391fa08bdd02b2a6614e4034090802e7d3f552e74bc802003"};
  const accepted = await app.validSummary(signed, 1797700000);
  assert(accepted && accepted.items.length === 1, "resumo assinado de verdade entra");
  const tampered = JSON.parse(JSON.stringify(signed));
  tampered.items[0].downloads = 999999;
  assert((await app.validSummary(tampered, 1797700000)) === null, "downloads adulterados recusados");

  const now = Math.floor(Date.now() / 1000);
  const item = {
    hash: "a".repeat(64), title: "Jogo <script>alert(1)</script>", kind: "archive",
    size: 907000, category: "snes", category_label: "Jogo de Super Nintendo",
    rating_average: 4.3, rating_count: 7, downloads: 42, description: "oi",
  };
  const forged = {
    version: "db-vitrine/1", public_key: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    issued_at: now, expires_at: now + 86400, items: [item],
    signature: "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
               "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
  };
  assert((await app.validSummary(forged, now)) === null, "resumo forjado por estranho não entra");

  const expired = { ...forged, issued_at: now - 90000, expires_at: now - 10 };
  assert((await app.validSummary(expired, now)) === null, "resumo vencido recusado");

  const evilCover = { ...forged, items: [{ ...item, cover: "data:image/png;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==" }] };
  // Capa em formato válido mas assinatura não cobre: continua recusado.
  assert((await app.validSummary(evilCover, now)) === null, "capa sem assinatura válida recusada");
  const jsCover = { ...forged, items: [{ ...item, cover: "javascript:alert(1)" }] };
  assert((await app.validSummary(jsCover, now)) === null, "capa javascript: recusada");
  const bigTitle = { ...forged, items: [{ ...item, title: "x".repeat(500) }] };
  assert((await app.validSummary(bigTitle, now)) === null, "título gigante recusado");
  const many = { ...forged, items: Array.from({ length: 501 }, () => item) };
  assert((await app.validSummary(many, now)) === null, "mais de 500 itens recusado");
  const extraField = { ...forged, node_id: "b".repeat(64), items: [item] };
  const merged = await app.mergeSummaries({ x: extraField, y: forged }, now);
  assert(merged.items.length === 0, "quadro só com forjados = vitrine vazia, nada entra");

  // XSS: a página nunca monta HTML com metadado.
  const source = fs.readFileSync(path.join(__dirname, "..", "docs", "app.js"), "utf8");
  assert(!source.includes("innerHTML"), "app.js sem innerHTML (metadado só via textContent)");
  const html = fs.readFileSync(path.join(__dirname, "..", "docs", "index.html"), "utf8");
  assert(html.includes("default-src 'none'"), "CSP forte na página");
  assert(!html.includes("<script>") && !html.includes("onclick"), "sem script inline");
  // Layout profissional: cards uniformes, capa em proporção fixa,
  // título/descrição cortados com reticências (clamp + altura mínima).
  const css = fs.readFileSync(path.join(__dirname, "..", "docs", "style.css"), "utf8");
  assert(css.includes("grid-auto-rows:1fr"), "grade com linhas uniformes");
  assert(css.includes("aspect-ratio:16/10"), "capa em proporção fixa");
  assert(css.includes("-webkit-line-clamp:2"), "título cortado em 2 linhas");
  assert(css.includes("-webkit-line-clamp:3"), "descrição cortada em 3 linhas");

  // Vitrine é a loja oficial: só resumo do fundador oficial conta.
  // Resumo assinado de outro PC (teste/hacker) não infla a contagem
  // (caso 5 no celular contra 4 na loja) e duplicado não dobra.
  assert(app.OFFICIAL_FOUNDER_PUBLIC_KEY ===
    "2333605c11908a344ba1edbb25cb3881ace7a1238c9548605778bf591237b4b8",
    "chave do fundador oficial embutida na página");
  const board = { oficial: signed, teste: signed, hacker: forged };
  const onlyOfficial = await app.mergeSummaries(board, 1797700000, signed.public_key);
  assert(onlyOfficial.items.length === 1, "só o resumo do oficial entra, sem duplicar");
  const noneOfficial = await app.mergeSummaries(board, 1797700000);
  assert(noneOfficial.items.length === 0,
    "resumo de não-fundador ignorado mesmo assinado de verdade");
  console.log("VITRINE_OK");
})().catch((error) => { console.error(error.message); process.exit(1); });
