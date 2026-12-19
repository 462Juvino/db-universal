"use strict";
/* Página detalhada do item (clique no card da loja): capa grande,
   plataforma/categoria, descrição, avaliação, downloads, tamanho,
   quem publicou, créditos e botão baixar — estilo Steam/Epic.
   Rode: node scripts/test_detail_ui.js */
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const html = fs.readFileSync(path.join(__dirname, "..", "ui", "index.html"), "utf8");

function assert(cond, label) {
  if (!cond) throw new Error("FALHOU: " + label);
  console.log("ok -", label);
}

// Sintaxe de todo o JS da tela continua válida.
const script = html.match(/<script>([\s\S]*)<\/script>/);
assert(script, "script da UI encontrado");
new vm.Script(script[1]);
assert(true, "JavaScript da UI compila sem erro de sintaxe");

// Extrai só os ajudantes da página detalhada e testa o HTML gerado.
const begin = html.indexOf("// DETAIL-UI-BEGIN");
const end = html.indexOf("// DETAIL-UI-END");
assert(begin >= 0 && end > begin, "bloco da página detalhada existe");
const src = html.slice(begin, end);
const esc = v => String(v ?? "").replace(/[&<>\"']/g, c =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const bytes = n => (Number(n) / 1024 / 1024).toFixed(1).replace(".", ",") + " MB";
const itemKind = item => item.kind === "folder"
  ? { icon: "pasta", label: "Pasta", bg: "#333" }
  : { icon: "jogo", label: "Jogo / programa", bg: "#333" };
const categoryLabel = id => id === "snes" ? "Jogo de Super Nintendo" : "";
const avatarHtml = nick => `<span class="avatar">${esc(String(nick)[0] || "?")}</span>`;
const nickCodeHtml = code => code ? ` <small>#${esc(code)}</small>` : "";
const api = new Function(
  "esc", "bytes", "itemKind", "categoryLabel", "avatarHtml", "nickCodeHtml",
  src + ";return {detailPlatform,detailType,detailRatingText,detailStateText,detailStatsHtml,detailFactsHtml};"
)(esc, bytes, itemKind, categoryLabel, avatarHtml, nickCodeHtml);

const item = {
  title: "3 Ninjas <script>alert(1)</script>.7z",
  kind: "file",
  category: "snes",
  category_label: "",
  size: 5 * 1024 * 1024,
  download_size: 6 * 1024 * 1024,
  chunks: 6,
  available_chunks: 6,
  availability_percent: 100,
  rating_average: 4.5,
  rating_count: 12,
  downloads: 34,
  downloads_local: 2,
  downloads_served: 32,
  copies_on_network: 3,
  replica_target: 3,
  remote: false,
  downloaded_here: false,
  publisher_public_key: "abc123",
  publisher_nick: "ADM <b>FUNDADOR</b>",
  publisher_code: "bc24d4",
  publisher_level: 31,
  publisher_pro_level: 1,
  publisher_pro_label: "Pro",
  content_hash: "f0fd2f413b52d2070b24c25e04bf2c0e3454b861fb952e9f865b9a77a3cd147c"
};

assert(api.detailPlatform(item) === "Jogo de Super Nintendo",
  "plataforma vem da categoria catalogada");
assert(api.detailPlatform({}) === "Plataforma não catalogada",
  "sem categoria, a tela diz que não foi catalogada");
assert(api.detailType(item).includes(".7z"), "tipo mostra a extensão do arquivo");
assert(api.detailType({ kind: "folder", title: "GTA VI" }) === "Pasta completa",
  "pasta aparece como pasta completa");
assert(api.detailRatingText(item) === "4,5 de 5 · 12 avaliações",
  "avaliação média e quantidade aparecem");
assert(api.detailRatingText({ rating_count: 0, rating_average: null }) === "Sem avaliações ainda",
  "sem nota não inventa avaliação");
assert(api.detailStateText({ downloaded_here: true }) === "Baixado neste computador ✓",
  "estado baixado aparece");
assert(api.detailStateText({ remote: true }).includes("pronto para baixar"),
  "item da rede aparece pronto para baixar");

const stats = api.detailStatsHtml(item);
for (const label of ["Plataforma", "Avaliação", "Downloads", "Tamanho", "Cópias na rede"])
  assert(stats.includes(label), "resumo mostra " + label);
assert(stats.includes("Jogo de Super Nintendo") && stats.includes("34"),
  "resumo traz plataforma e downloads reais");

const facts = api.detailFactsHtml(item);
for (const label of ["Ficha completa", "Plataforma / categoria", "Tipo", "Arquivo",
  "Tamanho do conteúdo", "Tamanho do download", "Avaliação", "Downloads",
  "Baixado aqui", "Servido daqui", "Cópias na rede", "Disponibilidade",
  "Pedaços", "Onde está", "Estado", "Quem publicou", "Código do conteúdo"])
  assert(facts.includes(label), "ficha completa mostra " + label);
assert(facts.includes("6 de 6 neste computador"), "ficha mostra pedaços disponíveis");
assert(facts.includes("#bc24d4") && facts.includes("Nv 31") && facts.includes("Pro"),
  "quem publicou mostra código, nível e selo");
assert(!facts.includes("<script>alert(1)</script>") && facts.includes("&lt;script&gt;"),
  "título malicioso é escapado na ficha");
assert(!facts.includes("<b>FUNDADOR</b>") && facts.includes("&lt;b&gt;FUNDADOR&lt;/b&gt;"),
  "nick malicioso é escapado na ficha");

// Ligação com a loja e com a página: clique no card/botão abre o
// detalhe, capa grande, descrição escapada, baixar e créditos juntos.
assert(html.includes('data-open-item="${item.content_hash}">Ver detalhes</button>'),
  "card da loja tem botão Ver detalhes");
assert(html.includes("c.onclick=e=>{e.stopPropagation();openDetail(c.dataset.openItem)}"),
  "clique no card abre a página detalhada");
assert(html.includes('class="detail-hero"') && html.includes('alt="Capa de ${esc(item.title)}"'),
  "página abre com capa grande");
assert(html.includes("detailStatsHtml(item)") && html.includes("detailFactsHtml(item)"),
  "página usa resumo e ficha completa");
assert(html.includes("esc(item.description)"), "descrição é escapada");
assert(html.includes("${downloadAction(item)}") && html.includes("creditPanelHtml(item,creditInfo)"),
  "botão baixar e créditos ficam na página detalhada");
assert(html.includes(".detail-side{position:sticky") && html.includes("@media(max-width:560px)"),
  "layout profissional e responsivo no celular");
console.log("DETAIL_UI_OK");
