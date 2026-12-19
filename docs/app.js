"use strict";
/* Vitrine pública da loja do DB Universal (só pra ver).
   Segurança: todo resumo precisa de assinatura Ed25519 válida do
   computador que publicou — resumo forjado ou adulterado é recusado
   inteiro. Metadado nenhum entra como HTML (só textContent), capa
   só como data URI de imagem pequena conferida por formato, e não
   existe link de download nesta página. */
const VITRINE_URL =
  "https://db-universal-encontro-default-rtdb.firebaseio.com/vitrine.json";
const CACHE_KEY = "db-vitrine-catalogo-v2";
/* Fundador oficial da rede (ADM FUNDADOR #bc24d4): a vitrine é a
   loja oficial dele. Resumo de qualquer outro computador — velho,
   de teste ou de hacker — é ignorado inteiro, mesmo assinado. */
const OFFICIAL_FOUNDER_PUBLIC_KEY =
  "2333605c11908a344ba1edbb25cb3881ace7a1238c9548605778bf591237b4b8";
const MAX_ITEMS = 500;
const MAX_SUMMARIES = 8192;
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const COVER_OK = /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/;

/* ---------- Ed25519: verificação (WebCrypto ou reserva própria) ---------- */
function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
async function sha512(bytes) {
  const digest = await crypto.subtle.digest("SHA-512", bytes);
  return new Uint8Array(digest);
}
async function sha256Hex(text) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/* Verificador Ed25519 próprio (BigInt, coordenadas estendidas).
   Só verificação — nenhuma chave secreta existe nesta página. */
const ED_P = (1n << 255n) - 19n;
const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
function edMod(a) { const r = a % ED_P; return r >= 0n ? r : r + ED_P; }
function edPow(a, e) {
  let r = 1n, base = edMod(a);
  while (e > 0n) { if (e & 1n) r = edMod(r * base); base = edMod(base * base); e >>= 1n; }
  return r;
}
const ED_D = edMod(-121665n * edPow(121666n, ED_P - 2n));
const ED_I = edPow(2n, (ED_P - 1n) / 4n);
function edXRecover(y) {
  const xx = edMod((y * y - 1n) * edPow(ED_D * y * y + 1n, ED_P - 2n));
  let x = edPow(xx, (ED_P + 3n) / 8n);
  if (edMod(x * x - xx) !== 0n) x = edMod(x * ED_I);
  if (edMod(x * x - xx) !== 0n) return null;
  return x;
}
function edDecodePoint(bytes) {
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(bytes[i]);
  const sign = Number(y >> 255n) & 1;
  y &= (1n << 255n) - 1n;
  if (y >= ED_P) return null;
  let x = edXRecover(y);
  if (x === null) return null;
  if (Number(x & 1n) !== sign) x = ED_P - x;
  return [x, y, 1n, edMod(x * y)];
}
function edAdd(P, Q) {
  const [x1, y1, z1, t1] = P, [x2, y2, z2, t2] = Q;
  const a = edMod((y1 - x1) * (y2 - x2));
  const b = edMod((y1 + x1) * (y2 + x2));
  const c = edMod(2n * ED_D * t1 * t2);
  const d = edMod(2n * z1 * z2);
  const e = edMod(b - a), f = edMod(d - c), g = edMod(d + c), h = edMod(b + a);
  return [edMod(e * f), edMod(g * h), edMod(f * g), edMod(e * h)];
}
function edScalarMult(P, e) {
  let Q = [0n, 1n, 1n, 0n];
  let bits = e.toString(2);
  for (const bit of bits) {
    Q = edAdd(Q, Q);
    if (bit === "1") Q = edAdd(Q, P);
  }
  return Q;
}
const ED_B = (() => {
  const y = edMod(4n * edPow(5n, ED_P - 2n));
  let x = edXRecover(y);
  if (Number(x & 1n) !== 0) x = ED_P - x;
  return [x, y, 1n, edMod(x * y)];
})();
function leToBigInt(bytes) {
  let v = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) v = (v << 8n) | BigInt(bytes[i]);
  return v;
}
async function ed25519VerifyPure(publicKey, signature, message) {
  try {
    const A = edDecodePoint(publicKey);
    const R = edDecodePoint(signature.subarray(0, 32));
    if (!A || !R) return false;
    const S = leToBigInt(signature.subarray(32, 64));
    if (S >= ED_L) return false;
    const joined = new Uint8Array(64 + message.length);
    joined.set(signature.subarray(0, 32), 0);
    joined.set(publicKey, 32);
    joined.set(message, 64);
    const h = leToBigInt(await sha512(joined)) % ED_L;
    const left = edScalarMult(ED_B, S);
    const right = edAdd(R, edScalarMult(A, h));
    return (
      edMod(left[0] * right[2] - right[0] * left[2]) === 0n &&
      edMod(left[1] * right[2] - right[1] * left[2]) === 0n
    );
  } catch (_) {
    return false;
  }
}
async function ed25519Verify(publicKey, signature, message) {
  try {
    const key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, signature, message);
  } catch (_) {
    return ed25519VerifyPure(publicKey, signature, message);
  }
}

/* ---------- Resumo da vitrine: formato, tetos e assinatura ---------- */
function cleanText(value, max) {
  if (typeof value !== "string") return null;
  if (value.length > max * 2) return null;
  const clean = value.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  return clean.length <= max ? clean : null;
}
function validItem(raw) {
  if (!raw || typeof raw !== "object") return null;
  const title = cleanText(raw.title, 200);
  const kind = cleanText(raw.kind, 32);
  const category = cleanText(raw.category ?? "", 64);
  const categoryLabel = cleanText(raw.category_label ?? "", 64);
  const description = cleanText(raw.description ?? "", 300);
  if (!title || kind === null || category === null || categoryLabel === null || description === null) return null;
  if (typeof raw.hash !== "string" || !HEX64.test(raw.hash)) return null;
  if (!Number.isSafeInteger(raw.size) || raw.size < 0) return null;
  const ratingCount = raw.rating_count ?? 0;
  const downloads = raw.downloads ?? 0;
  if (!Number.isSafeInteger(ratingCount) || ratingCount < 0 || ratingCount > 1e9) return null;
  if (!Number.isSafeInteger(downloads) || downloads < 0 || downloads > 1e12) return null;
  let rating = null;
  if (raw.rating_average !== undefined && raw.rating_average !== null) {
    if (typeof raw.rating_average !== "number" || !(raw.rating_average >= 0 && raw.rating_average <= 5)) return null;
    rating = Math.round(raw.rating_average * 10) / 10;
  }
  let cover = null;
  if (raw.cover !== undefined && raw.cover !== null) {
    if (typeof raw.cover !== "string" || raw.cover.length > 720000 || !COVER_OK.test(raw.cover)) return null;
    cover = raw.cover;
  }
  return {
    hash: raw.hash, title, kind, size: raw.size, category,
    category_label: categoryLabel, rating_average: rating,
    rating_count: ratingCount, downloads, description, cover,
  };
}
async function summaryPayload(summary) {
  const lines = [
    "DB-VITRINE/1", summary.public_key,
    String(summary.issued_at), String(summary.expires_at),
  ];
  for (const item of summary.items) {
    const coverHash = item.cover ? await sha256Hex(item.cover) : "";
    lines.push([
      item.hash, item.title, item.kind, String(item.size), item.category,
      item.category_label,
      item.rating_average === null ? "" : item.rating_average.toFixed(1),
      String(item.rating_count), String(item.downloads), item.description, coverHash,
    ].join("\u001f"));
  }
  return new TextEncoder().encode(lines.join("\n"));
}
async function validSummary(raw, nowSecs) {
  if (!raw || typeof raw !== "object") return null;
  if (raw.version !== "db-vitrine/1") return null;
  if (typeof raw.public_key !== "string" || !HEX64.test(raw.public_key)) return null;
  if (typeof raw.signature !== "string" || !HEX128.test(raw.signature)) return null;
  if (!Number.isSafeInteger(raw.issued_at) || !Number.isSafeInteger(raw.expires_at)) return null;
  if (raw.expires_at <= nowSecs || raw.issued_at > nowSecs + 60) return null;
  if (raw.expires_at - raw.issued_at > 31 * 86400) return null;
  if (!Array.isArray(raw.items) || raw.items.length > MAX_ITEMS) return null;
  const items = [];
  for (const rawItem of raw.items) {
    const item = validItem(rawItem);
    if (!item) return null; // um item fora do formato derruba o resumo inteiro
    items.push(item);
  }
  const manifest = Array.isArray(raw.manifest)
    ? raw.manifest.filter((id) => typeof id === "string" && /^[A-Za-z0-9-]{1,160}$/.test(id)).slice(0, 8192)
    : [];
  const summary = {
    public_key: raw.public_key, issued_at: raw.issued_at,
    expires_at: raw.expires_at, items, manifest,
  };
  const payload = await summaryPayload(summary);
  const ok = await ed25519Verify(hexToBytes(raw.public_key), hexToBytes(raw.signature), payload);
  return ok ? summary : null;
}
async function mergeSummaries(board, nowSecs, officialKey) {
  const official = officialKey || OFFICIAL_FOUNDER_PUBLIC_KEY;
  const entries = Object.entries(board || {}).slice(0, MAX_SUMMARIES);
  const valid = [];
  for (const [id, raw] of entries) {
    if (!raw || raw.public_key !== official) continue;
    const summary = await validSummary(raw, nowSecs);
    if (summary) valid.push({ id, summary });
  }
  if (!valid.length) return { items: [], updatedAt: 0 };
  // Loja inteira paginada: o resumo-manifesto do fundador lista os
  // ids de pagina validos desta rodada. Pagina velha fora do
  // manifesto nao ressuscita item apagado. Sem manifesto (versao
  // antiga), vale o resumo mais novo, como antes.
  const withManifest = valid
    .filter((entry) => entry.summary.manifest && entry.summary.manifest.length)
    .sort((a, b) => b.summary.issued_at - a.summary.issued_at);
  let chosen;
  let updatedAt;
  if (withManifest.length) {
    const allowed = new Set(withManifest[0].summary.manifest);
    chosen = valid.filter((entry) => allowed.has(entry.id));
    if (!chosen.length) chosen = [withManifest[0]];
    updatedAt = withManifest[0].summary.issued_at;
  } else {
    const best = valid.sort((a, b) => b.summary.issued_at - a.summary.issued_at)[0];
    chosen = [best];
    updatedAt = best.summary.issued_at;
  }
  const byHash = new Map();
  for (const { summary } of chosen) {
    for (const item of summary.items) {
      const existing = byHash.get(item.hash);
      if (!existing || (!existing.cover && item.cover)) byHash.set(item.hash, item);
    }
  }
  return { items: Array.from(byHash.values()), updatedAt };
}

/* ---------- Tela ---------- */
const ICONS = { folder: "📁", archive: "🗜️", document: "📄", audio: "🎵", video: "🎬", image: "🖼️" };
function formatSize(bytes) {
  if (bytes < 1024) return bytes + " B";
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes / 1024, unit = 0;
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit++; }
  return value.toFixed(value >= 100 ? 0 : 1).replace(".", ",") + " " + units[unit];
}
function stars(rating) {
  if (rating === null) return "Sem avaliações ainda";
  const full = Math.round(rating);
  return "★".repeat(full) + "☆".repeat(5 - full) + " " + rating.toFixed(1).replace(".", ",");
}
let catalog = [];
function render() {
  const query = document.getElementById("busca").value.trim().toLowerCase();
  const category = document.getElementById("categoria").value;
  const order = document.getElementById("ordem").value;
  let items = catalog.filter((item) =>
    (!category || item.category === category) &&
    (!query || (item.title + " " + item.category_label).toLowerCase().includes(query)));
  items.sort((a, b) =>
    order === "rating" ? (b.rating_average ?? -1) - (a.rating_average ?? -1)
    : order === "title" ? a.title.localeCompare(b.title)
    : order === "size" ? a.size - b.size
    : b.downloads - a.downloads);
  const grade = document.getElementById("grade");
  grade.replaceChildren();
  for (const item of items) {
    const card = document.createElement("article");
    card.className = "card";
    const capa = document.createElement("div");
    capa.className = "capa";
    if (item.cover) {
      const img = document.createElement("img");
      img.src = item.cover;
      img.alt = "";
      img.loading = "lazy";
      capa.appendChild(img);
    } else {
      const icon = document.createElement("span");
      icon.className = "icone";
      icon.textContent = ICONS[item.kind] || "🎮";
      capa.appendChild(icon);
    }
    const corpo = document.createElement("div");
    corpo.className = "corpo";
    const titulo = document.createElement("div");
    titulo.className = "titulo";
    titulo.textContent = item.title;
    corpo.appendChild(titulo);
    if (item.category_label) {
      const selo = document.createElement("span");
      selo.className = "selo";
      selo.textContent = item.category_label;
      corpo.appendChild(selo);
    }
    const meta = document.createElement("div");
    meta.className = "meta";
    const linha1 = document.createElement("div");
    linha1.className = "estrelas";
    linha1.textContent = stars(item.rating_average) +
      (item.rating_count ? " (" + item.rating_count + ")" : "");
    const linha2 = document.createElement("div");
    linha2.textContent = formatSize(item.size) + " · " + item.downloads + " download(s)";
    meta.append(linha1, linha2);
    corpo.appendChild(meta);
    if (item.description) {
      const descricao = document.createElement("div");
      descricao.className = "descricao";
      descricao.textContent = item.description;
      corpo.appendChild(descricao);
    }
    card.append(capa, corpo);
    grade.appendChild(card);
  }
  document.getElementById("estado").textContent = items.length
    ? items.length + " item(ns) na loja"
    : "Nada encontrado com esse filtro.";
}
function fillCategories() {
  const select = document.getElementById("categoria");
  const current = select.value;
  const seen = new Map();
  for (const item of catalog) {
    if (item.category) seen.set(item.category, item.category_label || item.category);
  }
  select.replaceChildren(new Option("Todas as categorias", ""));
  for (const [value, label] of Array.from(seen).sort((a, b) => a[1].localeCompare(b[1]))) {
    select.appendChild(new Option(label, value));
  }
  select.value = current;
}
function showCatalog(items, updatedAt, offline) {
  catalog = items;
  fillCategories();
  render();
  const when = updatedAt
    ? new Date(updatedAt * 1000).toLocaleString("pt-BR")
    : "agora";
  document.getElementById("atualizado").textContent =
    (offline ? "Sem internet: mostrando o último catálogo visto. " : "") +
    "Catálogo atualizado em " + when + ".";
}
async function load() {
  try {
    // Manifesto primeiro (id legado do fundador), depois so as
    // paginas listadas: catalogo de 54 mil nao baixa o quadro
    // inteiro de uma vez nem traz pagina velha.
    const base = VITRINE_URL.replace(/vitrine\.json$/, "vitrine/");
    const headId = await sha256Hex("DB-VITRINE-ID/1\n" + OFFICIAL_FOUNDER_PUBLIC_KEY);
    let board = null;
    try {
      const headResponse = await fetch(base + headId + ".json", { cache: "no-store" });
      const head = headResponse.ok ? await headResponse.json() : null;
      if (head && Array.isArray(head.manifest) && head.manifest.length) {
        board = { [headId]: head };
        const ids = head.manifest.filter((id) => id !== headId).slice(0, MAX_SUMMARIES);
        for (let i = 0; i < ids.length; i += 16) {
          await Promise.all(ids.slice(i, i + 16).map(async (id) => {
            if (!/^[A-Za-z0-9-]{1,160}$/.test(id)) return;
            try {
              const r = await fetch(base + id + ".json", { cache: "no-store" });
              if (r.ok) board[id] = await r.json();
            } catch (_) { /* pagina faltando: resto da loja entra */ }
          }));
        }
      }
    } catch (_) { board = null; }
    if (!board) {
      const response = await fetch(VITRINE_URL, { cache: "no-store" });
      if (!response.ok) throw new Error("quadro respondeu " + response.status);
      board = await response.json();
    }
    const merged = await mergeSummaries(board, Math.floor(Date.now() / 1000));
    if (!merged.items.length) throw new Error("nenhum resumo válido");
    try {
      localStorage.setItem(CACHE_KEY, JSON.stringify(merged));
    } catch (_) { /* catálogo grande demais pro cache: segue sem guardar */ }
    showCatalog(merged.items, merged.updatedAt, false);
  } catch (_) {
    try {
      const cached = JSON.parse(localStorage.getItem(CACHE_KEY) || "null");
      if (cached && Array.isArray(cached.items) && cached.items.length) {
        showCatalog(cached.items, cached.updatedAt, true);
        return;
      }
    } catch (_) { /* sem cache */ }
    document.getElementById("estado").textContent =
      "Não consegui carregar a loja agora. Confira a internet e tente de novo.";
  }
}
if (typeof document !== "undefined") {
  document.getElementById("busca").addEventListener("input", render);
  document.getElementById("categoria").addEventListener("change", render);
  document.getElementById("ordem").addEventListener("change", render);
  let installPrompt = null;
  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    installPrompt = event;
    document.getElementById("instalar").hidden = false;
  });
  document.getElementById("instalar").addEventListener("click", async () => {
    if (!installPrompt) return;
    installPrompt.prompt();
    await installPrompt.userChoice;
    installPrompt = null;
    document.getElementById("instalar").hidden = true;
  });
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("sw.js").catch(() => {});
  }
  load();
}
if (typeof module !== "undefined") {
  module.exports = { ed25519VerifyPure, validSummary, mergeSummaries, summaryPayload, hexToBytes, OFFICIAL_FOUNDER_PUBLIC_KEY };
}
