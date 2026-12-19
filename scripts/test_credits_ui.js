"use strict";
/* Créditos na tela: custo pra baixar, ganho ajudando a servir,
   saldo/falta no detalhe e estimativa antes de subir.
   Regra real: 1 crédito por pedaço de 1 MiB (baixar gasta,
   entregar rende, Pro em dobro, sem saldo = fila lenta).
   Rode: node scripts/test_credits_ui.js */
const fs = require("fs");
const path = require("path");
const html = fs.readFileSync(path.join(__dirname, "..", "ui", "index.html"), "utf8");
const begin = html.indexOf("// CREDIT-UI-BEGIN");
const end = html.indexOf("// CREDIT-UI-END");
if (begin < 0 || end < 0) throw new Error("bloco de créditos não encontrado na UI");
const src = html.slice(begin, end);
const api = new Function(src + ";return {creditChunksForSize,creditMath,creditPanelHtml,stagedCreditText};")();

function assert(cond, label) {
  if (!cond) throw new Error("FALHOU: " + label);
  console.log("ok -", label);
}
const MiB = 1024 * 1024;
assert(api.creditChunksForSize(0) === 0, "arquivo vazio = 0 pedaços");
assert(api.creditChunksForSize(1) === 1, "1 byte = 1 pedaço");
assert(api.creditChunksForSize(MiB) === 1, "1 MiB exato = 1 pedaço");
assert(api.creditChunksForSize(MiB + 1) === 2, "1 MiB + 1 byte = 2 pedaços");
assert(api.creditChunksForSize(197 * 1024 * MiB) === 197 * 1024, "pasta gigante conta por pedaço");

const pobre = { balance: 30, pro: { active: false, credit_multiplier: 1 } };
const m = api.creditMath(100, pobre);
assert(m.cost === 100 && m.missing === 70 && m.spendsNow === 30, "custo 100, saldo 30, faltam 70, gasta só 30");
assert(m.earnPerFullDownload === 100, "servir o arquivo inteiro rende 100");

const rico = { balance: 500, pro: { active: false, credit_multiplier: 1 } };
assert(api.creditMath(100, rico).missing === 0, "saldo cobre: falta 0");

const pro = { balance: 0, pro: { active: true, credit_multiplier: 2 } };
const mp = api.creditMath(100, pro);
assert(mp.earnPerFullDownload === 200 && mp.proActive, "Pro ganha em dobro servindo");

const panel = api.creditPanelHtml({ chunks: 100 }, pobre);
assert(panel.includes("100 crédito(s)") && panel.includes("30 crédito(s)"), "painel mostra custo e saldo");
assert(panel.includes("Faltam 70 crédito(s)"), "painel diz quanto falta");
assert(panel.includes("fila lenta") && panel.includes("nunca é bloqueado"), "painel explica fila lenta sem bloquear");
assert(panel.includes("atenda um pedido (+10 créditos)"), "painel diz como ganhar");
const panelPro = api.creditPanelHtml({ chunks: 100 }, pro);
assert(panelPro.includes("200 crédito(s)") && panelPro.includes("frente da fila"), "painel Pro: dobro e frente da fila");
const panelOk = api.creditPanelHtml({ chunks: 100 }, rico);
assert(panelOk.includes("Seu saldo cobre"), "painel com saldo suficiente confirma");

const staged = api.stagedCreditText(50 * MiB, 1, pobre, false);
assert(staged.includes("subir não paga na hora"), "estimativa avisa que upload não paga na hora");
assert(staged.includes("50 crédito(s)"), "estimativa: 50 MiB rende/custa 50");
assert(staged.includes("Seu saldo agora"), "estimativa mostra saldo junto");
const stagedFolder = api.stagedCreditText(3 * MiB, 1, pobre, true);
assert(stagedFolder.includes("mais ou menos"), "pasta: estimativa marcada como aproximada");

assert(html.includes("creditPanelHtml(item,creditInfo)"), "detalhe do item usa o painel");
assert(html.includes('id="stagedCredits"'), "tela Adicionar tem linha de créditos");
assert(html.includes("stagedCreditText(summary.totalBytes"), "estimativa ligada ao item preparado");
console.log("CREDITS_UI_OK");
