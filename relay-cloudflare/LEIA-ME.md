# Relay WSS do DB Universal (caminho reserva)

Servidorzinho na porta 443 que repassa a conversa entre dois PCs
que não conseguem se falar direto (NAT simétrico, CGNAT, firewall).
Os dois conectam **pra fora** — ninguém precisa mexer no roteador.
Ele não guarda arquivo nenhum e não consegue forjar conversa: a
entrada exige a assinatura da conta e o protocolo do DB é conferido
de ponta a ponta pelos computadores.

## Publicar (grátis, sem cartão) — um passo só do dono

1. Criar conta grátis em https://dash.cloudflare.com/sign-up
   (não pede cartão no plano Free).
2. Publicar este Worker. Jeito mais simples, sem instalar nada:
   no painel, **Workers & Pages → Create → Worker**, colar o
   conteúdo de `worker.js`, e em **Settings → Bindings** adicionar
   um Durable Object chamado `RELAY_ROOM` com a classe `RelayRoom`
   (backend SQLite). Ou, com Node instalado:
   `npx wrangler deploy` dentro desta pasta.
3. O endereço fica tipo `db-universal-relay.<sua-conta>.workers.dev`.
   Passar esse endereço pra entrar no programa como relay padrão
   (enquanto isso, dá pra testar com a variável
   `DB_UNIVERSAL_WSS_RELAYS=db-universal-relay.<sua-conta>.workers.dev`).

## Limites honestos do plano grátis

- Workers Free: 100 mil pedidos/dia e teto diário de duração dos
  Durable Objects. Estourou, o relay para até o dia seguinte —
  **nunca vira cobrança** no plano Free.
- Por isso o relay é **reserva**: direto e super peer vêm primeiro.
  Cada sessão tem teto de 512 MB e 30 min (arquivo gigante vai
  pelo caminho direto, não pelo reserva).
- Quem opera o relay vê endereços IP e volume de tráfego, mas não
  o conteúdo útil da conversa (protocolo assinado do DB).
