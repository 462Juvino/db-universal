# Firebase grátis como servidor de encontro (bootstrap)

O Firebase (plano **Spark, grátis, sem cartão**) pode ser a porta de entrada
da rede: um quadro de anúncios assinados no Realtime Database. Cada
computador publica seu anúncio em `/rendezvous/<node_id>` e lê os anúncios
dos outros pra se encontrar; depois a conversa é direta PC-PC. O Firebase
**não guarda arquivos** e não decide nada — anúncio forjado é ignorado por
quem lê (assinatura Ed25519 + nonce + prova de trabalho leve + expiração
curta conferidos no nó).

Vários projetos Firebase de voluntários = vários bootstraps reserva: é só
adicionar as URLs na área **Servidores de encontro** da tela, junto dos
servidores `host:porta` e dos super peers.

## Passo a passo no console (5 minutos, sem cartão)

1. Entre em [console.firebase.google.com](https://console.firebase.google.com)
   com sua conta Google (a mesma do NatalZou serve; pode ser um projeto novo
   só pro DB Universal, ex.: `db-universal-encontro`).
2. **Criar projeto** → nome → pode desativar o Google Analytics → criar.
   Confirme que o plano é **Spark** (grátis). Se pedir cartão, pare: não precisa.
3. No menu, **Build → Realtime Database → Criar banco de dados** → escolha a
   região (ex.: `us-central1` ou a mais perto) → **iniciar em modo bloqueado**
   (locked mode). Nunca deixe em modo de teste aberto.
4. Aba **Regras**: apague o conteúdo e cole o arquivo
   [`firebase/database.rules.json`](database.rules.json) deste repositório
   inteiro. Clique em **Publicar**.
5. Copie a URL do banco (algo como
   `https://db-universal-encontro-default-rtdb.firebaseio.com`).
6. No DB Universal, área **Servidores de encontro** → cole a URL → **Testar**
   (deve responder online) → **Adicionar servidor**. Pronto: seu PC já se
   registra nesse quadro e encontra os outros por ele.

## O que as regras fazem (expulsar engraçadinho)

- Leitura pública **só** dos anúncios em `/rendezvous` (é o quadro de avisos);
  o resto do banco é fechado (`.read/.write: false` na raiz).
- Escrita **só no caminho do próprio `node_id`**, com formato validado:
  versão certa, chave/assinatura/nonce nos tamanhos certos, candidatos e
  conteúdos limitados, nenhum campo extra.
- **Expiração obrigatória e curta**: anúncio vale no máximo 10 minutos;
  anúncio vencido pode ser apagado por qualquer um (limpeza), anúncio vivo
  de outra pessoa **não** pode ser apagado nem sobrescrito fora do formato.
- Sem escrita em massa: não existe caminho pra escrever vários anúncios de
  uma vez nem fora de `/rendezvous/<node_id>`.

E mesmo se alguém passar pelas regras, os nós ignoram: assinatura que não
confere, prova de trabalho errada, anúncio expirado, `node_id` fora do
caminho, nó em quarentena local (abusivo repetido) e nó na **lista de
banidos assinada pela governança** (`data/banlist.json`, servida em
`/api/v1/banlist` pra propagar entre nós).

## App Check e alertas (grátis)

- **App Check**: em Build → App Check, registre o app e deixe primeiro em
  **monitoramento** (não force de imediato: clientes REST sem token de
  atestação seriam barrados e a rede pararia de se encontrar). As regras
  acima + assinatura são a defesa principal; App Check é camada extra
  quando houver um cliente com atestação.
- **Alertas de uso**: em Configurações do projeto → Uso e faturamento,
  acompanhe leituras/conexões; no Spark não há cobrança surpresa — ao bater
  o limite, o serviço pausa até o próximo ciclo (sem cartão, sem dívida).
- Não compartilhe a chave de conta de serviço nem coloque credencial
  nenhuma no repositório: o quadro funciona sem login, só com as regras.

## Limites honestos do Spark

- Realtime Database Spark: **100 conexões simultâneas**, 1 GB guardado e
  10 GB/mês de download (confira os números atuais no console). Por isso o
  DB usa **leitura sob demanda** (sem conexão permanente) e anúncios curtos
  que expiram em 10 minutos: cada anúncio tem poucos KB.
- Se a rede crescer e o quadro ficar pequeno, a saída é a de sempre: mais
  bootstraps de voluntários + super peers (os próprios PCs apresentando),
  sem depender de um Firebase só.
- O Firebase vê os anúncios (endereços candidatos e hashes de conteúdo):
  é um quadro público de apresentação, não um cofre. Arquivos nunca passam
  por ele.
