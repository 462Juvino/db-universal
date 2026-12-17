# API somente leitura — DB Universal

A API HTTP somente leitura permite que a UI e terceiros consultem metadados, disponibilidade, provas e chunks de um nó. Todas as respostas carregam `X-DB-Protocol`, `X-DB-Node-ID`, `X-DB-Public-Key`, `X-DB-Request-ID` e `X-DB-Signature`. A assinatura é Ed25519 e cobre o caminho completo (com query), o request ID e o corpo da resposta.

## Rotas versionadas

| Método | Rota | Retorno |
|---|---|---|
| `GET` | `/api/v1/health` | Estado mínimo do nó |
| `GET` | `/api/v1/metadata` | Manifesto, disponibilidade e prova de armazenamento |
| `GET` | `/api/v1/manifest` | Manifesto e hashes do conteúdo |
| `GET` | `/api/v1/availability` | Chunks disponíveis e Merkle root |
| `GET` | `/api/v1/storage-proof` | Prova determinística de armazenamento |
| `GET` | `/api/v1/metrics` | Contadores operacionais |
| `GET` | `/api/v1/diagnostics` | Diagnóstico consolidado |
| `GET` | `/api/v1/catalog` | Arquivos compartilhados por este nó |
| `GET` | `/api/v1/chunks/{index}` | Chunk binário verificado pelo hash do manifesto; aceita `?content_hash=` para arquivos adicionados pela tela |
| `GET` | `/api/v1/sync?have=...` | Pacote incremental de sincronização entre nós (governança/votos, catálogo/capas, banidos, chat geral, recibos de crédito e notas — tudo assinado; só registros que quem pede ainda não tem) |
| `GET` | `/api/v1/banlist` | Lista de banidos geral assinada pela governança |
| `GET` | `/api/v1/item-meta` / `/api/v1/cover` | Capa/descrição assinadas de um item (`?content_hash=`) |
| `GET` | `/api/v1/chat` | Chat geral + moderação assinados (gossip) |

As rotas legadas `/manifest`, `/chunk/{index}`, `/status`, `/metrics`, `/diagnostics`, `/availability` e `/storage-proof` permanecem para compatibilidade local. A API versionada é a interface recomendada para integrações novas.

## Segurança e limites

A API não possui endpoints de criação, alteração, exclusão, reparo, governança, pontos ou upload. `GET` é o único método aceito para leitura; `OPTIONS` é aceito apenas para preflight. Outros métodos retornam `405 Method Not Allowed` e não alteram estado. CORS é limitado a leitura (`GET, OPTIONS`).

O endpoint de chunks respeita as quotas e a janela de contribuição configuradas no nó. A validação criptográfica do conteúdo deve usar o `chunk_hashes` do manifesto e a assinatura HTTP da resposta. A API não expõe chave privada, identidade secreta, catálogo local, quarentena ou livro-caixa.

## Exemplo

```bash
curl -i \
  -H 'X-DB-Request-ID: consulta-1' \
  http://127.0.0.1:7000/api/v1/metadata

curl -i \
  -H 'X-DB-Request-ID: consulta-2' \
  http://127.0.0.1:7000/api/v1/chunks/0
```

A API fornece transporte e metadados; autorização de distribuição, política de conteúdo, licenças e decisões de despublicação continuam sob governança assinada e revisão operacional.

## Controle local (separado da API pública)

A tela do dono do computador usa rotas `/local/v1/*`, que **não** fazem parte da API pública acima:

| Método | Rota | Uso |
|---|---|---|
| `GET` | `/local/v1/status` | RAM do processo (quando o sistema informa), disco usado pela pasta `data/`, espaço livre no disco, limite, pausa, total enviado |
| `POST` | `/local/v1/pause` / `/local/v1/resume` | Pausa/retoma o compartilhamento (pedaços HTTP e P2P e descoberta) |
| `POST` | `/local/v1/settings` | Salva o limite de disco em `data/local-settings.json` |
| `POST` | `/local/v1/upload/begin` | Começa um envio em partes (`{name, size}`); sem teto de tamanho — recusa antes se não couber no disco/limite |
| `POST` | `/local/v1/upload/part?upload_id=&offset=` | Recebe uma parte (até 8 MiB); parte interrompida não é aplicada, retoma do `received` |
| `GET` | `/local/v1/upload/status?upload_id=` | Quanto já foi recebido (retomada) |
| `POST` | `/local/v1/upload/finish?upload_id=` | Fecha, confere manifesto/hash e coloca no catálogo |
| `POST` | `/local/v1/upload/cancel?upload_id=` | Cancela e limpa o staging |
| `POST` | `/local/v1/upload?name=arquivo` | Envio antigo em uma requisição só (compatibilidade, também sem teto; usa o dobro de disco no processo) |
| `POST` | `/local/v1/rate` | Avalia um arquivo com 1–5 estrelas; registro assinado Ed25519 pela identidade do nó, uma avaliação por identidade/arquivo, trocável |
| `POST` | `/local/v1/download-complete` | Conta um download concluído nesta tela |

O catálogo (`GET /api/v1/catalog`) expõe por arquivo `rating_average`, `rating_count`, `my_rating`, `downloads`, `downloads_local` e `downloads_served`. Downloads são só os observados por este nó: concluídos na tela local mais os servidos por completo a peers (HTTP não-loopback ou P2P, contados quando o peer recebeu todos os pedaços); não é um total global da rede. Notas e contagens persistem em `data/local-stats.json`; avaliação com assinatura inválida é descartada na leitura.

Proteções: só aceita conexão do próprio computador (loopback), `Host` local e origem local/arquivo — um site aberto no navegador não consegue controlar o nó. A API pública `/api/v1/*` continua somente leitura, assinada, com escrita retornando `405`.
