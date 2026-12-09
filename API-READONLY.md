# API somente leitura — DB Universal

A API HTTP somente leitura permite que a UI e terceiros consultem metadados, disponibilidade, provas e chunks de um nó. Todas as respostas carregam `X-DB-Protocol`, `X-DB-Node-ID`, `X-DB-Public-Key`, `X-DB-Request-ID` e `X-DB-Signature`. A assinatura é Ed25519 e cobre o caminho, o request ID e o corpo da resposta.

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
| `GET` | `/api/v1/chunks/{index}` | Chunk binário verificado pelo hash do manifesto |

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
