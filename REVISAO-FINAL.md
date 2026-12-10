# DB Universal — Revisão final

## Estado

- Núcleo P2P autenticado, persistente e com failover: aprovado.
- Auditoria, reparo e manutenção de réplicas: aprovados.
- Quarentena de peers e guardiões de segurança: aprovados.
- Regressão consolidada: `55 passed` e `FINAL_VALIDATION=OK`.
- Fases 0–6 concluídas tecnicamente; Fase 7 em revisão de governança e lançamento controlado.
- Modelo inicial de ameaças e critérios de reversão registrado em `THREAT-MODEL.md`.
- Política de release/atualização em `RELEASE-POLICY.md` e resposta a incidentes em `INCIDENT-RESPONSE.md`.
- Árvore limpa de entrega preparada e validada sem estado privado, `target` ou chaves.
- Gate de lançamento controlado registrado em `LAUNCH-GATE.md`.
- Decisão de manter infraestrutura externa fora do núcleo registrada em a decisão de manter recursos monetários fora do núcleo.
- Arquitetura de governança assinada, votação, tombstones e pontos registrada em `GOVERNANCE-ARCHITECTURE.md`.
- Primeiro componente executável de governança implementado: criação/verificação de políticas assinadas e rejeição de adulteração.
- Quórum real M/N implementado com assinaturas distintas; `policy-sign` adiciona aprovações e a verificação rejeita política incompleta.
- Tombstone assinado implementado para despublicação verificável sem prometer apagar cópias já baixadas.
- Propostas e votos assinados implementados com prazo, quórum e rejeição de duplicidade.
- Débito de pontos implementado com assinatura, idempotência e proteção contra saldo negativo.

## Antes da entrega

- Executar `scripts/final_validation.sh`.
- Gerar árvore com `scripts/prepare_delivery_tree.sh`.
- Confirmar `EXPORT_SAFETY=OK` e `RELEASE_READINESS=OK` na árvore limpa.
- Não incluir `node-identity.json`, `peers.json`, `peer-quarantine.json`, chaves ou `target`.

## Pendências conscientes

- UDP pode ser substituído por mDNS/Kademlia em uma etapa futura.
- Revisão independente de segurança/governança ainda é recomendada.
- Política formal de licenças/conteúdo e assinatura de releases ainda precisam ser definidas.
- Operação pública continua condicionada a responsável de release e revisão independente.
- carteira, pagamentos e recompensas monetárias continua fora do núcleo e só deve ser avaliado após aprovação explícita.

## Decisão atual

O núcleo e a preparação técnica estão concluídos. A exportação final permanece aguardando autorização e o limite de créditos definido pelo usuário.


## Fechamento de conta e interface

- Bootstrap de contas assinado implementado e testado: a primeira conta é ADM geral; se já existe ADM, nenhum segundo ADM é criado automaticamente e o responsável é informado.
- `accounts.json` contém apenas estado público assinado, mas é específico da instalação e permanece fora da entrega limpa junto com identidades, peers e quarentena.
- UI WebDev validada em preview com dashboard, observabilidade dos quatro endpoints, governança, pontos, limites, contas/ADM e modo seguro offline.
- A UI não executa exclusão, reparo, gasto, alteração de política ou elevação de privilégio; ações sensíveis continuam dependentes do núcleo assinado.


## API somente leitura

A API planejada para terceiros foi implementada e versionada em `/api/v1`, com contrato documentado em `API-READONLY.md`. Ela oferece downloads de chunks e metadados somente por `GET`, respostas assinadas e bloqueio explícito de métodos de escrita. A regressão entre processos passou com `API_READONLY_REGRESSION=OK`; a UI foi atualizada para consumir essas rotas.
