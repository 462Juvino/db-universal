# DB Universal — Gate de lançamento controlado

## Aprovado

- Núcleo Rust e CLI funcionais.
- Fases 0–6 concluídas tecnicamente.
- Protocolo P2P autenticado com retomada, failover e anti-replay.
- Auditoria, reparo, manutenção e quarentena de réplicas.
- Guardiões de segurança e exportação.
- Modelo de ameaças, política de release e resposta a incidentes.
- Árvore limpa validada sem estado privado.
- `55 passed`, `STATIC_SECURITY_AUDIT=OK`, `RELEASE_READINESS=OK` e
  `FINAL_VALIDATION=OK`.

## Antes de publicação pública

1. Revisão independente de segurança e governança.
2. Definição formal de licenças, catálogo, denúncias e remoção de conteúdo.
3. Definição do responsável por releases e incidentes.
4. Assinatura/verificação formal dos releases.
5. Teste em máquinas independentes fora do sandbox.
6. Autorização explícita para gerar e distribuir o pacote final.

## Fora deste gate

carteira, pagamentos e recompensas monetárias, carteira, pagamentos e recompensas monetárias não são necessários
para este lançamento e permanecem bloqueados pela decisão em a decisão de manter recursos monetários fora do núcleo.

## Critério de bloqueio

Qualquer falha de assinatura, integridade, replay, rollback, isolamento de segredo,
quarentena ou regressão impede publicação e exige retorno à versão anterior.


## Contas e interface

O bootstrap de instalação deve executar a primeira conta por `account-create`; ela recebe `ADM geral` somente quando o registro está vazio. Registros existentes são validados criptograficamente, e uma tentativa de duplicar ADM é informada e não aplicada. `accounts.json` nunca deve ser incluído no pacote de entrega.

A UI Control está validada em preview e opera como observadora/preparadora: consulta somente endpoints do nó, mantém modo seguro offline e não bypassa assinaturas do núcleo. A publicação pública continua sujeita aos itens independentes acima.


## API somente leitura

A API de integração para terceiros está implementada em `/api/v1` e documentada em `API-READONLY.md`. O gate exige que suas respostas continuem assinadas, que chunks respeitem quotas/janelas de contribuição e que métodos de escrita permaneçam rejeitados. A regressão oficial é `scripts/test_api_readonly.sh`.


## Governança do fundador e conselho

A operação inicial deve registrar o criador como ADM master fundador, manter a chave privada fora da entrega e permitir a criação do conselho inicial. Antes da operação pública, a transição para modo conselho deve estar registrada, com pelo menos três conselheiros e quórum N-1 para entrada, remoção, troca de chaves e mudanças globais. A especificação está em `NETWORK-GOVERNANCE.md`.
