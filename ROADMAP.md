# DB Universal — Roadmap econômico

O pacote original não fixa um número único de fases. Para execução controlada, o projeto
será acompanhado em nove fases numeradas de 0 a 8.

## Fase 0 — Núcleo verificável

**Status: concluída.**

Chunking, manifesto, hashes, Merkle root, transporte local, retomada, múltiplos peers, fallback, identidade, limites e testes.

## Fase 1 — Protocolo P2P

**Status: concluída tecnicamente.**

Versão do protocolo, handshake, identidade vinculada ao peer, mensagens enquadradas, timeouts, limites e descoberta mais robusta.

## Fase 2 — Armazenamento distribuído

**Status: concluída tecnicamente.**

Persistência de disponibilidade, replicação verificada, retomada entre sessões, prova de armazenamento, recuperação após falhas e failover foram validados localmente.

## Fase 3 — Cliente e operação

**Status: concluída tecnicamente.**

CLI estável, configuração, observabilidade, UX mínima, empacotamento e testes em máquinas/processos separados.

## Fase 4 — Economia local e auditoria

**Status: núcleo local concluído; infraestrutura externa bloqueada.**

Livro-caixa local, pontos sem valor, provas de armazenamento, contestação, limites,
recuperação de identidade e testes de ataques. Nenhum contrato, token ou transação foi
implementado.

Documento inicial: `FASE4-ECONOMIA.md`. O subbloco local de pontos, persistência,
tetos e auditoria independente foi implementado; infraestrutura externa continua bloqueada.

## Fase 5 — Protocolo P2P persistente

**Status: concluída tecnicamente.**

Sessões P2P persistentes estão implementadas: enquadramento, handshake,
autenticação, replay protection, PING/PONG, GET_MANIFEST, GET_CHUNK, retomada,
persistência, failover e limites foram validados localmente. O servidor principal já autodetecta o enquadramento binário
na mesma porta, e `download`/`replicate` tentam P2P antes do fallback legado.
O download P2P agora persiste o `P2pChunkAssembler` após cada chunk e reconecta até
cinco vezes, solicitando apenas os índices ainda ausentes.
Peers descobertos, catalogados ou fornecidos em lista passam por verificação de
identidade no handshake; falhas avançam para o próximo candidato antes do fallback
legado, com failover validado em processos separados.
O protocolo também possui `GET_STATUS/STATUS` autenticado para auditar manifesto,
disponibilidade e prova de armazenamento; `replicate` exige essa validação antes de
tratar o peer como fonte completa.
Cada auditoria usa nonce único e vincula a resposta à sessão e ao `request_id`,
impedindo reutilização de status assinado fora do desafio original.
O lote também possui `scripts/test_phase5.sh`, que concentra a regressão unitária e
os cenários entre processos para acelerar os próximos ciclos sem perder qualidade.
A Fase 6 foi concluída no núcleo: `replicate discover` audita múltiplos peers,
seleciona apenas réplicas completas e usa a lista aprovada para failover durante a transferência.
O comando `audit-replicas` verifica periodicamente múltiplos armazenamentos locais e
classifica réplicas degradadas em relatório atômico, sem esconder falhas individuais.
O comando `repair-replica` recupera uma réplica degradada a partir de fonte verificada
usando staging, validação e troca atômica, sem publicar uma cópia parcialmente escrita.
O comando `repair-from-peers` estende a mesma política para a rede: audita peers,
usa failover autenticado, baixa em staging e só substitui a réplica após verificação.
Falhas totais ou troca interrompida não deixam staging/backup órfãos e preservam o
destino anterior, cobrindo o rollback operacional da recuperação distribuída.
O comando `maintain-replica` fecha o ciclo operacional: audita, decide se precisa
reparar, usa failover remoto quando necessário e registra a saúde final.
O comando `maintain-replicas` aplica a mesma política em lote, continua após falhas
individuais e só encerra com sucesso quando o relatório agregado não possui degradadas.
O comando `audit-peers` fornece observabilidade remota agregada, separando peers
saudáveis de indisponíveis sem interromper a coleta.
Peers que falham na auditoria entram em quarentena temporária persistente, com
expiração e motivo, e deixam de ser selecionados automaticamente pela descoberta
ou catálogo até que a janela expire.
O executor `scripts/test_phase6.sh` consolida todos os fluxos de rede, auditoria,
reparo e manutenção para acelerar ciclos futuros com uma validação única.
Com a regressão consolidada aprovada, o núcleo da Fase 6 está concluído e a Fase 7
foi iniciada com quarentena temporária e políticas de confiança para peers.
O guardião de exportação bloqueia automaticamente estado de identidade, catálogo,
quarentena e chaves privadas; a exportação continua deliberadamente não executada.
O `security-check` valida a configuração operacional antes da inicialização e rejeita
limites perigosos ou identidade inválida.
Os guardiões da Fase 7 possuem regressão única em `scripts/test_phase7_guards.sh`.
O verificador `scripts/check_release_readiness.sh` confirma arquivos essenciais,
formatação e testes antes do empacotamento autorizado.
Essa verificação é estrita: estado privado faz a árvore falhar; a entrega só passa
quando executada sobre uma cópia limpa do código.
`prepare_delivery_tree.sh` automatiza essa cópia validada, removendo também artefatos
de compilação; ele prepara a entrega sem publicar ou exportar o pacote final.
A cópia preparada já executa a regressão completa da Fase 6 antes de ser considerada
pronta, reduzindo o risco de uma entrega limpa divergir da árvore de desenvolvimento.
`final_validation.sh` reúne todos esses passos em um único fechamento repetível.
`REVISAO-FINAL.md` concentra os critérios de revisão e entrega, mantendo explícitas
as pendências opcionais sem iniciar infraestrutura externa ou exportação antes da autorização.
A auditoria estática `scripts/static_security_audit.sh` também roda em árvore limpa
e bloqueia segredos literais, chaves privadas ou estado local na entrega.

**Conclui quando:** dois ou mais nós retomam sessões, replicações e falhas sem
perder integridade; mensagens inválidas, replay e peers falsos são rejeitados.

## Fase 6 — Rede distribuída operacional

**Status: concluída tecnicamente.**

Esses itens foram implementados no núcleo; testes entre processos e regressão
consolidada cobrem descoberta, seleção de réplicas, auditoria, quotas, observabilidade
e recuperação. Escala real em máquinas independentes permanece validação de lançamento.

**Conclui quando:** a rede tolera entrada/saída de nós, falhas, duplicidade,
corrupção e recuperação sem depender de um servidor central.

## Fase 7 — Segurança, governança e lançamento controlado

**Status: iniciada — guardiões e prontidão concluídos; lançamento controlado pendente.**

Auditoria independente, modelo de ameaças, política de atualização, recuperação
de chaves, contestação operacional, privacidade, licenças, empacotamento e plano
de lançamento. O modelo inicial está em `THREAT-MODEL.md`, a política operacional
em `RELEASE-POLICY.md` e a resposta a incidentes em `INCIDENT-RESPONSE.md`;
auditoria independente, política jurídica/licenças e assinatura formal de releases
continuam pendentes.

**Conclui quando:** riscos técnicos, legais e operacionais têm responsáveis,
procedimentos testados e critérios de reversão.

## Fase 8 — carteira, pagamentos e recompensas monetárias opcional

**Status: não aprovada; não iniciar automaticamente.**

A decisão e os pré-requisitos estão registrados em a decisão de manter recursos monetários fora do núcleo; a
arquitetura de governança assinada, votação, tombstones e pontos está em
`GOVERNANCE-ARCHITECTURE.md`.

O núcleo executável já possui políticas M/N, propostas e votos com prazo,
tombstones assinados e débito idempotente de pontos, todos cobertos pelos gates.

Somente após aprovação explícita: definir token, contratos, emissão, governança,
custódia, taxas, auditoria de código e migração. A rede básica deve continuar
funcionando sem carteira, infraestrutura externa ou pagamento.

**Conclui quando:** contratos auditados e testnet validada sem alterar o núcleo
gratuito e sem transformar pontos locais em dinheiro automaticamente.

## Regra de avanço

Cada fase só avança quando seus testes essenciais passam. O núcleo das Fases 0–6
está concluído; a Fase 7 está em revisão de governança e lançamento controlado.
infraestrutura externa e geração visual ficam bloqueadas, evitando consumir créditos antes da
validação e autorização do núcleo.


## Fechamento técnico atual

O bootstrap local de contas foi concluído: `account-create` valida identidades Ed25519, cria a primeira conta como `ADM geral`, mantém exatamente um ADM por registro assinado e, quando outro nó tenta criar privilégios, informa o ADM existente sem criar um segundo. Contas posteriores autorizadas pelo ADM são criadas como `usuario`; `account-status` valida e exibe o registro. `accounts.json` é estado local e fica fora da árvore de entrega.

A UI `DB Universal Control` está funcional em preview, com leitura agregada de `/diagnostics`, `/status`, `/metrics` e `/availability`, modo seguro offline, painel de governança/pontos/limites, controles operacionais descritivos e orientação de bootstrap de conta. A UI não acessa segredos nem substitui assinaturas do núcleo.


## API somente leitura

A etapa planejada de API foi concluída no núcleo. A interface versionada `/api/v1` entrega somente leitura de manifesto, metadados, disponibilidade, prova de armazenamento, métricas, diagnóstico e chunks. O contrato está em `API-READONLY.md`; a UI usa as rotas versionadas e o teste entre processos está em `scripts/test_api_readonly.sh`.
