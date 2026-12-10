# DB Universal — Status de Continuidade

Data: 2026-10-17

## Pronto e validado

- Projeto Rust inicializado com `Cargo.lock`;
- chunking de 1 MiB;
- manifesto JSON;
- SHA-256 por chunk e arquivo;
- Merkle Root;
- validação estrutural e criptográfica do manifesto;
- servidor TCP/HTTP mínimo;
- quatro workers de download;
- retomada atômica por `.part` e `.state.json`;
- descoberta UDP multicast assinada;
- múltiplos peers e fallback;
- identidade persistente Ed25519 (`node_id` + chave pública);
- handshake com versão, `node_id` e chave pública;
- respostas HTTP assinadas e verificadas;
- catálogo de peers com TTL de 5 minutos;
- timeout, limite de resposta e limite de conexões;
- rejeição de chunk adulterado;
- disponibilidade persistente em `availability.json`;
- rota assinada `/availability`;
- prova determinística de armazenamento em `/storage-proof`;
- validação cruzada de manifesto, disponibilidade, Merkle Root e hash da prova;
- comando `replicate` com pré-validação criptográfica;
- comando `verify` para auditoria de pacote local;
- failover de replicação entre múltiplos peers.
- configuração JSON opcional do servidor (`bind`, `delay_ms`, `identity`).
- inspeção remota consolidada (`/diagnostics` e `inspect`), com status e métricas.
- catálogo `peers.json` persistido atomicamente.
- build de release reproduzível com `scripts/build_release.sh`.
- binário release validado em processos separados com inspeção e download.
- teste release usa porta dinâmica e recompila o binário antes da execução.
- suíte única `scripts/test_all.sh` para regressão econômica completa.
- quota configurável de armazenamento, conexões, memória e upload;
- janela opcional de contribuição em UTC;
- modo desligado que não inicia o servidor nem abre rede;
- modo normal não depende de ociosidade do PC: opera com os limites definidos.
- perfis `economico`, `padrao`, `colaborador` e `personalizado`;
- teste de regressão confirma que o modo desligado não abre nenhuma porta.

## Estado das fases

- Fase 0: concluída;
- Fase 1: núcleo P2P e identidade criptográfica validados;
- Fase 2: concluída tecnicamente em ambiente local;
- Fase 3: concluída tecnicamente, incluindo configuração, observabilidade, operação e release.
- Fase 4: núcleo econômico local concluído; infraestrutura externa permanece bloqueada.
- Fase 5: núcleo concluído e coberto pela regressão consolidada.
- Fase 5 iniciada: enquadramento binário `DBP2P/1` com limite máximo de 8 MiB e rejeição de quadros vazios ou oversized.
- handshake de sessão `db-p2p/1` definido com nonce, vínculo `node_id`/chave pública e assinatura Ed25519; ainda isolado do transporte legado.
- handshake agora é serializado em quadro binário validado antes de ser aceito; sem abertura de porta nova.
- sessão loopback entre dois endpoints locais validada com handshake assinado e porta efêmera.
- endpoint rejeita handshake adulterado com `node_id` incompatível, sem aceitar a sessão.
- registro de sessões deriva `session_id` do handshake e aceita cada sessão somente uma vez durante a execução.
- sessões aceitas expiram após 15 minutos em relógio monotônico e são removidas antes de nova aceitação.
- mensagem `GOODBYE` assinada implementada para encerramento explícito; motivo adulterado é rejeitado.
- máquina de estados impede encerramento antes do handshake e qualquer encerramento repetido.
- `PING` assinado só é aceito em sessão `ESTABLISHED` e é rejeitado após `CLOSED`.
- `PING` agora é serializado e lido como mensagem tipada dentro do quadro P2P.
- ciclo `PING/PONG` assinado validado entre dois endpoints locais com identidades distintas.
- sequência de `PING` é monotônica por sessão; repetição ou número menor é rejeitado.
- `PONG` só é aceito se assinado por identidade válida, pertencer à sessão estabelecida e corresponder à sequência esperada.
- requisição `GET_MANIFEST` assinada criada; só é aceita em sessão estabelecida e com `request_id` íntegro.
- resposta `MANIFEST` assinada implementada, vinculada à sessão, ao `request_id` e a manifesto estruturalmente válido.
- `GET_CHUNK` e `CHUNK_RESPONSE` implementados com vínculo de sessão/requisição, limite de 1 MiB e verificação SHA-256 antes da aceitação.
- GET_CHUNK e CHUNK_RESPONSE agora trafegam em quadros binários e foram testados entre dois endpoints locais.
- montagem incremental de múltiplos chunks implementada; falha permite retomada, duplicatas não avançam o estado e o hash final é obrigatório.
- estado de montagem persistido atomicamente, restaurável após reinicialização e rejeitado quando contém chunk adulterado.
- interrupção de conexão entre endpoints, reconexão e conclusão a partir do estado persistido validadas em teste integrado.
- montador planeja índices faltantes, aceita chunks fora de ordem, rejeita oversized/adulterados e permite failover lógico entre peers.
- sessões mantêm estados e transferências isolados; limite de 4 transferências ativas e limpeza completa após expiração.
- leases de transferência expiram em 10 minutos, podem ser cancelados e liberam capacidade sem vazamento de contadores.
- montador limita manifests a 1.000.000 chunks e dados acumulados a 64 MiB, inclusive durante restauração persistida.
- tamanho esperado do arquivo pode ser fixado no montador; progresso só é persistido após hash do chunk e tamanho final também é conferido.
- transporte de chunks valida assinatura em cada leitura/escrita e rejeita reutilização do mesmo `request_id` na sessão.
- `GOODBYE` cancela imediatamente transferências ativas da sessão, evitando uso de capacidade após encerramento.
- conexão autenticada reutilizável implementada com validação do peer e retry limitado após desconexão.
- conexão reutilizável agora executa fluxo completo `PING → PONG → GOODBYE` com sessão autenticada.
- conexão reutilizável também executa `GET_MANIFEST → MANIFEST → GET_CHUNK → CHUNK_RESPONSE` com validação criptográfica.
- download multi-chunk integrado usa o montador, verifica cada resposta e confere hash/tamanho do arquivo final.
- retomada após reconexão usa estado parcial e solicita somente índices faltantes, sem retransmitir chunks já verificados.
- conexão reutilizável mantém `request_id` usados, rejeita replay e bloqueia novas mensagens após `GOODBYE`.
- conexão também exige sequência crescente de `PING` e aceita somente `PONG` correspondente ao último PING.
- conexão aplica timeout de I/O de 15 segundos por padrão e rejeita peer que trava durante o handshake.
- retries são limitados a 5 tentativas; leituras após `GOODBYE` são bloqueadas e respostas devem corresponder ao `request_id` esperado.
- respostas de manifesto/chunk exigem simultaneamente `session_id`, `node_id` e chave pública do peer conectado; manifesto recebido fica limitado a 4 MiB.
- manifesto recebido também é validado estruturalmente antes da montagem, com teto de 64 MiB e 1.000.000 chunks; conteúdo inconsistente é rejeitado antecipadamente.
- `serve` autodetecta quadros binários `DBP2P/1` na mesma porta do transporte legado e atende handshake, manifesto e chunks autenticados.
- `download` e `replicate` tentam o transporte P2P autenticado primeiro para peer explícito e usam HTTP assinado como fallback compatível.
- teste real entre processos confirmou `serve` + `download` P2P e comparação byte a byte do arquivo concluída.
- ciclo operacional agora executa `handshake → PING/PONG → MANIFEST → CHUNK → GOODBYE`, com validação de sessão e identidade no PONG; teste entre processos aprovado.
- download P2P de produção usa `P2pChunkAssembler` persistido em arquivo atômico após cada chunk; estado incompatível é descartado e estado válido solicita somente índices faltantes.
- reconexão P2P limitada a 5 tentativas reutiliza o manifesto autenticado, cria nova sessão, repete PING/PONG e continua a montagem sem retransmitir chunks já persistidos.
- processo separado com arquivo multi-chunk concluiu, verificou byte a byte e removeu o estado persistido após sucesso.
- regressão `scripts/test_p2p_resume.sh` prepara estado parcial válido em processo separado, baixa somente o restante, confere o arquivo e confirma a remoção do estado.
- candidatos vindos de descoberta UDP assinada, catálogo ou lista explícita agora passam por handshake e identidade esperada antes do uso P2P.
- failover P2P tenta candidatos em ordem e avança ao próximo quando conexão, handshake ou transferência falha, mantendo retomada persistente.
- regressão `scripts/test_p2p_failover.sh` confirmou primeiro peer indisponível e conclusão autenticada pelo segundo peer, com comparação byte a byte.
- fluxo `download discover` foi validado entre processos: anúncio UDP assinado foi aceito, identidade conferida no handshake e transferência P2P concluída.
- servidor P2P agora executa limpeza de leases a cada mensagem e aplica `P2P_MAX_ACTIVE_TRANSFERS` por sessão, liberando o lease após cada resposta de chunk.
- catálogo recebe peers que concluíram transferência P2P após handshake verificado; candidatos inválidos não são persistidos como confiáveis.
- regressão reutilizável `scripts/test_p2p_discovery.sh` adicionada para validar descoberta assinada e download P2P.
- mensagens `GET_STATUS/STATUS` P2P autenticadas adicionadas, transportando manifesto, disponibilidade e prova de armazenamento assinados.
- `replicate` audita status/prova via P2P antes de aceitar o peer como fonte completa; disponibilidade incompleta ou prova inválida impede a aceitação.
- regressão `scripts/test_p2p_audit.sh` validou auditoria remota, replicação e `verify` em processos separados.
- auditoria agora usa nonce de desafio único por requisição; a resposta é vinculada simultaneamente a sessão, `request_id`, `node_id` e nonce, impedindo replay entre sessões ou auditorias.
- teste unitário anti-replay cobre resposta válida e rejeição de nonce adulterado; fluxo entre processos continua aprovado.
- executor único `scripts/test_phase5.sh` criado: executa formatação, 55 testes Rust, retomada, failover, descoberta e auditoria em sequência; resultado `PHASE5_REGRESSION=OK`.
- `replicate discover` agora audita múltiplos candidatos, descarta peers incompletos/indisponíveis e usa somente réplicas completas na transferência com failover.
- regressão `scripts/test_phase6_discovery.sh` validou replicação automática por descoberta e verificação do pacote resultante.
- novo comando `audit-replicas` verifica várias réplicas locais sem abortar nas degradadas e grava relatório JSON atômico com saudável/degradada, chunks disponíveis e erro.
- regressão `scripts/test_replica_audit.sh` confirmou uma réplica íntegra e uma corrompida classificadas corretamente.
- novo comando `repair-replica` valida a fonte, copia para staging, verifica o staging e substitui o destino degradado por troca atômica com backup temporário.
- regressão `scripts/test_replica_repair.sh` confirmou rejeição inicial da corrupção, recuperação, `verify` final e limpeza de staging/backup.
- novo comando `repair-from-peers` baixa uma réplica temporária de peers auditados, usa failover e troca o destino degradado somente após `verify` completo.
- regressão `scripts/test_remote_repair.sh` confirmou primeiro peer indisponível, segundo peer autenticado, recuperação remota e limpeza de staging/backup.
- recuperação remota agora remove staging em qualquer erro e restaura o destino a partir do backup se a troca atômica falhar.
- regressão `scripts/test_remote_repair_failure.sh` confirmou falha com todos os peers indisponíveis, destino original preservado e nenhum artefato órfão.
- novo comando `maintain-replica` audita o destino, evita download quando saudável, aciona recuperação remota quando degradado e sempre produz auditoria pós-reparo.
- regressão `scripts/test_replica_maintenance.sh` confirmou o ciclo degradada → failover → reparo → `verify` → relatório saudável.
- novo comando `maintain-replicas` processa várias réplicas na mesma execução, continua após falhas individuais, remove relatórios intermediários e grava um relatório agregado final.
- regressão `scripts/test_replica_maintenance_batch.sh` confirmou lote misto com uma réplica degradada e outra saudável, ambas terminando íntegras.
- novo comando `audit-peers` consulta peers autenticados, continua após indisponibilidade individual e grava relatório agregado atômico de saúde e disponibilidade.
- regressão `scripts/test_peer_audit.sh` confirmou um peer offline e um peer saudável no mesmo relatório.
- auditoria remota agora persiste `peer-quarantine.json` atomicamente: peers falhos ficam bloqueados por 5 minutos na descoberta UDP e no catálogo, com motivo e prazo; peers saudáveis são removidos automaticamente da quarentena.
- executor único `scripts/test_phase6.sh` criado: executa 55 testes Rust, descoberta, auditoria local, reparo local/remoto, manutenção individual/em lote, auditoria remota e falha limpa; resultado `PHASE6_REGRESSION=OK`.
- após restauração do ambiente, `Cargo.toml` foi reconstruído a partir das dependências efetivamente usadas; formatação e suíte completa voltaram a passar.
- Fase 6: rede distribuída operacional, concluída no núcleo e coberta por regressão consolidada.
- Fase 7: iniciada com quarentena de peers, observabilidade remota e políticas de confiança.
- guardião `scripts/check_export_safety.sh` criado para bloquear identidade privada, `peers.json`, `peer-quarantine.json` e extensões de chave no pacote de entrega; regressão `scripts/test_export_safety.sh` aprovada.
- comando `security-check` adicionado para validar limites perigosos de memória, conexões, armazenamento, upload, janela UTC e identidade antes de iniciar um nó; configuração segura aprovada e configuração insegura rejeitada.
- regressão `scripts/test_phase7_guards.sh` consolidada: configuração segura, limites inseguros e bloqueio de estado privado; resultado `PHASE7_GUARDS=OK`.
- Fase 8: carteira, pagamentos e recompensas monetárias opcional, sem aprovação para iniciar.
- especificação inicial da economia criada em `FASE4-ECONOMIA.md`, sem token ou transação real.
- protótipo local de eventos assinados e livro-caixa idempotente, sem valor monetário.
- comando `ledger` somente leitura para auditar pontos locais experimentais.
- tetos locais de emissão: 1.000 pontos/dia e 20.000 pontos por 30 dias.
- exportação somente leitura de eventos públicos assinados para auditoria.
- comando `ledger-verify` valida exportações sem confiar no livro-caixa original.
- formato inicial de desafio/resposta de armazenamento com assinatura e anti-adulteração.
- replay de `challenge_id` respondido é rejeitado e persistido no livro-caixa.
- desafios fora de `issued_at`/`expires_at` são rejeitados.
- recibos expirados são limpos ao processar novos desafios.
- CLI experimental gera, responde e verifica desafios contra pacotes locais.
- verificação pode registrar recibo persistente no livro-caixa sem emitir pontos.
- política local prepara evento assinado de 1 ponto por prova válida, sem emissão automática.
- CLI pode criar explicitamente o evento assinado com `--reward`, sem alterar o livro-caixa.
- `ledger-apply` aplica o evento somente após revisão e rejeita repetição.
- `ledger-apply` rejeita recompensa cujo `nonce` não corresponda a desafio auditado.
- contrato inicial da API somente leitura documentado em `API-READONLY.md`.
- vetores de ataque e parâmetros econômicos não aprovados registrados antes da infraestrutura externa.
- protótipo aplica tetos experimentais de identidade e conteúdo sem valor monetário.
- backup/restauração de identidade validam segredo, chave pública, `node_id` e `0600`.
- contestação foi especificada como registro separado, reversível e sem penalidade automática.
- CLI cria e registra contestação Ed25519 idempotente sem alterar saldo.
- política de desafios fixada no protótipo: validade máxima de 15 minutos e retenção adicional de recibos por 15 minutos;
- frequência limitada a uma resposta por `challenge_id`, sem emissão automática.
- testes locais rejeitam `node_id` falso (Sybil), desafio no futuro e extensão artificial do relógio.

## Validação atual

```text
cargo test: 55 testes aprovados
Integração P2P entre processos: aprovada
Ciclo P2P completo com PING/PONG/GOODBYE: aprovado
Download P2P persistente e limpeza de estado: aprovado
Retomada de estado parcial entre processos: aprovada
Failover P2P entre peers com identidade: aprovado
Descoberta UDP assinada alimentando P2P: aprovada
Limite de transferências e limpeza de leases no servidor: aprovado
Auditoria remota P2P condicionando replicação: aprovada
Auditoria P2P nonceada e anti-replay: aprovada
Regressão consolidada da Fase 5: aprovada
Replicação: aprovada
Failover durante replicação: aprovado
Descoberta assinada: aprovada
Proxy adulterando resposta: rejeitado corretamente
Prova de armazenamento adulterada: rejeitada corretamente
Interrupção e retomada: aprovadas
Multipeer e fallback: aprovados
Corrupção: rejeitada corretamente
Limite de conexões: aprovado
```

## Como continuar

```bash
source "$HOME/.cargo/env"
cd db-universal-fase0
cargo test
./scripts/test_replication.sh
./scripts/test_replication_failover.sh
./scripts/test_replication_resume.sh
./scripts/test_signed_discovery.sh
./scripts/test_signature_proxy.sh
./scripts/test_fase0.sh
./scripts/test_multipeer.sh
./scripts/test_corruption.sh
./scripts/test_connections.sh
```

## Comandos principais

```bash
cargo run -- pack ./arquivo.bin --output ./package
cargo run -- serve ./package --bind 127.0.0.1:7000
cargo run -- download 127.0.0.1:7000 --output ./arquivo.bin
cargo run -- replicate 127.0.0.1:7000 --output ./package-replica
cargo run -- verify ./package-replica
```

## Ainda falta

1. mDNS/Kademlia no lugar da descoberta UDP simplificada;
2. revisão independente de segurança e governança da Fase 7;
3. atualizar a documentação final e executar o empacotamento quando autorizado;
4. somente depois, se aprovada: infraestrutura externa, moeda externa e paymaster.

## Decisões de economia

- nenhuma geração visual ou pesquisa externa foi usada;
- dependências pesadas foram evitadas;
- infraestrutura externa não foi iniciada antes da validação do transporte e armazenamento;
- o segredo do nó nunca entra no pacote de exportação;
- o exportador inclui código, documentação, lockfile e testes.
- `scripts/check_release_readiness.sh` confirma arquivos essenciais, formatação e suíte antes da entrega; resultado atual `RELEASE_READINESS=OK`.
- prontidão agora é estrita: falha na árvore do nó quando há estado privado e passa em cópia limpa de entrega; não mascara mais falhas do guardião.
- `scripts/prepare_delivery_tree.sh` cria cópia validada sem identidade, catálogo, quarentena, chaves, `.git` ou `target`; teste `DELIVERY_TREE_TEST=OK` aprovado.
- a cópia limpa executou toda a regressão da Fase 6 e passou novamente em auditoria estática e prontidão; resultado `CLEAN_DELIVERY_REGRESSION=OK`.
- `scripts/final_validation.sh` consolidou Fase 6, guardiões Fase 7, regressão na cópia limpa, auditoria estática e prontidão; resultado `FINAL_VALIDATION=OK`.
- `REVISAO-FINAL.md` criado com checklist curto de revisão, critérios de entrega e pendências conscientes; nenhuma exportação foi iniciada.
- `scripts/static_security_audit.sh` aprovado em árvore limpa: nenhum segredo literal, chave privada ou estado local; confirma dependências Ed25519 e validações de manifesto/prova.
- `THREAT-MODEL.md` criado com ameaças, controles, governança mínima, critérios de reversão e pendências de lançamento controlado.
- Roadmap corrigido para refletir Fases 0–6 concluídas tecnicamente e Fase 7 em revisão de governança; carteira, pagamentos e recompensas monetárias permanece não aprovada.
- `RELEASE-POLICY.md` e `INCIDENT-RESPONSE.md` adicionados; `check_release_readiness.sh` agora exige esses documentos na árvore limpa.
- Árvore limpa de entrega preparada fora do projeto, executou regressão da Fase 6 e passou novamente em auditoria estática e prontidão; nenhum pacote final foi exportado.
- a decisão de manter recursos monetários fora do núcleo e `LAUNCH-GATE.md` adicionados para separar claramente o núcleo pronto das decisões de lançamento e monetização ainda não aprovadas.
- `GOVERNANCE-ARCHITECTURE.md` adiciona o desenho de políticas assinadas, quórum, votação, despublicação/tombstone e pontos, preservando infraestrutura externa como camada futura opcional.
- CLI agora cria e verifica políticas `db-governance/1` assinadas por Ed25519, com chaves autorizadas e quórum M/N; adulteração é rejeitada por `scripts/test_governance_policy.sh`.
- `policy-sign` foi adicionado; a regressão comprova quórum real 2-de-2, rejeição antes da segunda assinatura, duplicidade e adulteração.
- `tombstone-create`/`tombstone-verify` adicionados; `scripts/test_tombstone.sh` comprova assinatura válida e rejeição de alteração do motivo.
- Propostas/votos assinados e `points-spend` adicionados; regressões cobrem prazo, quórum, duplicidade, idempotência e saldo insuficiente.

## Segurança da entrega

O pacote exportado não contém `node-identity.json`, `peers.json` nem qualquer segredo privado. Ao executar um nó, uma nova identidade local será criada automaticamente.


## Fechamento posterior

- `account-create` implementado com registro local `accounts.json`, assinatura Ed25519 por conta e assinatura do registro pela autoridade.
- Primeira conta recebe `adm-geral`; o registro valida exatamente um ADM e rejeita adulteração, duplicidade e identidade inconsistente.
- Tentativa de segunda identidade criar ADM retorna `NOT_CREATED` e informa `admin_account_id`/`admin_node_id`; criação autorizada posterior fica como `usuario`.
- `account-status` valida o registro e informa o ADM geral sem expor segredo privado.
- Regressão unitária ampliada para 55 testes; fluxo CLI externo `ACCOUNT_CLI_REGRESSION=OK`.
- Guardiões de entrega passaram a bloquear também `accounts.json`; árvore limpa continua sem identidades, contas, catálogo, quarentena, chaves e `target`.
- UI WebDev em `/home/ubuntu/dbunivui` serve preview na porta 3000; `UI_INTEGRATION=OK` e `UI_DEV_SERVER=OK`.


## API somente leitura concluída

A API pública recomendada foi versionada em `/api/v1`: health, metadata, manifest, availability, storage-proof, metrics, diagnostics e chunks. Todas as respostas são assinadas com Ed25519 nos cabeçalhos `X-DB-*`; a API aceita somente `GET` e `OPTIONS`, rejeita métodos de escrita com `405` e não altera estado. A regressão entre processos confirma metadados, chunk, assinatura, CORS/preflight e bloqueio de POST: `API_READONLY_REGRESSION=OK`.
