# Guia da página do DB Universal

## O que a página faz

A página é uma vitrine para consultar arquivos preservados pelo DB Universal. Ela não substitui o núcleo Rust. O navegador consulta o nó, mostra os dados recebidos e prepara comandos. A validação, a assinatura, o download e as ações administrativas continuam no núcleo.

O catálogo atual mostra o conteúdo publicado pelo nó conectado. Ele ainda não junta automaticamente os catálogos de todos os peers da rede.

## Cabeçalho

**DB Universal / Store** identifica a área pública do sistema. O título “Catálogo distribuído” indica que os arquivos podem ser consultados por meio de nós diferentes.

O campo **Endpoint do nó** informa onde está o serviço HTTP do núcleo. O valor padrão é `http://127.0.0.1:7000`, que representa o nó local. Em uma instalação diferente, o usuário pode informar outro endereço autorizado.

O botão **Conectar** consulta o endpoint informado. O botão **Atualizar** repete a consulta e busca o estado mais recente. O endereço usado fica salvo no navegador para a próxima abertura da página.

## Aviso de estado

A faixa abaixo do cabeçalho informa o resultado da última consulta. Quando o nó responde, ela informa que o catálogo veio de respostas assinadas. Quando o nó não responde, entra em modo seguro e informa que nenhuma operação foi executada.

Essa faixa também mostra o resultado de **Detalhes** e informa quando um download foi apenas preparado.

## Área principal da vitrine

O bloco **Biblioteca preservada** explica a finalidade do sistema. “Hash + Merkle” significa que o conteúdo pode ser conferido por hashes e pela raiz Merkle do manifesto. “Réplicas auditáveis” indica que as cópias são acompanhadas pelo sistema de auditoria. “Download validado” indica que a transferência deve passar pelo núcleo autenticado.

A página não exibe anúncios nem preço. Os pontos locais não são dinheiro.

## Contador e disponibilidade

**Itens publicados no nó conectado** mostra quantos itens o endpoint retornou. A indicação “fonte: nó conectado” deixa claro que o número não representa automaticamente a rede inteira.

**Disponibilidade observada** mostra o percentual informado pelo catálogo. Ele representa a quantidade de chunks disponíveis naquele momento. Se não houver catálogo ou se o campo não for informado, a página mostra um traço.

## Busca e ordenação

O campo **Buscar por nome ou hash** filtra os cards pelo título ou pelo hash SHA-256. A busca acontece na página, sem alterar os dados do núcleo.

O seletor de ordenação permite ordenar por **Nome**, **Tamanho** ou **Disponibilidade**. A ordenação também acontece apenas na apresentação.

## Card de cada arquivo

Cada card representa um item retornado pelo manifesto do nó.

**Arquivo preservado** identifica o tipo do item mostrado. O percentual verde informa quanto está disponível. O tamanho é exibido em bytes, KB, MB, GB ou TB. A linha de chunks mostra o total e quantos estão disponíveis.

O campo **SHA-256** mostra o início do hash na tela. O hash completo fica associado ao elemento para consulta visual. O hash serve para conferir a identidade do conteúdo.

O botão **Detalhes** mostra tamanho, quantidade de chunks, disponibilidade e Merkle root na faixa de aviso superior.

O botão **Preparar download** monta um comando para o núcleo. Ele não baixa o arquivo diretamente pelo navegador. A execução efetiva deve ser feita pelo programa DB Universal, que aplica autenticação, integridade, retomada, limites e demais validações.

## Painel de operação, governança e administração

Esse painel fica recolhido para a página continuar parecida com uma loja. Ele deve ser aberto por quem precisa acompanhar o funcionamento do nó.

### Estado do nó

Mostra se o endpoint está online ou offline. Também apresenta dados recebidos nos endpoints de métricas e diagnósticos. Quando está offline, a página não tenta executar operações.

### Peers e réplicas

Apresenta dados de metadados, disponibilidade, peers e réplicas retornados pelo núcleo. Essa área serve para acompanhar a distribuição e a saúde das cópias.

### Segurança e governança

**Resposta assinada** informa se a consulta recebeu respostas consideradas verificadas pela integração da página.

**Políticas — Ed25519 / M-N** resume o uso de assinaturas Ed25519 e de quórum com M aprovações entre N participantes.

**Propostas e votos** indica que propostas e votos possuem verificação no núcleo e não são aceitos apenas porque o navegador exibiu um botão.

**infraestrutura externa desligada** registra a decisão atual de manter infraestrutura externa e moeda externa fora do núcleo. O sistema funciona sem carteira, pagamento ou recompensa monetária.

### Contas e ADM geral

A primeira conta criada recebe o status de ADM geral quando o registro está vazio. Se já existir um ADM, uma nova criação não gera outro automaticamente; o núcleo informa a situação.

Os campos pedem um identificador e os caminhos dos arquivos locais. **Preparar comando** apenas monta o comando de criação. O navegador não acessa chaves privadas nem executa a elevação de privilégio.

### Pontos locais

Mostra o saldo de pontos informado pelos diagnósticos do nó. Os pontos são internos ao protocolo. Não representam dinheiro. O gasto é idempotente e possui proteção contra saldo negativo e limites.

### Limites operacionais

**Memória/conexões** representa os limites de uso do nó. **Upload** representa quotas de transferência e contribuição. **Modo desligado** indica que, quando desativado, o programa não deve manter atividade de rede.

## O que já está pronto

O núcleo, o protocolo P2P autenticado, persistência, retomada, failover, auditoria, réplicas, governança assinada, pontos, contas, API somente leitura e interface de catálogo foram implementados e testados. A validação registrada tem 55 testes aprovados, além de `STATIC_SECURITY_AUDIT=OK`, `RELEASE_READINESS=OK` e `FINAL_VALIDATION=OK`.

## O que ainda precisa antes da publicação pública

O código está pronto para uma execução controlada, mas a publicação pública deve esperar uma revisão independente de segurança e governança. Também é necessário definir a política de licenças e conteúdo, o processo de denúncias e remoção, o responsável por releases e incidentes, e a assinatura formal das versões.

O sistema precisa ser testado em máquinas independentes fora do sandbox. A criação do pacote final e a publicação devem ocorrer depois dessas verificações. carteira, pagamentos e recompensas monetárias continua fora do escopo atual e só deve ser iniciada com aprovação explícita.

## Nome recomendado para o GitHub

Nome recomendado: `db-universal`.

Esse nome é curto, identifica o projeto e não prende o repositório a uma implementação específica. Se o nome já estiver ocupado, alternativas claras são `db-universal-core`, `db-universal-preservation` e `db-universal-p2p`.

Descrição sugerida: `Base P2P autenticada para preservação, auditoria e distribuição verificável de arquivos digitais.`
