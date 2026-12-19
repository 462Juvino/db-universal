# DB Universal

Base P2P autenticada para preservação, auditoria e distribuição verificável de arquivos digitais.

📱 **Vitrine da loja no celular (só pra ver): https://462juvino.github.io/db-universal/**

## Começar em 1 minuto (sem saber programar)

Como baixar um jogo: baixe, abra, crie sua senha e pronto. A loja abre sozinha no navegador, com mini tutorial.

1. Abra a aba [Releases](https://github.com/462Juvino/db-universal/releases) e baixe o pacote do seu sistema: Windows ou Linux.
2. Extraia tudo para uma pasta.
3. **Windows:** clique duas vezes em `portable/Instalar-DB-Universal.bat` (cria o atalho na Área de Trabalho) e abra o atalho **DB Universal**.
   **Linux:** execute `portable/Instalar-DB-Universal.sh` uma vez, ou abra `portable/start-unix.sh`.
4. Crie sua **senha master** (pelo menos 12 caracteres). Ela não fica salva — guarde bem.
5. A loja abre no navegador: baixe arquivos, arraste um arquivo seu para guardar e veja no topo (“Meu PC”) quanto de memória/disco está sendo usado, com botão de pausar.

O passo a passo completo está em [portable/LEIA-ME.md](portable/LEIA-ME.md). A pasta `data/` guarda sua identidade trancada e seus arquivos: não apague, não compartilhe e faça cópia de `data/master-identity.vault` num pendrive separado.

Os pacotes são gerados automaticamente pelo GitHub Actions quando uma versão recebe uma tag `v`, como `v0.1.0`. O macOS ainda não tem pacote pré-compilado nesta versão porque o runner macOS não está disponível na conta do GitHub; o código-fonte continua no repositório.

## O que o pacote faz

O núcleo Rust inclui protocolo P2P autenticado, persistência, retomada, failover, auditoria, réplicas, governança assinada, votação, tombstones, pontos, contas e API HTTP somente leitura. A tela (`ui/`, também servida pelo núcleo em `http://127.0.0.1:7000/`) é uma loja simples estilo Epic/Steam: vitrine com botão Baixar, nota em estrelas e contagem de downloads de cada arquivo, biblioteca, arrastar-e-soltar para adicionar arquivos de qualquer tamanho (envio em partes; o limite é o espaço livre no disco), barra “Meu PC” com RAM/disco/velocidade e pausa, mini tutorial e área “Avançado” recolhida.

O catálogo atual representa o nó conectado. A agregação automática de catálogos de vários peers é uma evolução futura.

## Como os computadores se encontram

Na mesma rede (casa/escritório), os computadores se acham sozinhos. Pela internet é diferente: seu PC fica atrás do roteador e outro PC, em outra casa, não sabe seu endereço. Quem resolve isso é o **servidor de encontro**: um ponto de apresentação onde cada computador se registra (anúncio assinado, válido por poucos minutos) e quem quer baixar pergunta "quem tem esse arquivo?". Depois da apresentação, os dois PCs conversam direto — o servidor de encontro **não guarda arquivos**, não decide nada e não consegue forjar anúncio de ninguém.

**Os próprios computadores são os servidores.** Numa rede mundial sempre tem alguém ligado: quem tem computador alcançável pode virar servidor de encontro (super peer) e apresentar os outros, ganhando **créditos** por ajudar. O sistema mede a latência (tempo de resposta) e a região de cada servidor, escolhe os melhores conforme a necessidade da rede e, quando falta servidor, **pergunta na tela** se você quer ajudar — nunca liga sem seu aceite, respeita a pausa do "Meu PC" e, se um dia houver servidores de sobra, seu PC sai do papel graciosamente (transfere os registros e avisa). Servidor fixo continua existindo só como **porta de entrada** (bootstrap): é quem apresenta os primeiros computadores quando ninguém está online. Como qualquer servidor pode cair, cada PC conhece vários ao mesmo tempo (lista reserva na área "Servidores de encontro" da tela, onde dá pra adicionar, remover e testar endereços).

### Subir o primeiro servidor fixo (bootstrap)

Ainda **não existe servidor público** do DB Universal: os endereços que vêm na lista são exemplos reservados (`.exemplo`) e não resolvem. Qualquer pessoa pode rodar um servidor de encontro com o próprio programa — ele é leve, não guarda nada em disco e não precisa de identidade:

```bash
db-fase0 rendezvous --bind 0.0.0.0:7002
```

Para ele ser alcançável pela internet, rode num PC com a porta **7002/TCP aberta** no roteador ou numa VPS (há opções gratuitas/baratas). Depois, adicione o endereço (`seu-dominio-ou-ip:7002`) na área "Servidores de encontro" da tela de cada computador — ou troque a lista padrão (`DEFAULT_RENDEZVOUS_SERVERS` em `src/main.rs`) numa versão nova. Rode mais de um, em lugares diferentes: se um cair, os outros assumem e os super peers mantêm a rede de pé.

**Atalho grátis: Firebase.** O plano Spark (grátis, sem cartão) do Firebase pode ser o quadro de anúncios inicial: cada PC publica seu anúncio assinado no Realtime Database e lê os dos outros. Regras fechadas prontas pra colar, passo a passo no console, App Check/alertas e limites honestos do Spark estão em [`firebase/LEIA-ME.md`](firebase/LEIA-ME.md). Vários projetos de voluntários = vários bootstraps reserva — é só adicionar as URLs na tela.

Limite honesto: alguns provedores usam NAT simétrico/CGNAT, onde nem furando o roteador dois PCs se alcançam direto; esses casos precisam de um relay (servidor no meio repassando pedaços), que ainda não existe nesta versão.

## Uso em celular

**Vitrine da loja: https://462juvino.github.io/db-universal/** — página pública instalável no celular como app, só pra **ver** os itens da loja (capa, nome, tamanho, categoria, avaliação e downloads), com busca e filtro. Achou o que quer? Baixe pelo computador com o DB Universal: a vitrine não tem download, não pede conta e não mostra endereço de computador nenhum. O catálogo é assinado pelos computadores da rede e a página confere a assinatura antes de mostrar qualquer item.

Não há aplicativo Android/iPhone nem nó completo no celular; o computador continua sendo o host do armazenamento e do protocolo P2P.

O modelo de ADM master fundador, transição para conselho e quórum N-1 está descrito em [NETWORK-GOVERNANCE.md](NETWORK-GOVERNANCE.md).

## Para desenvolvedores

É possível compilar e testar o núcleo na raiz do repositório (requer Rust/Cargo):

```bash
cargo build --release
cargo test
```

O executável será criado em `target/release/db-fase0`. Consulte os comandos disponíveis com `cargo run -- --help`.

A interface também pode ser aberta diretamente em `ui/index.html` ou servida com `python3 -m http.server 3000` dentro da pasta `ui/`. O núcleo usa `127.0.0.1:7000` por padrão.

## Segurança

Não envie ao GitHub `node-identity.json`, `accounts.json`, `peers.json`, `peer-quarantine.json`, arquivos `.vault`, chaves privadas, tokens, arquivos `.env`, a pasta `data/` ou diretórios de compilação. Cada instalação cria e protege seu próprio estado local.

A API recomendada está em [API-READONLY.md](API-READONLY.md). Ela aceita leitura por `GET` e preflight por `OPTIONS`; métodos de escrita são rejeitados.

## Antes da publicação pública

Faça revisão independente de segurança e governança, defina licenças e política de conteúdo, estabeleça denúncias e remoção, escolha responsáveis por releases e incidentes e teste em máquinas fora do sandbox.

A licença do projeto ainda precisa ser definida pelos responsáveis antes da publicação pública.
