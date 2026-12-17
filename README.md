# DB Universal

Base P2P autenticada para preservação, auditoria e distribuição verificável de arquivos digitais.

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

## Uso em celular

A vitrine tem layout responsivo e pode ser consultada pelo navegador do celular quando o nó estiver acessível na mesma rede. Esta release ainda não inclui aplicativo Android/iPhone nem executa o nó completo no celular; o computador continua sendo o host do armazenamento e do protocolo P2P.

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
