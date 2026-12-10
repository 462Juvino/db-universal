# DB Universal

Base P2P autenticada para preservação, auditoria e distribuição verificável de arquivos digitais.

## Instalação mais fácil: pacote portátil

A pessoa que só quer usar o programa não precisa instalar Rust, Cargo ou configurar comandos.

1. Abra a aba [Releases](https://github.com/462Juvino/db-universal/releases).
2. Baixe o pacote do seu sistema: Windows ou Linux.
3. Extraia o ZIP ou `.tar.gz` para uma pasta.
4. No Windows, clique duas vezes em `portable/Iniciar-DB-Universal.bat`.
5. No macOS, abra `portable/Iniciar-DB-Universal.command`. No Linux, execute `portable/start-unix.sh`.
6. Na primeira execução, escolha o arquivo que deseja preservar.
7. A interface será aberta no navegador e o nó começará a funcionar localmente.

A pasta `data/` será criada ao lado do executável. Ela guarda a identidade do nó, o pacote preservado e o estado local. Essa pasta não deve ser enviada ao GitHub nem compartilhada com outra pessoa. O passo a passo específico está em [portable/LEIA-ME.md](portable/LEIA-ME.md).

Na primeira execução, o programa pede uma senha master com pelo menos 12 caracteres e a confirmação. A senha não é salva. A identidade fica no arquivo criptografado `data/master-identity.vault`; guarde uma cópia desse arquivo separada do computador e mantenha a senha em local seguro.

Os pacotes portáteis são gerados automaticamente pelo GitHub Actions quando uma versão recebe uma tag `v`, como `v0.1.0`. O workflow também pode ser iniciado manualmente para gerar artefatos de teste.

O macOS ainda não possui pacote pré-compilado nesta versão porque o runner macOS não está disponível na conta do GitHub. O código-fonte continua no repositório.

## O que o pacote faz

O núcleo Rust inclui protocolo P2P autenticado, persistência, retomada, failover, auditoria, réplicas, governança assinada, votação, tombstones, pontos, contas e API HTTP somente leitura. A pasta `ui/` contém a vitrine de catálogo e o painel técnico.

O catálogo atual representa o nó conectado. A agregação automática de catálogos de vários peers é uma evolução futura.

## Uso em celular

A vitrine tem layout responsivo e pode ser consultada pelo navegador do celular quando o nó estiver acessível na mesma rede. Esta release ainda não inclui aplicativo Android/iPhone nem executa o nó completo no celular; o computador continua sendo o host do armazenamento e do protocolo P2P.

O modelo de ADM master fundador, transição para conselho e quórum N-1 está descrito em [NETWORK-GOVERNANCE.md](NETWORK-GOVERNANCE.md).

## Para desenvolvedores

É possível compilar e testar o núcleo na raiz do repositório:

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
