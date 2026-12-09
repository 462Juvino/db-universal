# DB Universal

Base P2P autenticada para preservação, auditoria e distribuição verificável de arquivos digitais.

## Conteúdo

O núcleo Rust inclui protocolo P2P autenticado, persistência, retomada, failover, auditoria, réplicas, governança assinada, votação, tombstones, pontos, contas e API HTTP somente leitura. A pasta `ui/` contém a vitrine de catálogo e o painel técnico.

O catálogo atual representa o nó conectado. A agregação automática de catálogos de vários peers é uma evolução futura.

## Requisitos

- Rust estável e Cargo.
- Linux, macOS ou Windows com TCP, UDP e arquivos locais.
- Navegador moderno para a interface.

## Compilar e testar o núcleo

Na raiz do repositório:

```bash
cargo build --release
cargo test
```

O executável será criado em `target/release/db-fase0`. O diretório `target/` é local e não faz parte da entrega pública.

Consulte os comandos disponíveis com:

```bash
cargo run -- --help
```

O núcleo precisa ser instalado ou compilado no computador que participará da rede. Ele mantém a identidade do nó, manifestos, chunks, réplicas e estado local. A porta HTTP padrão usada pela interface é `7000`.

## Abrir a interface

A interface é uma página estática. Para abrir localmente:

```bash
cd ui
python3 -m http.server 3000
```

Abra `http://127.0.0.1:3000/` no navegador. No campo **Endpoint do nó**, use `http://127.0.0.1:7000` quando o núcleo estiver no mesmo computador. Clique em **Conectar**.

A página consulta apenas a API de leitura, mostra o catálogo real e prepara comandos de download. Ela não acessa chaves privadas nem executa ações administrativas diretamente. Também pode ser servida por Nginx, Apache ou outro servidor de arquivos estáticos.

## Segurança

Não envie ao GitHub `node-identity.json`, `accounts.json`, `peers.json`, `peer-quarantine.json`, chaves privadas, tokens, arquivos `.env` ou diretórios de compilação. Cada instalação deve criar e proteger seu próprio estado local.

A API recomendada está em [API-READONLY.md](API-READONLY.md). Ela aceita leitura por `GET` e preflight por `OPTIONS`; métodos de escrita são rejeitados.

## Antes da publicação pública

Faça revisão independente de segurança e governança, defina licenças e política de conteúdo, estabeleça denúncias e remoção, escolha responsáveis por releases e incidentes e teste em máquinas fora do sandbox.

Blockchain, DBCoin, carteira, pagamentos e recompensas monetárias não fazem parte desta versão. A licença do projeto ainda precisa ser definida pelos responsáveis antes da publicação pública.
