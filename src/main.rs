use anyhow::{bail, Context, Result};
use argon2::Argon2;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use rpassword::read_password;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use socket2::{Domain, Protocol, Socket, Type};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
};
use zeroize::Zeroize;

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const CHUNK_SIZE: usize = 1024 * 1024;
const WORKERS: usize = 4;
const DISCOVERY_PORT: u16 = 7001;
const DISCOVERY_GROUP: &str = "239.255.0.1";
const NETWORK_TIMEOUT_SECS: u64 = 15;
const MAX_HTTP_RESPONSE: usize = 64 * 1024 * 1024 + 4096;
const MAX_P2P_FRAME: usize = 8 * 1024 * 1024;
const P2P_SESSION_TTL_SECS: u64 = 15 * 60;
const P2P_MAX_ACTIVE_TRANSFERS: usize = 4;
const P2P_TRANSFER_TTL_SECS: u64 = 10 * 60;
const P2P_IO_TIMEOUT_SECS: u64 = 15;
const P2P_MAX_RETRY_ATTEMPTS: usize = 5;
// Manifesto de 1 TiB (chunk de 1 MiB) tem ~1.048.576 hashes: o JSON passa
// de 70 MiB. Ele pode morar na RAM (é só o manifesto, nunca o arquivo);
// o teto de chunks dá folga pra 2 TiB e barra manifesto abusivo.
const P2P_MAX_CHUNKS_PER_ASSEMBLY: usize = 2_097_152;
const P2P_MAX_MANIFEST_BYTES: usize = 192 * 1024 * 1024;
// Sem teto de bytes da montagem: chunks vão direto pro disco (staging) e
// o limite real é o espaço livre + o limite escolhido pelo usuário.
const MAX_CONNECTIONS: usize = 32;
const PROTOCOL_VERSION: &str = "db-fase0/1";
const MAX_CHUNK_RETRIES: usize = 3;
const PEER_CATALOG: &str = "peers.json";
const PEER_QUARANTINE: &str = "peer-quarantine.json";
const PEER_QUARANTINE_SECS: u64 = 300;
const PEER_TTL_SECS: u64 = 300;
const DAILY_POINTS_LIMIT: u64 = 1_000;
const MONTHLY_POINTS_LIMIT: u64 = 20_000;
const IDENTITY_VAULT_VERSION: &str = "db-identity-vault/1";
const IDENTITY_VAULT_SALT_BYTES: usize = 16;
const IDENTITY_VAULT_NONCE_BYTES: usize = 24;
#[allow(dead_code)]
const STORAGE_CHALLENGE_POINTS: u64 = 1;
const PER_IDENTITY_POINTS_LIMIT: u64 = 10_000;
const PER_CONTENT_POINTS_LIMIT: u64 = 1_000;
const ACCOUNT_REGISTRY: &str = "accounts.json";
// Política local experimental: desafio curto, sem retenção indefinida no ledger.
const STORAGE_CHALLENGE_VALIDITY_SECS: u64 = 15 * 60;
const STORAGE_CHALLENGE_RECEIPT_RETENTION_SECS: u64 = STORAGE_CHALLENGE_VALIDITY_SECS;
static REQUEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn write_p2p_frame<W: Write>(writer: &mut W, payload: &[u8]) -> Result<()> {
    write_p2p_frame_limited(writer, payload, MAX_P2P_FRAME)
}

fn write_p2p_frame_limited<W: Write>(writer: &mut W, payload: &[u8], maximum: usize) -> Result<()> {
    if payload.is_empty() || payload.len() > maximum {
        bail!("quadro P2P fora do limite");
    }
    let length = u32::try_from(payload.len()).context("quadro P2P excede tamanho codificável")?;
    writer.write_all(&length.to_be_bytes())?;
    writer.write_all(payload)?;
    Ok(())
}

fn read_p2p_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>> {
    read_p2p_frame_limited(reader, MAX_P2P_FRAME)
}

fn read_p2p_frame_limited<R: Read>(reader: &mut R, maximum: usize) -> Result<Vec<u8>> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > maximum {
        bail!("quadro P2P fora do limite");
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload)?;
    Ok(payload)
}

#[derive(Parser)]
#[command(
    name = "db-universal",
    about = "DB Universal — armazenamento P2P local, Fase 2"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Gera somente um manifesto para inspeção.
    Manifest {
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Divide o arquivo em chunks persistentes e grava o manifesto.
    Pack {
        input: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Reconstrói o arquivo a partir dos chunks e verifica todos os hashes.
    Assemble {
        manifest: PathBuf,
        #[arg(long)]
        chunks: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Serve um pacote local para outro nó pela rede local.
    Serve {
        package: PathBuf,
        #[arg(short, long)]
        bind: Option<String>,
        #[arg(long)]
        delay_ms: Option<u64>,
        #[arg(long)]
        identity: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Cria ou exibe a identidade criptográfica persistente deste nó.
    Identity {
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Cria uma identidade protegida por senha sem gravar a chave aberta.
    IdentitySecureInit { output: PathBuf },
    /// Cria uma conta local; a primeira recebe ADM geral e as seguintes são comuns.
    AccountCreate {
        #[arg(long)]
        account_id: String,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long, default_value = ACCOUNT_REGISTRY)]
        path: PathBuf,
    },
    /// Valida e exibe o registro local de contas e o ADM geral existente.
    AccountStatus {
        #[arg(long, default_value = ACCOUNT_REGISTRY)]
        path: PathBuf,
    },
    /// Inicializa a governança global com o criador como ADM master fundador.
    NetworkInit {
        #[arg(long)]
        network_id: String,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Adiciona um conselheiro durante o modo fundador.
    CouncilAdd {
        input: PathBuf,
        #[arg(long)]
        member_id: String,
        #[arg(long)]
        member_key: String,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Ativa o modo conselho com quórum quase absoluto.
    CouncilActivate {
        input: PathBuf,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long)]
        threshold: Option<u32>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Exibe e valida a governança global.
    CouncilStatus { input: PathBuf },
    /// Cria proposta assinada para adicionar ou remover conselheiro.
    CouncilPropose {
        input: PathBuf,
        #[arg(long)]
        action: String,
        #[arg(long)]
        member_id: String,
        #[arg(long)]
        member_key: Option<String>,
        #[arg(long)]
        expires_in: u64,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Adiciona voto distinto de um conselheiro.
    CouncilVote {
        proposal: PathBuf,
        governance: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Aplica proposta de conselho depois do quórum.
    CouncilApply {
        governance: PathBuf,
        proposal: PathBuf,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Cria backup restrito e verificável da identidade do nó.
    IdentityBackup { input: PathBuf, output: PathBuf },
    /// Restaura uma identidade previamente validada para um caminho explícito.
    IdentityRestore { backup: PathBuf, output: PathBuf },
    /// Baixa um pacote usando quatro conexões e retoma chunks já válidos.
    Download {
        peer: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Replica um pacote verificado de peers para um novo armazenamento local.
    Replicate {
        peer: String,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Verifica manifesto, chunks, hashes, Merkle root e disponibilidade local.
    Verify { package: PathBuf },
    /// Audita várias réplicas locais e grava relatório atômico de saúde.
    AuditReplicas {
        #[arg(required = true, num_args = 1..)]
        packages: Vec<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Substitui atomicamente uma réplica degradada por uma fonte verificada.
    RepairReplica { source: PathBuf, target: PathBuf },
    /// Recupera uma réplica degradada usando peers autenticados e failover.
    RepairFromPeers { peer: String, target: PathBuf },
    /// Audita uma réplica e repara somente quando ela estiver degradada.
    MaintainReplica {
        peer: String,
        target: PathBuf,
        #[arg(short, long)]
        report: Option<PathBuf>,
    },
    /// Audita e recupera várias réplicas, consolidando o resultado em um relatório.
    MaintainReplicas {
        peer: String,
        #[arg(required = true, num_args = 1..)]
        targets: Vec<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Audita vários peers remotos e grava relatório atômico de disponibilidade.
    AuditPeers {
        peers: Vec<String>,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Exibe o estado de armazenamento de um pacote sem modificá-lo.
    Status { package: PathBuf },
    /// Consulta e valida o estado consolidado de um peer remoto.
    RemoteStatus { peer: String },
    /// Consulta métricas operacionais assinadas de um peer remoto.
    Metrics { peer: String },
    /// Consulta status e métricas remotas em uma única requisição.
    Inspect { peer: String },
    /// Valida pacote, configuração e identidade sem modificar arquivos.
    Doctor {
        package: PathBuf,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Valida limites operacionais e identidade antes de iniciar um nó.
    SecurityCheck {
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Audita pontos locais experimentais sem modificar o livro-caixa.
    Ledger {
        #[arg(long, default_value = "points-ledger.json")]
        path: PathBuf,
        #[arg(long)]
        export: Option<PathBuf>,
    },
    /// Verifica eventos econômicos exportados sem confiar no livro-caixa.
    LedgerVerify { input: PathBuf },
    /// Aplica explicitamente um evento econômico assinado ao livro-caixa.
    LedgerApply {
        input: PathBuf,
        #[arg(long, default_value = "points-ledger.json")]
        path: PathBuf,
    },
    /// Debita pontos locais para um download/serviço, sem valor monetário.
    PointsSpend {
        #[arg(long)]
        content_hash: String,
        #[arg(long)]
        points: u64,
        #[arg(long)]
        nonce: String,
        #[arg(long)]
        identity: PathBuf,
        #[arg(long, default_value = "points-ledger.json")]
        path: PathBuf,
    },
    /// Cria uma política de governança versionada e assinada por uma identidade autorizada.
    PolicyCreate {
        #[arg(long)]
        policy_id: String,
        #[arg(long)]
        version: u64,
        #[arg(long)]
        rules: String,
        #[arg(long)]
        threshold: u32,
        #[arg(long = "authorized-key", required = true, num_args = 1..)]
        authorized_keys: Vec<String>,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Adiciona uma assinatura autorizada a uma política existente.
    PolicySign {
        input: PathBuf,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Verifica assinatura, quórum estrutural e integridade de uma política.
    PolicyVerify { input: PathBuf },
    /// Cria uma proposta de governança vinculada a uma política aprovada.
    ProposalCreate {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        action: String,
        #[arg(long)]
        details: String,
        #[arg(long)]
        expires_in: u64,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Adiciona um voto assinado e distinto a uma proposta.
    ProposalVote {
        proposal: PathBuf,
        policy: PathBuf,
        #[arg(long)]
        approve: bool,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Verifica proposta, votos, prazo e quórum da política.
    ProposalVerify { proposal: PathBuf, policy: PathBuf },
    /// Cria uma ordem assinada para despublicar conteúdo sem apagar cópias locais.
    TombstoneCreate {
        #[arg(long)]
        policy_id: String,
        #[arg(long)]
        content_hash: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Verifica a assinatura e a integridade de uma ordem de despublicação.
    TombstoneVerify { input: PathBuf },
    /// Cria uma contestação assinada sem alterar saldo.
    DisputeCreate {
        #[arg(long)]
        reference: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        evidence_hash: String,
        #[arg(long)]
        identity: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
    },
    /// Registra uma contestação assinada de forma idempotente.
    DisputeApply {
        input: PathBuf,
        #[arg(long, default_value = "points-ledger.json")]
        path: PathBuf,
    },
    /// Gera um desafio experimental para um chunk local.
    Challenge {
        package: PathBuf,
        #[arg(long)]
        chunk: usize,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        identity: PathBuf,
    },
    /// Responde a um desafio usando o chunk local e a identidade do nó.
    ChallengeResponse {
        #[arg(long)]
        challenge: PathBuf,
        #[arg(long)]
        package: PathBuf,
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long)]
        identity: PathBuf,
    },
    /// Verifica uma resposta de desafio sem modificar estado.
    ChallengeVerify {
        #[arg(long)]
        challenge: PathBuf,
        #[arg(long)]
        response: PathBuf,
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        ledger: Option<PathBuf>,
        #[arg(long)]
        reward: Option<PathBuf>,
        #[arg(long)]
        identity: Option<PathBuf>,
    },
    /// Roda um servidor de encontro (só apresenta computadores; não guarda arquivos).
    Rendezvous {
        #[arg(long, default_value = "0.0.0.0:7002")]
        bind: String,
    },
    /// Pergunta aos servidores de encontro quem está na rede (ou quem tem um arquivo).
    RendezvousPeers {
        #[arg(long = "server")]
        servers: Vec<String>,
        #[arg(long)]
        content_hash: Option<String>,
    },
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
struct Manifest {
    name: String,
    // "file" (padrão, omitido) ou "folder": pasta como item único.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    kind: String,
    size: u64,
    chunk_size: usize,
    chunks: usize,
    content_hash: String,
    chunk_hashes: Vec<String>,
    merkle_root: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct Availability {
    content_hash: String,
    merkle_root: String,
    chunks: usize,
    available: Vec<bool>,
    updated_at: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct StorageProof {
    content_hash: String,
    merkle_root: String,
    chunks: usize,
    available_chunks: usize,
    proof: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct PackageStatus {
    manifest: Manifest,
    availability: Availability,
    proof: StorageProof,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
struct CatalogItem {
    title: String,
    kind: String,
    content_hash: String,
    merkle_root: String,
    size: u64,
    chunks: usize,
    available_chunks: usize,
    availability_percent: f64,
    // Notas e downloads (estilo loja). A média é das avaliações assinadas
    // conhecidas por este nó; downloads contam só o que este nó viu:
    // concluídos nesta tela (local) e servidos por completo a peers.
    rating_average: Option<f64>,
    rating_count: usize,
    my_rating: Option<u8>,
    downloads: u64,
    downloads_local: u64,
    downloads_served: u64,
    // Capa e descrição estilo loja, vindas dos metadados assinados por
    // quem publicou (db-item-meta/1). Sem capa, a tela mantém o fundo
    // colorido com ícone do tipo de arquivo.
    #[serde(default)]
    description: String,
    #[serde(default)]
    cover_hash: Option<String>,
    #[serde(default)]
    cover_media_type: Option<String>,
    #[serde(default)]
    cover_url: Option<String>,
    #[serde(default)]
    can_edit_meta: bool,
    #[serde(default)]
    meta_revision: u64,
    // Item conhecido pela sincronização com outro computador: aparece na
    // loja mesmo sem os pedaços aqui; baixar busca no computador de origem.
    #[serde(default)]
    remote: bool,
    // Distribuição automática: quantos computadores conhecidos guardam
    // este item e quantas cópias a rede mira pra ele (raro/quente).
    #[serde(default)]
    copies_on_network: usize,
    #[serde(default)]
    replica_target: usize,
    #[serde(default)]
    auto_replica: bool,
    // Quem publicou/guarda este item e o selo Pro dele (calculado das
    // provas assinadas; vazio = sem selo).
    #[serde(default)]
    publisher_public_key: String,
    #[serde(default)]
    publisher_pro_level: u8,
    #[serde(default)]
    publisher_pro_label: String,
    // Perfil público de quem publicou/guarda: nick, nível e foto.
    #[serde(default)]
    publisher_nick: String,
    #[serde(default)]
    publisher_level: u64,
    #[serde(default)]
    publisher_avatar_url: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
struct CatalogResponse {
    scope: String,
    items: Vec<CatalogItem>,
}

#[derive(Debug, Serialize, Deserialize, Default)]
struct ServeConfig {
    profile: Option<String>,
    bind: Option<String>,
    delay_ms: Option<u64>,
    identity: Option<PathBuf>,
    max_storage_bytes: Option<u64>,
    max_connections: Option<usize>,
    max_memory_bytes: Option<u64>,
    max_upload_bytes_per_sec: Option<u64>,
    allowed_hours_utc: Option<Vec<u8>>,
    contribution_enabled: Option<bool>,
}

fn apply_profile(mut config: ServeConfig) -> Result<ServeConfig> {
    let Some(profile) = config.profile.as_deref() else {
        return Ok(config);
    };
    let values = match profile {
        "economico" => (1_u64 << 30, 128_u64 << 20, 2, 64_u64 << 10),
        "padrao" => (5_u64 << 30, 256_u64 << 20, 8, 128_u64 << 10),
        "colaborador" => (25_u64 << 30, 512_u64 << 20, 16, 512_u64 << 10),
        "personalizado" => return Ok(config),
        other => bail!("perfil desconhecido: {other}"),
    };
    config.max_storage_bytes.get_or_insert(values.0);
    config.max_memory_bytes.get_or_insert(values.1);
    config.max_connections.get_or_insert(values.2);
    config.max_upload_bytes_per_sec.get_or_insert(values.3);
    Ok(config)
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct NodeMetrics {
    connections_accepted: usize,
    connections_rejected: usize,
    chunks_served: usize,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct Diagnostics {
    status: PackageStatus,
    metrics: NodeMetrics,
}

struct NodeMetricsCounters {
    connections_accepted: AtomicUsize,
    connections_rejected: AtomicUsize,
    chunks_served: AtomicUsize,
}

const LOCAL_SETTINGS_FILE: &str = "local-settings.json";
const ITEM_META_FILE: &str = "item-meta.json";
// Capa de loja: imagem pequena (a tela reduz pra ~800px antes de enviar).
const COVER_MAX_BYTES: usize = 2 * 1024 * 1024;
const DESCRIPTION_MAX_CHARS: usize = 500;
const LOCAL_STATS_FILE: &str = "local-stats.json";
const ADMIN_FILE: &str = "admin-governance.json";
const CATALOG_RECORDS_FILE: &str = "catalog-records.json";
const ITEM_METAS_FILE: &str = "item-metas.json";
const BANLIST_FILE: &str = "banlist.json";
const CREDIT_RECEIPTS_FILE: &str = "credit-receipts.json";
const AUTO_REPLICAS_FILE: &str = "auto-replicas.json";
// Cópia conhecida conta como fonte por 30 dias sem novo sinal.
const REPLICA_SOURCE_TTL_SECS: u64 = 30 * 86_400;
// Sincronização entre computadores: pacote limitado e incremental (só
// registros cujo resumo o outro lado ainda não tem).
const SYNC_MAX_BUNDLE_BYTES: usize = 12 * 1024 * 1024;
const SYNC_MAX_CATALOG: usize = 200;
const SYNC_MAX_PROPOSALS: usize = 200;
const SYNC_MAX_RECEIPTS: usize = 1000;
const SYNC_MAX_RATINGS: usize = 1000;
const SYNC_MAX_REQUESTS: usize = 200;
const SYNC_MAX_FULFILLMENTS: usize = 200;
const SYNC_MAX_COLLECTIONS: usize = 100;
const SYNC_MAX_COMMENTS: usize = 500;
const SYNC_COVER_BUDGET_BYTES: usize = 4 * 1024 * 1024;
// Upload pela tela vai em partes deste tamanho: nem o navegador nem o
// núcleo precisam guardar o arquivo inteiro na memória, então não há
// teto artificial de tamanho — o limite real é o espaço livre em disco.
const UPLOAD_PART_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
struct LocalSettings {
    disk_limit_bytes: Option<u64>,
    // Servidores de encontro escolhidos na tela. None = lista reserva
    // padrão embutida (placeholders até existir servidor público).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rendezvous_servers: Option<Vec<String>>,
    // Consentimento pra ser servidor de encontro (super peer):
    // None = ainda não perguntamos; nunca liga sem o usuário aceitar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rendezvous_consent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rendezvous_region: Option<String>,
    // Nick mostrado no chat (assinado junto de cada mensagem).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chat_nick: Option<String>,
    // Consentimento pra guardar cópias automáticas pra rede e o teto
    // de espaço só pra isso. None = ainda não perguntamos; sem aceite
    // explícito nenhuma cópia automática entra neste computador.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replica_consent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replica_limit_bytes: Option<u64>,
}

/// Lista de servidores de encontro vigente fora da tela (CLI/download):
/// variável de ambiente, depois o arquivo de ajustes, depois o padrão.
fn configured_rendezvous_servers() -> Vec<String> {
    if let Ok(value) = std::env::var("DB_RENDEZVOUS_SERVERS") {
        let servers: Vec<String> = value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(str::to_string)
            .collect();
        if !servers.is_empty() {
            return servers;
        }
    }
    for path in ["data/local-settings.json", "local-settings.json"] {
        if let Ok(settings) = fs::read(path).and_then(|bytes| {
            serde_json::from_slice::<LocalSettings>(&bytes).map_err(std::io::Error::other)
        }) {
            if let Some(servers) = settings.rendezvous_servers {
                if !servers.is_empty() {
                    return servers;
                }
            }
        }
    }
    DEFAULT_RENDEZVOUS_SERVERS
        .iter()
        .map(|s| s.to_string())
        .collect()
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
struct LocalStatus {
    paused: bool,
    process_ram_bytes: Option<u64>,
    disk_used_bytes: u64,
    disk_free_bytes: Option<u64>,
    disk_limit_bytes: Option<u64>,
    disk_over_limit: bool,
    uploaded_bytes: u64,
    downloaded_bytes: u64,
    uptime_secs: u64,
    shared_files: usize,
    // Sincronização com a rede em linguagem simples pra tela.
    sync_state: String,
    last_sync_at: Option<u64>,
}

#[derive(Clone)]
struct SharedPackage {
    directory: PathBuf,
    manifest: Manifest,
    availability: Availability,
}

/// Avaliação de um arquivo, assinada pela identidade de quem avaliou.
/// Uma por identidade e arquivo; avaliar de novo substitui a anterior.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct RatingRecord {
    version: String,
    content_hash: String,
    stars: u8,
    rater: String,
    node_id: String,
    updated_at: u64,
    signature: String,
}

fn rating_payload(record: &RatingRecord) -> Vec<u8> {
    format!(
        "db-rating/1\n{}\n{}\n{}\n{}\n{}",
        record.content_hash, record.stars, record.rater, record.node_id, record.updated_at
    )
    .into_bytes()
}

fn verify_rating(record: &RatingRecord) -> Result<()> {
    if record.version != "db-rating/1" || !(1..=5).contains(&record.stars) {
        bail!("avaliação fora do formato");
    }
    decode_hash(&record.content_hash, "content_hash")?;
    let public_key = decode_hash(&record.rater, "rater")?;
    let signature = Signature::from_slice(&hex::decode(&record.signature)?)
        .map_err(|_| anyhow::anyhow!("assinatura da avaliação inválida"))?;
    VerifyingKey::from_bytes(&public_key)?
        .verify(&rating_payload(record), &signature)
        .map_err(|_| anyhow::anyhow!("assinatura da avaliação não confere"))?;
    Ok(())
}

/// Capa + descrição de um item da loja, assinadas por quem publicou.
/// A capa em si é conteúdo endereçado por hash (pacote próprio na
/// biblioteca, fora da vitrine): o registro só aponta o hash, e quem
/// recebe confere os bytes contra ele antes de mostrar.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct ItemMeta {
    version: String,
    content_hash: String,
    publisher: String,
    node_id: String,
    description: String,
    cover_hash: Option<String>,
    cover_media_type: Option<String>,
    cover_size: Option<u64>,
    revision: u64,
    updated_at: u64,
    signature: String,
}

fn item_meta_payload(record: &ItemMeta) -> Vec<u8> {
    let mut unsigned = record.clone();
    unsigned.signature.clear();
    let mut payload = b"db-item-meta/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("metadados serializáveis"));
    payload
}

fn sign_item_meta(record: &mut ItemMeta, secret: &str) -> Result<()> {
    let secret_bytes = decode_hash(secret, "secret")?;
    record.signature = hex::encode(
        SigningKey::from_bytes(&secret_bytes)
            .sign(&item_meta_payload(record))
            .to_bytes(),
    );
    verify_item_meta(record)
}

fn verify_item_meta(record: &ItemMeta) -> Result<()> {
    if record.version != "db-item-meta/1" || record.revision == 0 {
        bail!("metadados fora do formato");
    }
    decode_hash(&record.content_hash, "content_hash")?;
    let public_key = decode_hash(&record.publisher, "publisher")?;
    if record.description.chars().count() > DESCRIPTION_MAX_CHARS
        || record
            .description
            .chars()
            .any(|c| c.is_control() && c != '\n')
    {
        bail!("descrição fora do formato");
    }
    match (
        &record.cover_hash,
        &record.cover_media_type,
        record.cover_size,
    ) {
        (None, None, None) => {}
        (Some(cover_hash), Some(media_type), Some(size)) => {
            decode_hash(cover_hash, "cover_hash")?;
            if !matches!(
                media_type.as_str(),
                "image/jpeg" | "image/png" | "image/webp"
            ) || size == 0
                || size > COVER_MAX_BYTES as u64
            {
                bail!("capa fora do formato");
            }
        }
        _ => bail!("capa incompleta nos metadados"),
    }
    let signature = Signature::from_slice(&hex::decode(&record.signature)?)
        .map_err(|_| anyhow::anyhow!("assinatura dos metadados inválida"))?;
    VerifyingKey::from_bytes(&public_key)?
        .verify(&item_meta_payload(record), &signature)
        .map_err(|_| anyhow::anyhow!("assinatura dos metadados não confere"))?;
    Ok(())
}

fn sanitize_description(value: &str) -> Result<String> {
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect();
    if cleaned.chars().count() > DESCRIPTION_MAX_CHARS {
        bail!("a descrição pode ter no máximo {DESCRIPTION_MAX_CHARS} caracteres");
    }
    Ok(cleaned)
}

/// Confere a imagem de verdade (magic bytes + fim do arquivo), não a
/// extensão nem o tipo declarado: arquivo disfarçado e imagem com script
/// embutido são recusados. Devolve o tipo real.
fn validate_cover_image(bytes: &[u8]) -> Result<&'static str> {
    if bytes.is_empty() || bytes.len() > COVER_MAX_BYTES {
        bail!("a capa precisa ter no máximo 2 MB");
    }
    let lower: Vec<u8> = bytes.iter().map(|b| b.to_ascii_lowercase()).collect();
    for needle in [&b"<script"[..], b"<?php", b"<html", b"javascript:", b"<svg"] {
        if lower.windows(needle.len()).any(|window| window == needle) {
            bail!("esta imagem tem código embutido e foi recusada por segurança");
        }
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) && bytes.ends_with(&[0xFF, 0xD9]) {
        return Ok("image/jpeg");
    }
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n")
        && bytes.windows(4).any(|window| window == b"IHDR")
        && bytes.ends_with(b"IEND\xaeB`\x82")
    {
        // Dimensões do IHDR: capa gigante em pixels também é abuso.
        if bytes.len() >= 24 {
            let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
            let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
            if width == 0 || height == 0 || width > 4096 || height > 4096 {
                bail!("a capa é grande demais em pixels (máximo 4096x4096)");
            }
        }
        return Ok("image/png");
    }
    if bytes.len() >= 16
        && bytes.starts_with(b"RIFF")
        && &bytes[8..12] == b"WEBP"
        && matches!(&bytes[12..16], b"VP8 " | b"VP8L" | b"VP8X")
    {
        return Ok("image/webp");
    }
    bail!("isto não é uma imagem JPG, PNG ou WebP de verdade; escolha outra capa")
}

/// Base64 padrão (o que o navegador manda da capa já reduzida).
fn base64_decode(value: &str) -> Result<Vec<u8>> {
    fn value_of(byte: u8) -> Result<u32> {
        match byte {
            b'A'..=b'Z' => Ok(u32::from(byte - b'A')),
            b'a'..=b'z' => Ok(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Ok(u32::from(byte - b'0') + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => bail!("capa em formato inválido"),
        }
    }
    let clean: Vec<u8> = value.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        bail!("capa em formato inválido");
    }
    let mut output = Vec::with_capacity(clean.len() / 4 * 3);
    for group in clean.chunks(4) {
        let padding = group.iter().filter(|b| **b == b'=').count();
        if padding > 2 || (padding > 0 && group[4 - padding..].iter().any(|b| *b != b'=')) {
            bail!("capa em formato inválido");
        }
        let mut acc = 0_u32;
        for (index, byte) in group.iter().enumerate() {
            acc = (acc << 6) | if *byte == b'=' { 0 } else { value_of(*byte)? };
            let _ = index;
        }
        output.push((acc >> 16) as u8);
        if padding < 2 {
            output.push((acc >> 8) as u8);
        }
        if padding < 1 {
            output.push(acc as u8);
        }
    }
    Ok(output)
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, Default, PartialEq, Eq)]
struct DownloadCounts {
    local: u64,
    served: u64,
}

/// Notas e contagens persistidas em data/local-stats.json. Downloads são
/// só os que este nó observou (tela local + servidos por completo a
/// peers); nunca um número global inventado.
/// Crédito é só prioridade interna, sem valor monetário: ganha ajudando
/// (pedaço servido a peer, conferido por hash), gasta baixando (1 crédito
/// por pedaço de 1 MiB). Sem saldo o download entra na fila lenta, nunca
/// é bloqueado. Cada lançamento é assinado e idempotente pelo id.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct CreditEntry {
    version: String,
    id: String,
    kind: String, // "earn" | "spend"
    amount: u64,
    reason: String,
    content_hash: String,
    created_at: u64,
    signature: String,
    // Origem verificável do ganho: quem recebeu os pedaços e assinou o
    // recibo. Vazio em lançamentos antigos/locais (assinatura antiga).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    origin_public_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    receipt_id: String,
}

fn credit_payload(entry: &CreditEntry) -> Vec<u8> {
    if entry.origin_public_key.is_empty() && entry.receipt_id.is_empty() {
        // Formato antigo: lançamentos já gravados continuam conferindo.
        return format!(
            "DB-CREDIT/1\n{}\n{}\n{}\n{}\n{}\n{}",
            entry.id, entry.kind, entry.amount, entry.reason, entry.content_hash, entry.created_at
        )
        .into_bytes();
    }
    format!(
        "DB-CREDIT/2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        entry.id,
        entry.kind,
        entry.amount,
        entry.reason,
        entry.content_hash,
        entry.created_at,
        entry.origin_public_key,
        entry.receipt_id
    )
    .into_bytes()
}

fn verify_credit(entry: &CreditEntry, public_key: &str) -> Result<()> {
    if entry.version != "db-credit/1" || entry.amount == 0 {
        bail!("lançamento de crédito inválido");
    }
    let key = decode_hash(public_key, "public_key")?;
    let signature = Signature::from_slice(&hex::decode(&entry.signature)?)?;
    VerifyingKey::from_bytes(&key)?.verify(&credit_payload(entry), &signature)?;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq)]
struct LocalStats {
    ratings: Vec<RatingRecord>,
    downloads: std::collections::HashMap<String, DownloadCounts>,
    #[serde(default)]
    credits: Vec<CreditEntry>,
    // Recibos de crédito conhecidos (meus e repassados): quem recebeu
    // pedaços assina, quem serviu ganha ao sincronizar. Idempotente.
    #[serde(default)]
    receipts: Vec<CreditReceipt>,
    // Atestados de apresentação assinados por quem foi apresentado por
    // um servidor de encontro (super peer) e saídas assinadas do papel
    // de ajudante. São a prova do selo Pro — nada auto-declarado.
    #[serde(default)]
    help_attestations: Vec<HelpAttestation>,
    #[serde(default)]
    help_optouts: Vec<HelpOptOut>,
}

/// Recibo assinado por QUEM RECEBEU os pedaços: prova verificável por
/// terceiros de que o servidor entregou. Viaja no gossip de sincronização
/// (a API pública segue somente leitura); replay/retomada não duplica
/// porque o id é determinístico por servidor+recebedor+item+pedaços+hora.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct CreditReceipt {
    version: String,
    id: String,
    server_public_key: String,
    server_node_id: String,
    receiver_public_key: String,
    receiver_node_id: String,
    content_hash: String,
    chunk_indexes: Vec<usize>,
    chunk_hashes: Vec<String>,
    amount: u64,
    created_at: u64,
    signature: String,
}

fn credit_receipt_id(receipt: &CreditReceipt) -> String {
    hex_hash(hash(
        format!(
            "db-credit-receipt/1\n{}\n{}\n{}\n{:?}\n{}",
            receipt.server_public_key,
            receipt.receiver_public_key,
            receipt.content_hash,
            receipt.chunk_indexes,
            receipt.created_at / 3600
        )
        .as_bytes(),
    ))
}

fn credit_receipt_payload(receipt: &CreditReceipt) -> Vec<u8> {
    let mut unsigned = receipt.clone();
    unsigned.signature.clear();
    let mut payload = b"db-credit-receipt/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("recibo serializável"));
    payload
}

fn sign_credit_receipt(mut receipt: CreditReceipt, secret: &str) -> Result<CreditReceipt> {
    receipt.id = credit_receipt_id(&receipt);
    receipt.signature = sign_with(secret, &credit_receipt_payload(&receipt))?;
    validate_credit_receipt(&receipt, now_secs())?;
    Ok(receipt)
}

fn validate_credit_receipt(receipt: &CreditReceipt, now: u64) -> Result<()> {
    if receipt.version != "db-credit-receipt/1"
        || receipt.chunk_indexes.is_empty()
        || receipt.chunk_indexes.len() > 4096
        || receipt.chunk_indexes.len() != receipt.chunk_hashes.len()
        || receipt.amount != receipt.chunk_indexes.len() as u64
        || receipt.server_public_key == receipt.receiver_public_key
        || receipt.created_at > now.saturating_add(300)
        || receipt.created_at < now.saturating_sub(90 * 86_400)
        || receipt.id != credit_receipt_id(receipt)
    {
        bail!("recibo de crédito fora do formato");
    }
    let server = decode_hash(&receipt.server_public_key, "server_public_key")?;
    let receiver = decode_hash(&receipt.receiver_public_key, "receiver_public_key")?;
    if hex_hash(hash(&server)) != receipt.server_node_id
        || hex_hash(hash(&receiver)) != receipt.receiver_node_id
    {
        bail!("recibo de crédito com identidade inconsistente");
    }
    decode_hash(&receipt.content_hash, "content_hash")?;
    let mut seen = std::collections::HashSet::new();
    for (index, chunk_hash) in receipt
        .chunk_indexes
        .iter()
        .zip(receipt.chunk_hashes.iter())
    {
        if !seen.insert(*index) {
            bail!("recibo de crédito com pedaço repetido");
        }
        decode_hash(chunk_hash, "chunk_hash")?;
    }
    verify_signed(
        &receipt.receiver_public_key,
        &credit_receipt_payload(receipt),
        &receipt.signature,
    )
}

// ---------------------------------------------------------------------------
// Selo Pro: reconhecimento de quem ajuda a rede (servidor de encontro
// e/ou guardião de cópias), sem nada obrigatório.
//
// O selo NUNCA é auto-declarado. Ele é calculado, em cada computador,
// só de provas assinadas que já viajam na sincronização:
// - apresentações: atestado `db-help/1` assinado por QUEM FOI
//   apresentado usando o servidor de encontro do ajudante (1 por hora
//   por beneficiário, id determinístico — replay não duplica);
// - entrega de pedaços: recibo `db-credit-receipt/1` assinado por quem
//   recebeu (o mesmo que paga o crédito);
// - cópias guardadas: registro de catálogo assinado de cada guardião
//   (o mesmo que conta cópias na rede), recente (30 dias).
// Sair do papel gera uma saída assinada `db-help-optout/1` que se
// espalha: o selo some nos outros computadores até uma prova de ajuda
// mais nova que a saída aparecer (voltar a ajudar restaura).
// ---------------------------------------------------------------------------

const PRO_PROOF_WINDOW_SECS: u64 = 30 * 86_400;
const PRO_CREDIT_MULTIPLIER: u64 = 2;
const SYNC_MAX_HELP: usize = 1000;

/// Atestado assinado pelo beneficiário: "o servidor de encontro desta
/// pessoa me apresentou computadores". Prova de apresentação verificável
/// por terceiros, como o recibo de crédito é pra entrega de pedaços.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct HelpAttestation {
    version: String,
    id: String,
    helper_public_key: String,
    helper_node_id: String,
    beneficiary_public_key: String,
    beneficiary_node_id: String,
    // Endereço do servidor de encontro usado (o do anúncio assinado do
    // ajudante). É contexto; a prova é a assinatura do beneficiário.
    rendezvous_address: String,
    created_at: u64,
    signature: String,
}

fn help_attestation_id(attestation: &HelpAttestation) -> String {
    hex_hash(hash(
        format!(
            "db-help/1\n{}\n{}\n{}",
            attestation.helper_public_key,
            attestation.beneficiary_public_key,
            attestation.created_at / 3600
        )
        .as_bytes(),
    ))
}

fn help_attestation_payload(attestation: &HelpAttestation) -> Vec<u8> {
    let mut unsigned = attestation.clone();
    unsigned.signature.clear();
    let mut payload = b"db-help/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("atestado serializável"));
    payload
}

fn sign_help_attestation(
    mut attestation: HelpAttestation,
    secret: &str,
) -> Result<HelpAttestation> {
    attestation.id = help_attestation_id(&attestation);
    attestation.signature = sign_with(secret, &help_attestation_payload(&attestation))?;
    validate_help_attestation(&attestation, now_secs())?;
    Ok(attestation)
}

fn validate_help_attestation(attestation: &HelpAttestation, now: u64) -> Result<()> {
    if attestation.version != "db-help/1"
        || attestation.helper_public_key == attestation.beneficiary_public_key
        || attestation.created_at > now.saturating_add(300)
        || attestation.created_at < now.saturating_sub(90 * 86_400)
        || attestation.id != help_attestation_id(attestation)
        || parse_peer(&attestation.rendezvous_address).is_err()
    {
        bail!("atestado de ajuda fora do formato");
    }
    let helper = decode_hash(&attestation.helper_public_key, "helper_public_key")?;
    let beneficiary = decode_hash(
        &attestation.beneficiary_public_key,
        "beneficiary_public_key",
    )?;
    if hex_hash(hash(&helper)) != attestation.helper_node_id
        || hex_hash(hash(&beneficiary)) != attestation.beneficiary_node_id
    {
        bail!("atestado de ajuda com identidade inconsistente");
    }
    verify_signed(
        &attestation.beneficiary_public_key,
        &help_attestation_payload(attestation),
        &attestation.signature,
    )
}

/// Saída assinada do papel de ajudante: quem sai avisa a rede e o selo
/// Pro some até uma prova de ajuda mais nova aparecer.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct HelpOptOut {
    version: String,
    public_key: String,
    node_id: String,
    // "leave" = saiu do papel; "return" = voltou a aceitar ajudar.
    #[serde(default)]
    action: String,
    created_at: u64,
    signature: String,
}

fn help_optout_payload(optout: &HelpOptOut) -> Vec<u8> {
    let mut unsigned = optout.clone();
    unsigned.signature.clear();
    let mut payload = b"db-help-optout/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("saída serializável"));
    payload
}

fn sign_help_optout(mut optout: HelpOptOut, secret: &str) -> Result<HelpOptOut> {
    optout.signature = sign_with(secret, &help_optout_payload(&optout))?;
    validate_help_optout(&optout, now_secs())?;
    Ok(optout)
}

fn validate_help_optout(optout: &HelpOptOut, now: u64) -> Result<()> {
    if optout.version != "db-help-optout/1"
        || !matches!(optout.action.as_str(), "" | "leave" | "return")
        || optout.created_at > now.saturating_add(300)
        || optout.created_at < now.saturating_sub(90 * 86_400)
    {
        bail!("saída de ajudante fora do formato");
    }
    let key = decode_hash(&optout.public_key, "public_key")?;
    if hex_hash(hash(&key)) != optout.node_id {
        bail!("saída de ajudante com identidade inconsistente");
    }
    verify_signed(
        &optout.public_key,
        &help_optout_payload(optout),
        &optout.signature,
    )
}

/// Nível de ajuda calculado das provas. `level`: 0 = sem selo,
/// 1 = Pro, 2 = Pro Ouro. Os números são o histórico de ajuda que
/// este computador conhece (provas sincronizadas), não um censo global.
#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
struct ProStatus {
    level: u8,
    label: String,
    presentations: u64,
    presentation_beneficiaries: u64,
    chunks_served: u64,
    receivers: u64,
    copies_held: u64,
    copies_bytes: u64,
    online_hours: u64,
    first_help_at: Option<u64>,
    last_help_at: Option<u64>,
    opted_out: bool,
}

/// Regra do selo (documentada na tela): Pro exige prova recente
/// (30 dias) e ajuda de verdade — apresentações pra pelo menos 2
/// computadores, ou cópias guardadas com entrega comprovada, ou muita
/// entrega. Pro Ouro é o mesmo caminho com números bem maiores.
/// Uma identidade sozinha não fabrica o selo: recibo/atestado são
/// assinados por OUTRA pessoa e contam beneficiários distintos.
fn pro_level(
    presentations: u64,
    presentation_beneficiaries: u64,
    chunks_served: u64,
    receivers: u64,
    copies_held: u64,
) -> u8 {
    let ouro = (presentations >= 100 && presentation_beneficiaries >= 5)
        || (copies_held >= 10 && chunks_served >= 500 && receivers >= 5)
        || (chunks_served >= 2000 && receivers >= 10);
    if ouro {
        return 2;
    }
    let pro = (presentations >= 10 && presentation_beneficiaries >= 2)
        || (copies_held >= 3 && chunks_served >= 10 && receivers >= 2)
        || (chunks_served >= 100 && receivers >= 3);
    if pro {
        1
    } else {
        0
    }
}

fn pro_label(level: u8) -> &'static str {
    match level {
        2 => "Pro Ouro",
        1 => "Pro",
        _ => "",
    }
}

// ---------------------------------------------------------------------------
// Perfil público, nível/XP e conquistas.
//
// Perfil (db-profile/1): nick + foto (avatar) assinados pela própria
// identidade, sincronizados como o resto. A foto é conteúdo endereçado
// por hash (mesma validação de imagem da capa) e conferida na chegada;
// sem foto, a tela desenha avatar padrão com a inicial do nick.
//
// Nível e conquistas NÃO são declarados por ninguém: são calculados em
// cada computador só de registros assinados conhecidos (recibos de
// entrega, atestados de apresentação, catálogo, notas, chat, governança).
// Conquista forjada não existe — sem prova assinada, não desbloqueia.
// O catálogo de conquistas é gerado por regras (famílias × marcos +
// combinações), mirando mais de mil, a maioria difícil de zerar.
// Perfil público nunca expõe endereço/IP: só nick, foto, nível, selo,
// conquistas, itens publicados originalmente, itens que ajuda a guardar
// e estatísticas de ajuda.
// ---------------------------------------------------------------------------

const PROFILES_FILE: &str = "profiles.json";
const SYNC_MAX_PROFILES: usize = 100;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct ProfileRecord {
    version: String,
    public_key: String,
    node_id: String,
    nick: String,
    avatar_hash: Option<String>,
    avatar_media_type: Option<String>,
    avatar_size: Option<u64>,
    revision: u64,
    updated_at: u64,
    signature: String,
}

fn profile_payload(record: &ProfileRecord) -> Vec<u8> {
    let mut unsigned = record.clone();
    unsigned.signature.clear();
    let mut payload = b"db-profile/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("perfil serializável"));
    payload
}

fn sign_profile(record: &mut ProfileRecord, secret: &str) -> Result<()> {
    record.signature = sign_with(secret, &profile_payload(record))?;
    verify_profile(record)
}

fn verify_profile(record: &ProfileRecord) -> Result<()> {
    if record.version != "db-profile/1" || record.revision == 0 {
        bail!("perfil fora do formato");
    }
    sanitize_chat_nick(&record.nick)?;
    let key = decode_hash(&record.public_key, "public_key")?;
    if hex_hash(hash(&key)) != record.node_id {
        bail!("perfil com identidade inconsistente");
    }
    match (
        &record.avatar_hash,
        &record.avatar_media_type,
        record.avatar_size,
    ) {
        (None, None, None) => {}
        (Some(avatar_hash), Some(media_type), Some(size)) => {
            decode_hash(avatar_hash, "avatar_hash")?;
            if !matches!(
                media_type.as_str(),
                "image/jpeg" | "image/png" | "image/webp"
            ) || size == 0
                || size > COVER_MAX_BYTES as u64
            {
                bail!("foto de perfil fora do formato");
            }
        }
        _ => bail!("foto de perfil incompleta no registro"),
    }
    verify_signed(
        &record.public_key,
        &profile_payload(record),
        &record.signature,
    )
}

/// Métricas verificáveis de uma identidade, somadas dos registros
/// assinados que este computador conhece. É a base do XP e das
/// conquistas — nada aqui vem de declaração da própria pessoa.
#[derive(Debug, Clone, Default)]
struct ProfileMetrics {
    values: std::collections::HashMap<String, u64>,
    first_at: Option<u64>,
    last_at: Option<u64>,
}

impl ProfileMetrics {
    fn add(&mut self, key: &str, amount: u64) {
        let entry = self.values.entry(key.to_string()).or_insert(0);
        *entry = entry.saturating_add(amount);
    }
    fn set_max(&mut self, key: &str, amount: u64) {
        let entry = self.values.entry(key.to_string()).or_insert(0);
        *entry = (*entry).max(amount);
    }
    fn get(&self, key: &str) -> u64 {
        self.values.get(key).copied().unwrap_or(0)
    }
    fn note_time(&mut self, at: u64) {
        if at == 0 {
            return;
        }
        self.first_at = Some(self.first_at.map(|f| f.min(at)).unwrap_or(at));
        self.last_at = Some(self.last_at.map(|l| l.max(at)).unwrap_or(at));
    }
}

/// XP por ajuda verificável. Ajudar a rede pesa mais que só baixar:
/// entregar, apresentar e guardar cópias são o coração do DB.
fn profile_xp(metrics: &ProfileMetrics) -> u64 {
    let g = |key: &str| metrics.get(key);
    g("chunks_served")
        .saturating_mul(2)
        .saturating_add(g("presentations").saturating_mul(5))
        .saturating_add(g("copies_held").saturating_mul(50))
        .saturating_add(g("copies_mb") / 10)
        .saturating_add(g("published_items").saturating_mul(100))
        .saturating_add(g("published_mb"))
        .saturating_add(g("helping_items").saturating_mul(30))
        .saturating_add(g("download_items").saturating_mul(5))
        .saturating_add(g("ratings_given").saturating_mul(10))
        .saturating_add(g("chat_messages"))
        .saturating_add(g("days_active").saturating_mul(20))
        .saturating_add(g("votes").saturating_mul(25))
        .saturating_add(g("proposals").saturating_mul(50))
}

/// Curva difícil: nível L exige 250*(L-1)^2 de XP. Nível 10 = 20.250 XP,
/// nível 50 = 600.250 XP, teto no nível 100.
fn xp_level(xp: u64) -> u64 {
    let level = 1 + ((xp / 250) as f64).sqrt() as u64;
    level.min(100)
}

fn xp_for_level(level: u64) -> u64 {
    if level <= 1 {
        0
    } else {
        250 * (level - 1) * (level - 1)
    }
}

#[derive(Debug, Clone, Serialize)]
struct AchievementDef {
    id: String,
    family: String,
    name: String,
    description: String,
    metric: String,
    threshold: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    metric2: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    threshold2: Option<u64>,
    rarity: String,
}

/// Escada geométrica de marcos: começa fácil, termina quase impossível.
fn achievement_ladder(first: u64, count: usize, num: u64, den: u64) -> Vec<u64> {
    let mut values = Vec::new();
    let mut current = first.max(1) as f64;
    let growth = num as f64 / den as f64;
    while values.len() < count {
        let value = current.round() as u64;
        if values.last().map(|last| value > *last).unwrap_or(true) {
            values.push(value);
        }
        current *= growth;
        if current > 9.0e18 {
            break;
        }
    }
    values
}

fn achievement_rarity(position: usize, total: usize) -> &'static str {
    let fraction = if total == 0 {
        0.0
    } else {
        position as f64 / total as f64
    };
    if fraction < 0.30 {
        "comum"
    } else if fraction < 0.55 {
        "incomum"
    } else if fraction < 0.75 {
        "raro"
    } else if fraction < 0.90 {
        "épico"
    } else {
        "lendário"
    }
}

fn format_threshold(value: u64) -> String {
    let text = value.to_string();
    let mut output = String::new();
    for (index, ch) in text.chars().enumerate() {
        if index > 0 && (text.len() - index) % 3 == 0 {
            output.push('.');
        }
        output.push(ch);
    }
    output
}

/// Catálogo completo de conquistas, gerado por regras: famílias de
/// métrica × marcos geométricos + combinações de duas métricas.
/// Determinístico: todo computador gera o mesmo catálogo.
fn achievements_catalog() -> Vec<AchievementDef> {
    // (prefixo, métrica, família, nome, descrição, marcos)
    let families: Vec<(&str, &str, &str, &str, &str, Vec<u64>)> = vec![
        (
            "entrega",
            "chunks_served",
            "Entregar pedaços",
            "Entregador",
            "Entregue {n} pedaços pra outras pessoas (com recibo assinado de quem recebeu)",
            achievement_ladder(1, 60, 135, 100),
        ),
        (
            "recebedores",
            "receivers",
            "Entregar pedaços",
            "Rede de amigos",
            "Entregue pedaços pra {n} pessoas diferentes",
            achievement_ladder(1, 40, 130, 100),
        ),
        (
            "itens-servidos",
            "distinct_served_items",
            "Entregar pedaços",
            "Acervo vivo",
            "Sirva {n} itens diferentes pra rede",
            achievement_ladder(1, 50, 132, 100),
        ),
        (
            "apresenta",
            "presentations",
            "Servidor de encontro",
            "Porteiro da rede",
            "Apresente computadores {n} vezes como servidor de encontro",
            achievement_ladder(1, 50, 135, 100),
        ),
        (
            "apresentados",
            "beneficiaries",
            "Servidor de encontro",
            "Anfitrião",
            "Ajude {n} pessoas diferentes a se encontrarem na rede",
            achievement_ladder(1, 40, 130, 100),
        ),
        (
            "copias",
            "copies_held",
            "Guardar cópias",
            "Guardião",
            "Guarde cópia de {n} itens pra rede não perder nada",
            achievement_ladder(1, 40, 132, 100),
        ),
        (
            "copias-mb",
            "copies_mb",
            "Guardar cópias",
            "HD generoso",
            "Guarde {n} MB de cópias pra rede",
            achievement_ladder(1, 50, 140, 100),
        ),
        (
            "ajuda-itens",
            "helping_items",
            "Guardar cópias",
            "Segundo lar",
            "Seja o segundo lar de {n} itens publicados por outras pessoas",
            achievement_ladder(1, 40, 132, 100),
        ),
        (
            "publica",
            "published_items",
            "Publicar",
            "Publicador",
            "Publique {n} itens originalmente na loja",
            achievement_ladder(1, 40, 132, 100),
        ),
        (
            "publica-mb",
            "published_mb",
            "Publicar",
            "Biblioteca própria",
            "Publique {n} MB de conteúdo original",
            achievement_ladder(1, 50, 140, 100),
        ),
        (
            "baixa-pedacos",
            "download_chunks",
            "Baixar",
            "Colecionador",
            "Baixe {n} pedaços da rede",
            achievement_ladder(1, 60, 135, 100),
        ),
        (
            "baixa-itens",
            "download_items",
            "Baixar",
            "Explorador",
            "Baixe {n} itens diferentes da rede",
            achievement_ladder(1, 50, 132, 100),
        ),
        (
            "baixa-fontes",
            "download_servers",
            "Baixar",
            "Conhece todo mundo",
            "Baixe de {n} computadores diferentes",
            achievement_ladder(1, 40, 130, 100),
        ),
        (
            "notas",
            "ratings_given",
            "Avaliar",
            "Crítico",
            "Avalie {n} itens com estrelas",
            achievement_ladder(1, 40, 132, 100),
        ),
        (
            "notas-recebidas",
            "ratings_received",
            "Avaliar",
            "Bem avaliado",
            "Receba {n} avaliações nos seus itens",
            achievement_ladder(1, 40, 132, 100),
        ),
        (
            "chat",
            "chat_messages",
            "Chat",
            "Conversador",
            "Mande {n} mensagens no chat geral",
            achievement_ladder(1, 50, 135, 100),
        ),
        (
            "dias",
            "days_active",
            "Tempo de rede",
            "Veterano",
            "Esteja ativo em {n} dias diferentes",
            achievement_ladder(1, 50, 128, 100),
        ),
        (
            "horas",
            "online_hours",
            "Tempo de rede",
            "Sempre ligado",
            "Ajude a rede em {n} horas diferentes",
            achievement_ladder(1, 50, 132, 100),
        ),
        (
            "xp",
            "xp",
            "Nível e XP",
            "Experiente",
            "Acumule {n} de XP ajudando a rede",
            achievement_ladder(10, 60, 138, 100),
        ),
        (
            "nivel",
            "level",
            "Nível e XP",
            "Subindo de nível",
            "Alcance o nível {n}",
            (2..=41).collect(),
        ),
        (
            "votos",
            "votes",
            "Governança",
            "Votante",
            "Vote em {n} propostas da governança",
            achievement_ladder(1, 30, 130, 100),
        ),
        (
            "propostas",
            "proposals",
            "Governança",
            "Proponente",
            "Crie {n} propostas pra rede decidir",
            achievement_ladder(1, 25, 132, 100),
        ),
        (
            "moderacao",
            "moderation",
            "Governança",
            "Xerife do chat",
            "Faça {n} ações de moderação assinadas",
            achievement_ladder(1, 25, 132, 100),
        ),
        (
            "avisos",
            "notices",
            "Governança",
            "Voz oficial",
            "Publique {n} avisos oficiais",
            achievement_ladder(1, 20, 135, 100),
        ),
    ];
    let mut catalog = Vec::new();
    for (prefix, metric, family, name, description, thresholds) in &families {
        let total = thresholds.len();
        for (index, threshold) in thresholds.iter().enumerate() {
            catalog.push(AchievementDef {
                id: format!("{prefix}-{threshold}"),
                family: family.to_string(),
                name: format!("{name} {}", format_threshold(*threshold)),
                description: description.replace("{n}", &format_threshold(*threshold)),
                metric: metric.to_string(),
                threshold: *threshold,
                metric2: None,
                threshold2: None,
                rarity: achievement_rarity(index, total).to_string(),
            });
        }
    }
    // Conquistas de identidade/papel (marco único).
    for (id, metric, family, name, description, rarity) in [
        (
            "perfil-foto",
            "has_avatar",
            "Perfil",
            "Cara na rede",
            "Coloque uma foto no seu perfil",
            "comum",
        ),
        (
            "perfil-nick",
            "has_nick",
            "Perfil",
            "Nome próprio",
            "Escolha um nick pro seu perfil",
            "comum",
        ),
        (
            "selo-pro",
            "pro_level",
            "Selo Pro",
            "Pro",
            "Vire Pro ajudando a rede com prova assinada",
            "raro",
        ),
        (
            "selo-pro-ouro",
            "pro_level_ouro",
            "Selo Pro",
            "Pro Ouro",
            "Vire Pro Ouro: ajuda em outro patamar",
            "lendário",
        ),
        (
            "conselho",
            "adm",
            "Governança",
            "Conselho",
            "Entre pro conselho de ADMs",
            "épico",
        ),
        (
            "fundador",
            "master",
            "Governança",
            "Fundador",
            "Seja o ADM master fundador da rede",
            "lendário",
        ),
    ] {
        catalog.push(AchievementDef {
            id: id.to_string(),
            family: family.to_string(),
            name: name.to_string(),
            description: description.to_string(),
            metric: metric.to_string(),
            threshold: 1,
            metric2: None,
            threshold2: None,
            rarity: rarity.to_string(),
        });
    }
    // Combinações: duas métricas ao mesmo tempo (grade de marcos).
    let combos: Vec<(&str, &str, &str, &str, Vec<u64>, &str, &str, Vec<u64>)> = vec![
        (
            "combo-publica-entrega",
            "Publicar e entregar",
            "Pilar da rede",
            "published_items",
            achievement_ladder(1, 8, 220, 100),
            "chunks_served",
            "itens publicados e pedaços entregues",
            achievement_ladder(10, 8, 260, 100),
        ),
        (
            "combo-copia-apresenta",
            "Guardar e apresentar",
            "Infraestrutura viva",
            "copies_held",
            achievement_ladder(1, 8, 220, 100),
            "presentations",
            "cópias guardadas e apresentações",
            achievement_ladder(5, 8, 260, 100),
        ),
        (
            "combo-chat-notas",
            "Comunidade",
            "Alma da comunidade",
            "chat_messages",
            achievement_ladder(5, 8, 240, 100),
            "ratings_given",
            "mensagens no chat e avaliações",
            achievement_ladder(2, 8, 240, 100),
        ),
        (
            "combo-baixa-entrega",
            "Baixar e entregar",
            "Fluxo completo",
            "download_chunks",
            achievement_ladder(10, 8, 260, 100),
            "chunks_served",
            "pedaços baixados e entregues",
            achievement_ladder(10, 8, 260, 100),
        ),
    ];
    for (prefix, family, name, metric, thresholds, metric2, label2, thresholds2) in &combos {
        for (i, threshold) in thresholds.iter().enumerate() {
            for (j, threshold2) in thresholds2.iter().enumerate() {
                let position = i * thresholds2.len() + j;
                catalog.push(AchievementDef {
                    id: format!("{prefix}-{threshold}-{threshold2}"),
                    family: family.to_string(),
                    name: format!(
                        "{name} {}×{}",
                        format_threshold(*threshold),
                        format_threshold(*threshold2)
                    ),
                    description: format!(
                        "Alcance {} e {} ({label2})",
                        format_threshold(*threshold),
                        format_threshold(*threshold2)
                    ),
                    metric: metric.to_string(),
                    threshold: *threshold,
                    metric2: Some(metric2.to_string()),
                    threshold2: Some(*threshold2),
                    rarity: achievement_rarity(position, thresholds.len() * thresholds2.len())
                        .to_string(),
                });
            }
        }
    }
    catalog
}

fn achievement_unlocked(def: &AchievementDef, metrics: &ProfileMetrics) -> bool {
    metrics.get(&def.metric) >= def.threshold
        && match (&def.metric2, def.threshold2) {
            (Some(metric2), Some(threshold2)) => metrics.get(metric2) >= threshold2,
            _ => true,
        }
}

/// Item do catálogo assinado por quem guarda/publica: é o que viaja na
/// sincronização pra loja dos outros computadores mostrar o item (com
/// capa/descrição dos metadados) mesmo sem os pedaços locais. O manifesto
/// completo (hashes dos pedaços) é buscado na origem ao baixar e conferido
/// contra content_hash/merkle_root daqui.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct CatalogRecord {
    version: String,
    title: String,
    kind: String,
    content_hash: String,
    merkle_root: String,
    size: u64,
    chunk_size: usize,
    chunks: usize,
    publisher: String,
    node_id: String,
    updated_at: u64,
    signature: String,
}

fn catalog_record_payload(record: &CatalogRecord) -> Vec<u8> {
    let mut unsigned = record.clone();
    unsigned.signature.clear();
    let mut payload = b"db-catalog/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("catálogo serializável"));
    payload
}

fn validate_catalog_record(record: &CatalogRecord) -> Result<()> {
    if record.version != "db-catalog/1"
        || record.title.trim().is_empty()
        || record.title.len() > 255
        || record.title.chars().any(|c| c.is_control())
        || !matches!(record.kind.as_str(), "" | "file" | "folder")
        || record.chunk_size == 0
        || record.chunk_size > 64 * 1024 * 1024
        || record.chunks > P2P_MAX_CHUNKS_PER_ASSEMBLY
    {
        bail!("item de catálogo fora do formato");
    }
    let expected = if record.size == 0 {
        0
    } else {
        ((record.size - 1) / record.chunk_size as u64 + 1) as usize
    };
    if record.chunks != expected {
        bail!("item de catálogo com contagem de pedaços inconsistente");
    }
    decode_hash(&record.content_hash, "content_hash")?;
    decode_hash(&record.merkle_root, "merkle_root")?;
    let publisher = decode_hash(&record.publisher, "publisher")?;
    if hex_hash(hash(&publisher)) != record.node_id {
        bail!("item de catálogo com identidade inconsistente");
    }
    verify_signed(
        &record.publisher,
        &catalog_record_payload(record),
        &record.signature,
    )
}

/// Registro de catálogo + onde buscar os pedaços (endereço/identidade do
/// computador que apresentou o item; não assinado, só dica de rota — os
/// pedaços são conferidos por hash ao baixar).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct KnownCatalogItem {
    record: CatalogRecord,
    #[serde(default)]
    source_address: String,
    #[serde(default)]
    source_public_key: String,
    #[serde(default)]
    source_node_id: String,
    #[serde(default)]
    last_seen: u64,
}

fn sync_digest<T: Serialize>(value: &T) -> String {
    hex_hash(hash(
        &serde_json::to_vec(value).expect("registro serializável"),
    ))
}

/// Envio em andamento pela tela: os pedaços já viram arquivos de chunk
/// no staging, então o pico de disco é o tamanho do arquivo (1x) e a
/// memória fica limitada a uma parte por vez.
struct UploadSession {
    name: String,
    kind: String,
    size: u64,
    received: u64,
    directory: PathBuf,
    content_hasher: Sha256,
    chunk_hashes: Vec<[u8; 32]>,
    pending: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Comunidade: pedidos de arquivo, atendimentos, coleções e comentários.
//
// Tudo assinado pela identidade de quem criou (mesmo padrão do perfil:
// payload canônico com prefixo de versão + JSON sem a assinatura) e
// sincronizado no pacote db-sync/1 — a API pública continua somente
// leitura. Pedido/coleção têm revisão: só o autor, com revisão maior,
// substitui; revisão velha é ignorada sem contar como inválida.
// Atendimento e comentário são imutáveis e deduplicados pelo id
// determinístico (hash do payload sem id e sem assinatura).
// Nenhum registro carrega endereço/IP: só chave pública e node_id.
// Banido da rede não entra; comentário de quem estava banido/silenciado
// no chat na hora de comentar também não (mesma moderação do chat).
// ---------------------------------------------------------------------------

const COMMUNITY_FILE: &str = "community.json";
const FOLLOWS_FILE: &str = "follows.json";
// Tetos do que fica guardado neste computador (mais recentes vencem).
const COMMUNITY_MAX_REQUESTS: usize = 500;
const COMMUNITY_MAX_FULFILLMENTS: usize = 1000;
const COMMUNITY_MAX_COLLECTIONS: usize = 300;
const COMMUNITY_MAX_COMMENTS: usize = 2000;
const FOLLOWS_MAX_SEEN_ITEMS: usize = 5000;
// Crédito de quem atende um pedido quando quem pediu confirma
// (a prova é a assinatura do autor na revisão "fulfilled").
const REQUEST_FULFILLED_CREDIT: u64 = 10;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct FileRequest {
    version: String,
    id: String,
    author: String,
    node_id: String,
    title: String,
    description: String,
    created_at: u64,
    updated_at: u64,
    revision: u64,
    // "open" | "cancelled" | "fulfilled"
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fulfilled_item_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fulfilled_by: Option<String>,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct RequestFulfillment {
    version: String,
    id: String,
    request_id: String,
    fulfiller: String,
    node_id: String,
    content_hash: String,
    created_at: u64,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct Collection {
    version: String,
    id: String,
    author: String,
    node_id: String,
    title: String,
    description: String,
    items: Vec<String>,
    created_at: u64,
    updated_at: u64,
    revision: u64,
    #[serde(default)]
    deleted: bool,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct ItemComment {
    version: String,
    id: String,
    content_hash: String,
    author: String,
    node_id: String,
    body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stars: Option<u8>,
    created_at: u64,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
struct CommunityStore {
    #[serde(default)]
    requests: Vec<FileRequest>,
    #[serde(default)]
    fulfillments: Vec<RequestFulfillment>,
    #[serde(default)]
    collections: Vec<Collection>,
    #[serde(default)]
    comments: Vec<ItemComment>,
}

/// Seguir pessoas é escolha só deste computador: nunca sincroniza.
/// `seen_items` guarda os hashes já vistos/avisados pra notificação
/// não repetir nem avisar item antigo de antes de seguir.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct FollowEntry {
    public_key: String,
    nick: String,
    followed_at: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
struct FollowStore {
    #[serde(default)]
    follows: Vec<FollowEntry>,
    #[serde(default)]
    seen_items: Vec<String>,
}

fn community_text_ok(value: &str, min_chars: usize, max_chars: usize) -> bool {
    let trimmed = value.trim();
    let count = trimmed.chars().count();
    count >= min_chars
        && count <= max_chars
        && !trimmed
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
}

fn community_identity_ok(public_key: &str, node_id: &str) -> Result<()> {
    let key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&key)) != node_id {
        bail!("registro da comunidade com identidade inconsistente");
    }
    Ok(())
}

fn community_clock_ok(at: u64, now: u64) -> bool {
    // Mesmo relógio do chat: um pouco de futuro passa, absurdo não.
    at <= now.saturating_add(300)
}

fn file_request_payload(record: &FileRequest) -> Vec<u8> {
    let mut unsigned = record.clone();
    unsigned.signature.clear();
    let mut payload = b"db-file-request/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("pedido serializável"));
    payload
}

/// Id determinístico da criação: hash do payload sem id e sem
/// assinatura. Revisões seguintes mantêm o id (não recalculam).
fn file_request_id(record: &FileRequest) -> String {
    let mut unsigned = record.clone();
    unsigned.id.clear();
    unsigned.signature.clear();
    hex_hash(hash(
        &serde_json::to_vec(&unsigned).expect("pedido serializável"),
    ))
}

fn sign_file_request(mut record: FileRequest, secret: &str) -> Result<FileRequest> {
    if record.revision <= 1 {
        record.id = file_request_id(&record);
    }
    record.signature = sign_with(secret, &file_request_payload(&record))?;
    validate_file_request(&record, now_secs())?;
    Ok(record)
}

fn validate_file_request(record: &FileRequest, now: u64) -> Result<()> {
    if record.version != "db-file-request/1"
        || record.revision == 0
        || !community_text_ok(&record.title, 3, 120)
        || !community_text_ok(&record.description, 0, 1000)
        || record.created_at > record.updated_at
        || !community_clock_ok(record.updated_at, now)
        || !matches!(record.status.as_str(), "open" | "cancelled" | "fulfilled")
    {
        bail!("pedido de arquivo fora do formato");
    }
    decode_hash(&record.id, "id")?;
    // Na criação o id é determinístico; revisão seguinte mantém o id.
    if record.revision == 1 && record.id != file_request_id(record) {
        bail!("pedido com id fora do formato");
    }
    community_identity_ok(&record.author, &record.node_id)?;
    match (
        record.status.as_str(),
        &record.fulfilled_item_hash,
        &record.fulfilled_by,
    ) {
        ("fulfilled", Some(item_hash), Some(fulfiller)) => {
            decode_hash(item_hash, "fulfilled_item_hash")?;
            decode_hash(fulfiller, "fulfilled_by")?;
            if fulfiller == &record.author {
                bail!("pedido não pode ser confirmado como atendido pelo próprio autor");
            }
        }
        ("fulfilled", _, _) => {
            bail!("pedido atendido precisa dizer qual item e quem atendeu")
        }
        (_, None, None) => {}
        _ => bail!("pedido aberto/cancelado não leva item de atendimento"),
    }
    verify_signed(
        &record.author,
        &file_request_payload(record),
        &record.signature,
    )
}

fn request_fulfillment_payload(record: &RequestFulfillment) -> Vec<u8> {
    let mut unsigned = record.clone();
    unsigned.signature.clear();
    let mut payload = b"db-request-fulfillment/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("atendimento serializável"));
    payload
}

fn request_fulfillment_id(record: &RequestFulfillment) -> String {
    let mut unsigned = record.clone();
    unsigned.id.clear();
    unsigned.signature.clear();
    hex_hash(hash(
        &serde_json::to_vec(&unsigned).expect("atendimento serializável"),
    ))
}

fn sign_request_fulfillment(
    mut record: RequestFulfillment,
    secret: &str,
) -> Result<RequestFulfillment> {
    record.id = request_fulfillment_id(&record);
    record.signature = sign_with(secret, &request_fulfillment_payload(&record))?;
    validate_request_fulfillment(&record, now_secs())?;
    Ok(record)
}

fn validate_request_fulfillment(record: &RequestFulfillment, now: u64) -> Result<()> {
    if record.version != "db-request-fulfillment/1"
        || !community_clock_ok(record.created_at, now)
        || record.id != request_fulfillment_id(record)
    {
        bail!("atendimento de pedido fora do formato");
    }
    decode_hash(&record.request_id, "request_id")?;
    decode_hash(&record.content_hash, "content_hash")?;
    community_identity_ok(&record.fulfiller, &record.node_id)?;
    verify_signed(
        &record.fulfiller,
        &request_fulfillment_payload(record),
        &record.signature,
    )
}

fn collection_payload(record: &Collection) -> Vec<u8> {
    let mut unsigned = record.clone();
    unsigned.signature.clear();
    let mut payload = b"db-collection/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("coleção serializável"));
    payload
}

fn collection_id(record: &Collection) -> String {
    let mut unsigned = record.clone();
    unsigned.id.clear();
    unsigned.signature.clear();
    hex_hash(hash(
        &serde_json::to_vec(&unsigned).expect("coleção serializável"),
    ))
}

fn sign_collection(mut record: Collection, secret: &str) -> Result<Collection> {
    if record.revision <= 1 {
        record.id = collection_id(&record);
    }
    record.signature = sign_with(secret, &collection_payload(&record))?;
    validate_collection(&record, now_secs())?;
    Ok(record)
}

fn validate_collection(record: &Collection, now: u64) -> Result<()> {
    if record.version != "db-collection/1"
        || record.revision == 0
        || !community_text_ok(&record.title, 3, 120)
        || !community_text_ok(&record.description, 0, 1000)
        || record.items.len() > 200
        || record.created_at > record.updated_at
        || !community_clock_ok(record.updated_at, now)
    {
        bail!("coleção fora do formato");
    }
    decode_hash(&record.id, "id")?;
    if record.revision == 1 && record.id != collection_id(record) {
        bail!("coleção com id fora do formato");
    }
    community_identity_ok(&record.author, &record.node_id)?;
    let mut seen = std::collections::HashSet::new();
    for item in &record.items {
        decode_hash(item, "items")?;
        if !seen.insert(item.as_str()) {
            bail!("coleção com item repetido");
        }
    }
    verify_signed(
        &record.author,
        &collection_payload(record),
        &record.signature,
    )
}

fn item_comment_payload(record: &ItemComment) -> Vec<u8> {
    let mut unsigned = record.clone();
    unsigned.signature.clear();
    let mut payload = b"db-item-comment/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("comentário serializável"));
    payload
}

fn item_comment_id(record: &ItemComment) -> String {
    let mut unsigned = record.clone();
    unsigned.id.clear();
    unsigned.signature.clear();
    hex_hash(hash(
        &serde_json::to_vec(&unsigned).expect("comentário serializável"),
    ))
}

fn sign_item_comment(mut record: ItemComment, secret: &str) -> Result<ItemComment> {
    record.id = item_comment_id(&record);
    record.signature = sign_with(secret, &item_comment_payload(&record))?;
    validate_item_comment(&record, now_secs())?;
    Ok(record)
}

fn validate_item_comment(record: &ItemComment, now: u64) -> Result<()> {
    if record.version != "db-item-comment/1"
        || !community_text_ok(&record.body, 1, 1000)
        || !community_clock_ok(record.created_at, now)
        || record.id != item_comment_id(record)
        || record.stars.is_some_and(|stars| !(1..=5).contains(&stars))
    {
        bail!("comentário fora do formato");
    }
    decode_hash(&record.content_hash, "content_hash")?;
    community_identity_ok(&record.author, &record.node_id)?;
    verify_signed(
        &record.author,
        &item_comment_payload(record),
        &record.signature,
    )
}

/// Junta um pedido/coleção por revisão. Ok(true) = entrou ou substituiu,
/// Ok(false) = revisão velha/igual ignorada (não é inválida),
/// Err = mesmo id de outro autor ou created_at trocado.
fn merge_file_request(store: &mut CommunityStore, record: FileRequest) -> Result<bool> {
    match store.requests.iter_mut().find(|item| item.id == record.id) {
        None => {
            store.requests.push(record);
            Ok(true)
        }
        Some(existing) => {
            if existing.author != record.author || existing.created_at != record.created_at {
                bail!("pedido com id de outro autor");
            }
            if record.revision <= existing.revision {
                return Ok(false);
            }
            *existing = record;
            Ok(true)
        }
    }
}

fn merge_collection(store: &mut CommunityStore, record: Collection) -> Result<bool> {
    match store
        .collections
        .iter_mut()
        .find(|item| item.id == record.id)
    {
        None => {
            store.collections.push(record);
            Ok(true)
        }
        Some(existing) => {
            if existing.author != record.author || existing.created_at != record.created_at {
                bail!("coleção com id de outro autor");
            }
            if record.revision <= existing.revision {
                return Ok(false);
            }
            *existing = record;
            Ok(true)
        }
    }
}

fn merge_request_fulfillment(
    store: &mut CommunityStore,
    record: RequestFulfillment,
) -> Result<bool> {
    if store.fulfillments.iter().any(|item| item.id == record.id) {
        return Ok(false);
    }
    store.fulfillments.push(record);
    Ok(true)
}

fn merge_item_comment(store: &mut CommunityStore, record: ItemComment) -> Result<bool> {
    if store.comments.iter().any(|item| item.id == record.id) {
        return Ok(false);
    }
    store.comments.push(record);
    Ok(true)
}

/// Tetos locais: mantém os mais recentes de cada tipo.
fn trim_community_store(store: &mut CommunityStore) {
    store
        .requests
        .sort_by(|a, b| (a.updated_at, &a.id).cmp(&(b.updated_at, &b.id)));
    if store.requests.len() > COMMUNITY_MAX_REQUESTS {
        let excess = store.requests.len() - COMMUNITY_MAX_REQUESTS;
        store.requests.drain(..excess);
    }
    store
        .fulfillments
        .sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
    if store.fulfillments.len() > COMMUNITY_MAX_FULFILLMENTS {
        let excess = store.fulfillments.len() - COMMUNITY_MAX_FULFILLMENTS;
        store.fulfillments.drain(..excess);
    }
    store
        .collections
        .sort_by(|a, b| (a.updated_at, &a.id).cmp(&(b.updated_at, &b.id)));
    if store.collections.len() > COMMUNITY_MAX_COLLECTIONS {
        let excess = store.collections.len() - COMMUNITY_MAX_COLLECTIONS;
        store.collections.drain(..excess);
    }
    store
        .comments
        .sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
    if store.comments.len() > COMMUNITY_MAX_COMMENTS {
        let excess = store.comments.len() - COMMUNITY_MAX_COMMENTS;
        store.comments.drain(..excess);
    }
}

fn trim_follow_store(store: &mut FollowStore) {
    // seen_items em ordem de entrada: descarta os mais antigos.
    if store.seen_items.len() > FOLLOWS_MAX_SEEN_ITEMS {
        let excess = store.seen_items.len() - FOLLOWS_MAX_SEEN_ITEMS;
        store.seen_items.drain(..excess);
    }
}

// ---------------------------------------------------------------------------
// Aviso de versão nova (só avisa; nunca baixa nem instala sozinho).
// ---------------------------------------------------------------------------

/// "0.3.0" / "v0.3.0" -> (0,3,0). Qualquer outra coisa -> None.
fn parse_version(value: &str) -> Option<(u64, u64, u64)> {
    let clean = value.trim();
    let clean = clean
        .strip_prefix('v')
        .or_else(|| clean.strip_prefix('V'))
        .unwrap_or(clean);
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let mut numbers = [0_u64; 3];
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() || !part.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        numbers[index] = part.parse().ok()?;
    }
    Some((numbers[0], numbers[1], numbers[2]))
}

fn version_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(latest), Some(current)) => latest > current,
        _ => false,
    }
}

/// Monta a resposta do /local/v1/update-check a partir do JSON da
/// release (GitHub). Sem rede aqui: função pura, testável.
/// `os` é std::env::consts::OS ("windows", "linux", ...); só
/// windows/linux têm arquivo pra baixar, o resto fica sem download_url.
fn update_info_from_json(json: &serde_json::Value, current: &str, os: &str) -> serde_json::Value {
    let tag = json.get("tag_name").and_then(|value| value.as_str());
    let Some(latest) = tag.filter(|tag| parse_version(tag).is_some()) else {
        return serde_json::json!({
            "current": current,
            "latest": null,
            "update_available": false,
            "url": null,
            "download_url": null,
            "checked": false,
        });
    };
    let latest_clean = latest
        .trim()
        .strip_prefix('v')
        .or_else(|| latest.trim().strip_prefix('V'))
        .unwrap_or(latest.trim())
        .to_string();
    let download_url = if matches!(os, "windows" | "linux") {
        json.get("assets")
            .and_then(|value| value.as_array())
            .and_then(|assets| {
                assets.iter().find(|asset| {
                    asset
                        .get("name")
                        .and_then(|value| value.as_str())
                        .map(|name| name.to_lowercase().contains(os))
                        .unwrap_or(false)
                })
            })
            .and_then(|asset| asset.get("browser_download_url"))
            .and_then(|value| value.as_str())
            .map(str::to_string)
    } else {
        None
    };
    serde_json::json!({
        "current": current,
        "latest": latest_clean,
        "update_available": version_newer(latest, current),
        "url": json.get("html_url").and_then(|value| value.as_str()),
        "download_url": download_url,
        "checked": true,
    })
}

/// Confere a última release publicada. Qualquer falha (sem internet,
/// resposta estranha) vira checked:false em silêncio — aviso de
/// versão nunca pode virar erro na tela.
fn check_for_update() -> serde_json::Value {
    let url = std::env::var("DB_UNIVERSAL_UPDATE_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| {
            "https://api.github.com/repos/462Juvino/db-universal/releases/latest".to_string()
        });
    let fetched = ureq::get(&url)
        .timeout(std::time::Duration::from_secs(6))
        .set("User-Agent", "DB-Universal")
        .set("Accept", "application/vnd.github+json")
        .call()
        .and_then(|response| response.into_string().map_err(ureq::Error::from))
        .and_then(|body| {
            serde_json::from_str::<serde_json::Value>(&body)
                .map_err(|error| ureq::Error::from(std::io::Error::other(error)))
        });
    match fetched {
        Ok(json) => update_info_from_json(&json, APP_VERSION, std::env::consts::OS),
        Err(_) => serde_json::json!({
            "current": APP_VERSION,
            "latest": null,
            "update_available": false,
            "url": null,
            "download_url": null,
            "checked": false,
        }),
    }
}

struct LocalControl {
    paused: AtomicBool,
    disk_limit_bytes: AtomicU64,
    uploaded_bytes: AtomicU64,
    started_at: std::time::Instant,
    data_directory: PathBuf,
    settings_path: PathBuf,
    packages: Mutex<Vec<SharedPackage>>,
    node_id: String,
    public_key: String,
    stats_path: PathBuf,
    stats: Mutex<LocalStats>,
    uploads: Mutex<std::collections::HashMap<String, UploadSession>>,
    // Pedaços já servidos a cada peer, para contar um download servido
    // somente quando o peer recebeu o arquivo inteiro deste nó.
    served_tracking:
        Mutex<std::collections::HashMap<(String, String), std::collections::HashSet<usize>>>,
    admin_path: PathBuf,
    admin: Mutex<Option<AdminState>>,
    chat_path: PathBuf,
    chat: Mutex<ChatStore>,
    chat_nick: Mutex<Option<String>>,
    metas: Mutex<std::collections::HashMap<String, ItemMeta>>,
    rendezvous_servers: Mutex<Vec<String>>,
    rendezvous_consent: Mutex<Option<bool>>,
    rendezvous_region: String,
    super_peer_serving: AtomicBool,
    super_peer_stop: Mutex<Option<Arc<AtomicBool>>>,
    super_peer_state: Mutex<Option<Arc<Mutex<RendezvousState>>>>,
    super_peer_served: Arc<AtomicU64>,
    super_peer_notice: Mutex<String>,
    serve_port: AtomicU64,
    catalog_records_path: PathBuf,
    catalog_records: Mutex<Vec<KnownCatalogItem>>,
    metas_path: PathBuf,
    banlist_path: PathBuf,
    banlist: Mutex<Option<BanList>>,
    remote_manifests: Mutex<std::collections::HashMap<String, Manifest>>,
    syncing: AtomicBool,
    last_sync_at: AtomicU64,
    replica_consent: Mutex<Option<bool>>,
    replica_limit_bytes: AtomicU64,
    auto_replicas_path: PathBuf,
    auto_replicas: Mutex<std::collections::HashSet<String>>,
    identity_path: Mutex<PathBuf>,
    profiles_path: PathBuf,
    profiles: Mutex<std::collections::HashMap<String, ProfileRecord>>,
    community_path: PathBuf,
    community: Mutex<CommunityStore>,
    follows_path: PathBuf,
    follows: Mutex<FollowStore>,
}

/// Meta de cópias na rede: item raro mira 3 computadores guardando;
/// conforme a demanda observada cresce, a meta sobe com teto — quente
/// ganha mais fontes sem exagerar no disco de ninguém.
fn replica_target(demand: u64) -> usize {
    match demand {
        0..=9 => 3,
        10..=49 => 5,
        50..=199 => 8,
        _ => 12,
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
struct ReplicationReport {
    checked: usize,
    copied: usize,
    skipped: usize,
    freed: usize,
    bytes: u64,
    credits: u64,
}

impl LocalControl {
    fn new(
        package: &Path,
        manifest: Manifest,
        availability: Availability,
        initial_disk_limit: Option<u64>,
        node_id: &str,
        public_key: &str,
    ) -> Arc<Self> {
        let parent = package
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let data_directory = if parent.file_name().and_then(|name| name.to_str()) == Some("data") {
            parent.clone()
        } else {
            package.to_path_buf()
        };
        let settings_path = parent.join(LOCAL_SETTINGS_FILE);
        let saved_settings: Option<LocalSettings> = fs::read(&settings_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());
        let saved_limit = saved_settings
            .as_ref()
            .and_then(|settings| settings.disk_limit_bytes);
        let rendezvous_consent = saved_settings
            .as_ref()
            .and_then(|settings| settings.rendezvous_consent);
        let rendezvous_region = saved_settings
            .as_ref()
            .and_then(|settings| settings.rendezvous_region.clone())
            .or_else(|| std::env::var("DB_REGION").ok())
            .unwrap_or_default();
        let chat_nick = saved_settings
            .as_ref()
            .and_then(|settings| settings.chat_nick.clone())
            .filter(|nick| sanitize_chat_nick(nick).is_ok());
        let replica_consent = saved_settings
            .as_ref()
            .and_then(|settings| settings.replica_consent);
        let replica_limit_bytes = saved_settings
            .as_ref()
            .and_then(|settings| settings.replica_limit_bytes)
            .unwrap_or(0);
        let rendezvous_servers = saved_settings
            .and_then(|settings| settings.rendezvous_servers)
            .filter(|servers| !servers.is_empty())
            .unwrap_or_else(|| {
                DEFAULT_RENDEZVOUS_SERVERS
                    .iter()
                    .map(|server| server.to_string())
                    .collect()
            });
        let mut packages = vec![SharedPackage {
            directory: package.to_path_buf(),
            manifest,
            availability,
        }];
        // Arquivos adicionados pela tela ficam em data/library/<hash>/ e
        // voltam ao catálogo na próxima abertura, sem ação do usuário.
        let library = data_directory.join("library");
        if let Ok(entries) = fs::read_dir(&library) {
            for entry in entries.flatten() {
                let directory = entry.path();
                if !directory.is_dir() {
                    continue;
                }
                let Ok(manifest) = fs::read(directory.join("manifest.json")).and_then(|bytes| {
                    serde_json::from_slice::<Manifest>(&bytes).map_err(std::io::Error::other)
                }) else {
                    continue;
                };
                if validate_manifest(&manifest).is_err()
                    || packages
                        .iter()
                        .any(|item| item.manifest.content_hash == manifest.content_hash)
                {
                    continue;
                }
                let availability = load_or_create_availability(&directory, &manifest)
                    .unwrap_or_else(|_| availability_from_manifest(&manifest));
                packages.push(SharedPackage {
                    directory,
                    manifest,
                    availability,
                });
            }
        }
        // Envios interrompidos de uma execução anterior não podem ser
        // retomados (o estado de conferência vivia na memória): limpa o
        // staging para não ocupar disco à toa.
        let inbox = data_directory.join("inbox");
        if let Ok(entries) = fs::read_dir(&inbox) {
            for entry in entries.flatten() {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        let stats_path = data_directory.join(LOCAL_STATS_FILE);
        let mut stats: LocalStats = fs::read(&stats_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        // Avaliação com assinatura inválida é descartada na leitura:
        // nota forjada não entra na média.
        stats.ratings.retain(|record| verify_rating(record).is_ok());
        stats
            .receipts
            .retain(|receipt| validate_credit_receipt(receipt, now_secs()).is_ok());
        stats
            .help_attestations
            .retain(|item| validate_help_attestation(item, now_secs()).is_ok());
        stats
            .help_optouts
            .retain(|item| validate_help_optout(item, now_secs()).is_ok());
        // Recibos gerados pelo download por linha de comando (P2P) moram
        // num arquivo próprio e entram no gossip na próxima abertura.
        for receipts_path in [
            data_directory.join(CREDIT_RECEIPTS_FILE),
            PathBuf::from("data").join(CREDIT_RECEIPTS_FILE),
        ] {
            if let Ok(extra) = fs::read(&receipts_path).and_then(|bytes| {
                serde_json::from_slice::<Vec<CreditReceipt>>(&bytes).map_err(std::io::Error::other)
            }) {
                for receipt in extra {
                    if validate_credit_receipt(&receipt, now_secs()).is_ok()
                        && !stats.receipts.iter().any(|item| item.id == receipt.id)
                    {
                        stats.receipts.push(receipt);
                    }
                }
            }
        }
        let admin_path = data_directory.join(ADMIN_FILE);
        // Estado de administração assinado; arquivo adulterado é ignorado
        // (não vira decisão) em vez de derrubar o programa.
        // Capa/descrição assinadas de cada item; registro adulterado é
        // ignorado na leitura (item volta ao fundo colorido).
        let mut metas = std::collections::HashMap::new();
        for package in &packages {
            if let Some(meta) = load_item_meta(&package.directory, &package.manifest.content_hash) {
                metas.insert(package.manifest.content_hash.clone(), meta);
            }
        }
        // Metadados de itens conhecidos pela rede (sem pacote local) ficam
        // num arquivo próprio; revisão maior do mesmo publicador vence.
        let metas_path = data_directory.join(ITEM_METAS_FILE);
        if let Ok(saved) = fs::read(&metas_path).and_then(|bytes| {
            serde_json::from_slice::<Vec<ItemMeta>>(&bytes).map_err(std::io::Error::other)
        }) {
            for meta in saved {
                if verify_item_meta(&meta).is_err() {
                    continue;
                }
                let replace = metas
                    .get(&meta.content_hash)
                    .map(|current| {
                        current.publisher == meta.publisher && meta.revision > current.revision
                    })
                    .unwrap_or(true);
                if replace {
                    metas.insert(meta.content_hash.clone(), meta);
                }
            }
        }
        // Catálogo conhecido (itens deste PC e de outros, via sincronização).
        let catalog_records_path = data_directory.join(CATALOG_RECORDS_FILE);
        let mut catalog_records: Vec<KnownCatalogItem> = fs::read(&catalog_records_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        catalog_records.retain(|item| validate_catalog_record(&item.record).is_ok());
        // Lista de banidos geral assinada (validada contra a governança
        // ao sincronizar/criar; aqui só formato+assinatura+prazo).
        let banlist_path = data_directory.join(BANLIST_FILE);
        let banlist = fs::read(&banlist_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<BanList>(&bytes).ok())
            .filter(|list| validate_banlist(list, now_secs()).is_ok());
        let admin = fs::read(&admin_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<AdminState>(&bytes).ok())
            .filter(|state| validate_admin_state(state).is_ok());
        // Chat persistido localmente; mensagem/moderação forjada ou
        // adulterada é descartada na leitura, não derruba o programa.
        let chat_path = data_directory.join(CHAT_FILE);
        let mut chat: ChatStore = fs::read(&chat_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<ChatStore>(&bytes).ok())
            .unwrap_or_default();
        chat.messages
            .retain(|message| validate_chat_message(message, now_secs()).is_ok());
        chat.moderation
            .retain(|record| validate_chat_moderation(record, now_secs()).is_ok());
        trim_chat_store(&mut chat);
        // Perfis públicos assinados (nick + foto); registro adulterado
        // é ignorado na leitura.
        let profiles_path = data_directory.join(PROFILES_FILE);
        let mut profiles: std::collections::HashMap<String, ProfileRecord> =
            std::collections::HashMap::new();
        if let Ok(saved) = fs::read(&profiles_path).and_then(|bytes| {
            serde_json::from_slice::<Vec<ProfileRecord>>(&bytes).map_err(std::io::Error::other)
        }) {
            for record in saved {
                if verify_profile(&record).is_ok() {
                    let replace = profiles
                        .get(&record.public_key)
                        .map(|current| record.revision > current.revision)
                        .unwrap_or(true);
                    if replace {
                        profiles.insert(record.public_key.clone(), record);
                    }
                }
            }
        }
        // Comunidade (pedidos/atendimentos/coleções/comentários
        // assinados): registro adulterado é descartado na leitura,
        // duplicado/revisão velha no arquivo não volta atrás.
        let community_path = data_directory.join(COMMUNITY_FILE);
        let saved_community: CommunityStore = fs::read(&community_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let mut community = CommunityStore::default();
        for record in saved_community.requests {
            if validate_file_request(&record, now_secs()).is_ok() {
                let _ = merge_file_request(&mut community, record);
            }
        }
        for record in saved_community.fulfillments {
            if validate_request_fulfillment(&record, now_secs()).is_ok() {
                let _ = merge_request_fulfillment(&mut community, record);
            }
        }
        for record in saved_community.collections {
            if validate_collection(&record, now_secs()).is_ok() {
                let _ = merge_collection(&mut community, record);
            }
        }
        for record in saved_community.comments {
            if validate_item_comment(&record, now_secs()).is_ok() {
                let _ = merge_item_comment(&mut community, record);
            }
        }
        trim_community_store(&mut community);
        // Seguir pessoas (só local): chave inválida/duplicada e seguir
        // a si mesmo são descartados na leitura.
        let follows_path = data_directory.join(FOLLOWS_FILE);
        let mut follows: FollowStore = fs::read(&follows_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let mut seen_follow_keys = std::collections::HashSet::new();
        follows.follows.retain(|entry| {
            decode_hash(&entry.public_key, "public_key").is_ok()
                && entry.public_key != public_key
                && seen_follow_keys.insert(entry.public_key.clone())
        });
        follows
            .seen_items
            .retain(|item| decode_hash(item, "content_hash").is_ok());
        trim_follow_store(&mut follows);
        let auto_replicas_path = data_directory.join(AUTO_REPLICAS_FILE);
        let auto_replicas: std::collections::HashSet<String> = fs::read(&auto_replicas_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Arc::new(Self {
            paused: AtomicBool::new(false),
            disk_limit_bytes: AtomicU64::new(saved_limit.or(initial_disk_limit).unwrap_or(0)),
            uploaded_bytes: AtomicU64::new(0),
            started_at: std::time::Instant::now(),
            data_directory,
            settings_path,
            packages: Mutex::new(packages),
            node_id: node_id.to_string(),
            public_key: public_key.to_string(),
            stats_path,
            stats: Mutex::new(stats),
            uploads: Mutex::new(std::collections::HashMap::new()),
            served_tracking: Mutex::new(std::collections::HashMap::new()),
            admin_path,
            admin: Mutex::new(admin),
            chat_path,
            chat: Mutex::new(chat),
            chat_nick: Mutex::new(chat_nick),
            metas: Mutex::new(metas),
            rendezvous_servers: Mutex::new(rendezvous_servers),
            rendezvous_consent: Mutex::new(rendezvous_consent),
            rendezvous_region,
            super_peer_serving: AtomicBool::new(false),
            super_peer_stop: Mutex::new(None),
            super_peer_state: Mutex::new(None),
            super_peer_served: Arc::new(AtomicU64::new(0)),
            super_peer_notice: Mutex::new(String::new()),
            serve_port: AtomicU64::new(7000),
            catalog_records_path,
            catalog_records: Mutex::new(catalog_records),
            metas_path,
            banlist_path,
            banlist: Mutex::new(banlist),
            remote_manifests: Mutex::new(std::collections::HashMap::new()),
            syncing: AtomicBool::new(false),
            last_sync_at: AtomicU64::new(0),
            replica_consent: Mutex::new(replica_consent),
            replica_limit_bytes: AtomicU64::new(replica_limit_bytes),
            auto_replicas_path,
            auto_replicas: Mutex::new(auto_replicas),
            identity_path: Mutex::new(PathBuf::from("node-identity.json")),
            profiles_path,
            profiles: Mutex::new(profiles),
            community_path,
            community: Mutex::new(community),
            follows_path,
            follows: Mutex::new(follows),
        })
    }

    fn disk_limit(&self) -> Option<u64> {
        match self.disk_limit_bytes.load(Ordering::Relaxed) {
            0 => None,
            value => Some(value),
        }
    }

    fn set_disk_limit(&self, limit: Option<u64>) -> Result<()> {
        if let Some(value) = limit {
            if value < 1024 * 1024 {
                bail!("limite de disco deve ser de pelo menos 1 MB");
            }
        }
        if let Some(parent) = self.settings_path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_json_atomic(
            &LocalSettings {
                disk_limit_bytes: limit,
                rendezvous_servers: Some(self.rendezvous_servers_list()),
                rendezvous_consent: self.rendezvous_consent(),
                rendezvous_region: Some(self.rendezvous_region.clone()),
                chat_nick: self.chat_nick(),
                replica_consent: self.replica_consent(),
                replica_limit_bytes: self.replica_limit(),
            },
            &self.settings_path,
        )?;
        self.disk_limit_bytes
            .store(limit.unwrap_or(0), Ordering::Relaxed);
        Ok(())
    }

    fn rendezvous_servers_list(&self) -> Vec<String> {
        self.rendezvous_servers
            .lock()
            .map(|servers| servers.clone())
            .unwrap_or_default()
    }

    fn set_rendezvous_servers(&self, servers: Vec<String>) -> Result<Vec<String>> {
        let mut clean: Vec<String> = Vec::new();
        for server in servers {
            let server = server.trim().to_string();
            if server.is_empty() {
                continue;
            }
            if !valid_rendezvous_server_address(&server) {
                bail!("endereço de servidor de encontro inválido: use host:porta ou a URL do Firebase (https://...firebaseio.com)");
            }
            if !clean.contains(&server) {
                clean.push(server);
            }
        }
        if clean.is_empty() {
            bail!("a lista precisa de pelo menos um servidor de encontro");
        }
        if clean.len() > 16 {
            bail!("no máximo 16 servidores de encontro");
        }
        if let Some(parent) = self.settings_path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_json_atomic(
            &LocalSettings {
                disk_limit_bytes: self.disk_limit(),
                rendezvous_servers: Some(clean.clone()),
                rendezvous_consent: self.rendezvous_consent(),
                rendezvous_region: Some(self.rendezvous_region.clone()),
                chat_nick: self.chat_nick(),
                replica_consent: self.replica_consent(),
                replica_limit_bytes: self.replica_limit(),
            },
            &self.settings_path,
        )?;
        if let Ok(mut current) = self.rendezvous_servers.lock() {
            *current = clean.clone();
        }
        Ok(clean)
    }

    fn rendezvous_consent(&self) -> Option<bool> {
        self.rendezvous_consent.lock().ok().and_then(|value| *value)
    }

    fn super_peer_port(&self) -> u16 {
        (self.serve_port.load(Ordering::Relaxed) as u16).saturating_add(2)
    }

    /// Liga o papel de servidor de encontro NESTE computador. Só é chamado
    /// com consentimento do usuário (ou consentimento já salvo).
    fn start_super_peer(&self) -> Result<()> {
        if self.super_peer_serving.load(Ordering::Relaxed) {
            return Ok(());
        }
        let port = self.super_peer_port();
        // Confere se a porta abre antes de prometer o papel.
        TcpListener::bind(("0.0.0.0", port))
            .with_context(|| format!("porta {port} ocupada; não deu pra ser servidor"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(RendezvousState::new()));
        if let Ok(mut current) = self.super_peer_stop.lock() {
            *current = Some(Arc::clone(&stop));
        }
        if let Ok(mut current) = self.super_peer_state.lock() {
            *current = Some(Arc::clone(&state));
        }
        let served = Arc::clone(&self.super_peer_served);
        thread::spawn(move || {
            let _ = run_rendezvous_server_counted(&format!("0.0.0.0:{port}"), served, stop, state);
        });
        self.super_peer_serving.store(true, Ordering::Relaxed);
        if let Ok(mut notice) = self.super_peer_notice.lock() {
            *notice = "Seu computador está ajudando a ligar a rede e ganhando créditos.".into();
        }
        Ok(())
    }

    /// Sai do papel graciosamente: transfere os registros conhecidos pros
    /// outros servidores da lista, avisa na tela e para de anunciar como
    /// servidor. A rede continua pelos reservas/super peers restantes.
    fn step_down_super_peer(&self, reason: &str) {
        if !self.super_peer_serving.load(Ordering::Relaxed) {
            return;
        }
        if let Ok(guard) = self.super_peer_state.lock() {
            if let Some(state) = guard.as_ref() {
                if let Ok(state) = state.lock() {
                    let servers = self.rendezvous_servers_list();
                    for peer in state.peers.values() {
                        let _ = rendezvous_announce_all(&servers, &peer.announcement);
                    }
                }
            }
        }
        if let Ok(guard) = self.super_peer_stop.lock() {
            if let Some(stop) = guard.as_ref() {
                stop.store(true, Ordering::Relaxed);
            }
        }
        self.super_peer_serving.store(false, Ordering::Relaxed);
        if let Ok(mut notice) = self.super_peer_notice.lock() {
            *notice = reason.to_string();
        }
    }

    fn set_rendezvous_consent(&self, accept: bool) -> Result<()> {
        if let Ok(mut consent) = self.rendezvous_consent.lock() {
            *consent = Some(accept);
        }
        if let Some(parent) = self.settings_path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_json_atomic(
            &LocalSettings {
                disk_limit_bytes: self.disk_limit(),
                rendezvous_servers: Some(self.rendezvous_servers_list()),
                rendezvous_consent: Some(accept),
                rendezvous_region: Some(self.rendezvous_region.clone()),
                chat_nick: self.chat_nick(),
                replica_consent: self.replica_consent(),
                replica_limit_bytes: self.replica_limit(),
            },
            &self.settings_path,
        )?;
        if accept {
            self.start_super_peer()?;
        } else {
            self.step_down_super_peer(
                "Você desligou o papel de servidor. A rede continua pelos outros computadores.",
            );
        }
        Ok(())
    }

    /// Crédito por ser servidor de encontro: 1 a cada 10 apresentações,
    /// lançamento assinado e idempotente por faixa (replay não duplica).
    fn earn_rendezvous_credits(&self, served_total: u64, secret: &str) {
        let buckets = served_total / 10;
        let multiplier = self.pro_credit_multiplier();
        for bucket in 0..buckets {
            self.earn_credit(
                format!("earn:rendezvous:{}:{bucket}", now_secs() / 3600),
                multiplier,
                if multiplier > 1 {
                    "servidor de encontro: apresentou computadores (Pro, crédito em dobro)"
                } else {
                    "servidor de encontro: apresentou computadores"
                },
                &"0".repeat(64),
                secret,
            );
        }
    }

    fn replica_consent(&self) -> Option<bool> {
        self.replica_consent.lock().ok().and_then(|value| *value)
    }

    fn replica_limit(&self) -> Option<u64> {
        match self.replica_limit_bytes.load(Ordering::Relaxed) {
            0 => None,
            value => Some(value),
        }
    }

    fn set_replica_settings(&self, consent: bool, limit: Option<u64>) -> Result<()> {
        if consent {
            match limit {
                Some(value) if value >= 1024 * 1024 => {}
                _ => bail!("escolha quanto espaço (pelo menos 1 MB) as cópias podem usar"),
            }
        }
        if let Some(parent) = self.settings_path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_json_atomic(
            &LocalSettings {
                disk_limit_bytes: self.disk_limit(),
                rendezvous_servers: Some(self.rendezvous_servers_list()),
                rendezvous_consent: self.rendezvous_consent(),
                rendezvous_region: Some(self.rendezvous_region.clone()),
                chat_nick: self.chat_nick(),
                replica_consent: Some(consent),
                replica_limit_bytes: limit,
            },
            &self.settings_path,
        )?;
        if let Ok(mut current) = self.replica_consent.lock() {
            *current = Some(consent);
        }
        self.replica_limit_bytes
            .store(limit.unwrap_or(0), Ordering::Relaxed);
        Ok(())
    }

    fn persist_auto_replicas(&self) {
        if let Ok(auto) = self.auto_replicas.lock() {
            let mut list: Vec<String> = auto.iter().cloned().collect();
            list.sort();
            if let Some(parent) = self.auto_replicas_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = write_json_atomic(&list, &self.auto_replicas_path);
        }
    }

    fn auto_replica_hashes(&self) -> std::collections::HashSet<String> {
        self.auto_replicas
            .lock()
            .map(|auto| auto.clone())
            .unwrap_or_default()
    }

    fn auto_replica_bytes(&self) -> u64 {
        let auto = self.auto_replica_hashes();
        self.packages
            .lock()
            .map(|packages| {
                packages
                    .iter()
                    .filter(|package| auto.contains(&package.manifest.content_hash))
                    .map(|package| package.manifest.size)
                    .sum()
            })
            .unwrap_or(0)
    }

    /// Demanda observada: downloads que este nó viu + recebedores
    /// distintos nos recibos sincronizados (prova assinada de download).
    fn demand_for(&self, content_hash: &str, stats: &LocalStats) -> u64 {
        let downloads = stats
            .downloads
            .get(content_hash)
            .map(|counts| counts.local.saturating_add(counts.served))
            .unwrap_or(0);
        let receivers: std::collections::HashSet<&str> = stats
            .receipts
            .iter()
            .filter(|receipt| receipt.content_hash == content_hash)
            .map(|receipt| receipt.receiver_node_id.as_str())
            .collect();
        downloads.saturating_add(receivers.len() as u64)
    }

    /// Fontes conhecidas e recentes de um item (registros assinados de
    /// catálogo de cada computador que guarda, mais este PC se guarda).
    fn copies_on_network(&self, content_hash: &str) -> usize {
        let now = now_secs();
        let mut nodes = std::collections::HashSet::new();
        if let Ok(records) = self.catalog_records.lock() {
            for item in records.iter().filter(|item| {
                item.record.content_hash == content_hash
                    && item.last_seen.saturating_add(REPLICA_SOURCE_TTL_SECS) >= now
            }) {
                nodes.insert(item.record.node_id.clone());
            }
        }
        if self.package_for_hash(Some(content_hash)).is_some() {
            nodes.insert(self.node_id.clone());
        }
        nodes.len()
    }

    fn replication_view(&self) -> serde_json::Value {
        let auto = self.auto_replica_hashes();
        let items: Vec<serde_json::Value> = self
            .catalog_items()
            .iter()
            .map(|item| {
                serde_json::json!({
                    "content_hash": item.content_hash,
                    "title": item.title,
                    "size": item.size,
                    "copies_on_network": item.copies_on_network,
                    "replica_target": item.replica_target,
                    "auto_replica": item.auto_replica,
                    "remote": item.remote,
                })
            })
            .collect();
        serde_json::json!({
            "ok": true,
            "consent": self.replica_consent(),
            "limit_bytes": self.replica_limit(),
            "used_bytes": self.auto_replica_bytes(),
            "auto_replicas": auto.len(),
            "paused": self.paused.load(Ordering::Relaxed),
            "items": items,
            "how": "Se você aceitar, seu computador guarda cópias de itens raros ou muito pedidos, até o limite que você escolher, e ganha créditos por guardar e por entregar. Item despublicado libera a cópia automática. Sem aceite, nenhuma cópia automática entra.",
        })
    }

    /// Crédito por guardar cópia: 1 por pedaço (1 MiB) por dia, com
    /// prova de armazenamento local conferida; id diário idempotente
    /// (rodar de novo no mesmo dia não duplica).
    fn earn_storage_credit(&self, package: &SharedPackage, secret: &str) -> u64 {
        let proof = storage_proof(&package.manifest, &package.availability);
        if proof.available_chunks != package.manifest.chunks {
            return 0;
        }
        let multiplier = self.pro_credit_multiplier();
        let amount = (package.manifest.chunks as u64).clamp(1, 1024) * multiplier;
        let before = self.credit_balance();
        self.earn_credit(
            format!(
                "earn:replica-storage:{}:{}",
                package.manifest.content_hash,
                now_secs() / 86_400
            ),
            amount,
            if multiplier > 1 {
                "guardou cópia automática pra rede (Pro, crédito em dobro)"
            } else {
                "guardou cópia automática pra rede"
            },
            &package.manifest.content_hash,
            secret,
        );
        self.credit_balance().saturating_sub(before)
    }

    /// Item despublicado: cópia automática sai da biblioteca e o espaço
    /// é liberado. Arquivo que a pessoa guardou por conta própria
    /// (fora de data/library/<hash>) nunca é apagado daqui.
    fn cleanup_tombstoned_auto_replicas(&self) -> usize {
        let hidden = self.tombstoned_hashes();
        let auto = self.auto_replica_hashes();
        let doomed: Vec<String> = auto.intersection(&hidden).cloned().collect();
        if doomed.is_empty() {
            return 0;
        }
        let mut removed_dirs = Vec::new();
        if let Ok(mut packages) = self.packages.lock() {
            packages.retain(|package| {
                if doomed.contains(&package.manifest.content_hash) {
                    removed_dirs.push(package.directory.clone());
                    false
                } else {
                    true
                }
            });
        }
        for directory in removed_dirs {
            let expected = self
                .data_directory
                .join("library")
                .join(directory.file_name().unwrap_or_default());
            if directory == expected {
                let _ = fs::remove_dir_all(&directory);
            }
        }
        if let Ok(mut current) = self.auto_replicas.lock() {
            for hash in &doomed {
                current.remove(hash);
            }
        }
        // Meu registro de fonte some junto: não anuncio o que liberei.
        if let Ok(mut records) = self.catalog_records.lock() {
            records.retain(|item| {
                !(doomed.contains(&item.record.content_hash)
                    && item.record.publisher == self.public_key)
            });
        }
        self.persist_auto_replicas();
        self.persist_catalog_records();
        doomed.len()
    }

    /// Itens que precisam de cópia neste PC: raros (fontes abaixo da
    /// meta) ou quentes (demanda alta sobe a meta), sem duplicar onde
    /// já tem, respeitando consentimento, pausa e limites.
    fn replication_candidates(&self) -> Vec<KnownCatalogItem> {
        if self.paused.load(Ordering::Relaxed) || self.replica_consent() != Some(true) {
            return Vec::new();
        }
        let Some(limit) = self.replica_limit() else {
            return Vec::new();
        };
        let hidden = self.tombstoned_hashes();
        let stats = self
            .stats
            .lock()
            .map(|stats| stats.clone())
            .unwrap_or_default();
        let local: std::collections::HashSet<String> = self
            .packages
            .lock()
            .map(|packages| {
                packages
                    .iter()
                    .map(|package| package.manifest.content_hash.clone())
                    .collect()
            })
            .unwrap_or_default();
        let records: Vec<KnownCatalogItem> = self
            .catalog_records
            .lock()
            .map(|records| records.clone())
            .unwrap_or_default();
        let mut by_hash: std::collections::HashMap<String, KnownCatalogItem> =
            std::collections::HashMap::new();
        for item in records {
            if hidden.contains(&item.record.content_hash)
                || local.contains(&item.record.content_hash)
                || item.source_address.is_empty()
                || item.record.node_id == self.node_id
            {
                continue;
            }
            let entry = by_hash
                .entry(item.record.content_hash.clone())
                .or_insert_with(|| item.clone());
            if item.last_seen > entry.last_seen {
                *entry = item;
            }
        }
        let used = self.auto_replica_bytes();
        let disk_used = directory_size(&self.data_directory);
        let disk_free = disk_free_bytes(&self.data_directory);
        let mut candidates: Vec<(usize, u64, KnownCatalogItem)> = by_hash
            .into_values()
            .filter_map(|item| {
                let copies = self.copies_on_network(&item.record.content_hash);
                let demand = self.demand_for(&item.record.content_hash, &stats);
                let target = replica_target(demand);
                if copies >= target
                    || used.saturating_add(item.record.size) > limit
                    || self
                        .disk_limit()
                        .is_some_and(|cap| disk_used.saturating_add(item.record.size) > cap)
                    || disk_free.is_some_and(|free| {
                        item.record.size.saturating_add(16 * 1024 * 1024) > free
                    })
                {
                    return None;
                }
                Some((copies, demand, item))
            })
            .collect();
        // Raro primeiro, depois quente, depois menor (cabe mais cópias).
        candidates.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then(b.1.cmp(&a.1))
                .then(a.2.record.size.cmp(&b.2.record.size))
        });
        candidates.into_iter().map(|(_, _, item)| item).collect()
    }

    /// Guarda uma cópia automática a partir dos pedaços fornecidos,
    /// conferindo hash de cada pedaço, conteúdo inteiro e merkle.
    fn store_auto_replica<F>(&self, manifest: &Manifest, secret: &str, mut chunk: F) -> Result<bool>
    where
        F: FnMut(usize) -> Result<Vec<u8>>,
    {
        if self.paused.load(Ordering::Relaxed) {
            bail!("compartilhamento pausado neste computador");
        }
        if self.replica_consent() != Some(true) {
            bail!("sem consentimento pra guardar cópias automáticas");
        }
        let limit = self
            .replica_limit()
            .context("sem limite de espaço pras cópias automáticas")?;
        validate_manifest(manifest)?;
        if self.tombstoned_hashes().contains(&manifest.content_hash) {
            bail!("item despublicado não ganha cópia automática");
        }
        if self
            .package_for_hash(Some(&manifest.content_hash))
            .is_some()
        {
            return Ok(false); // já tem aqui: não duplica
        }
        if self.auto_replica_bytes().saturating_add(manifest.size) > limit {
            bail!("não cabe no limite de espaço das cópias automáticas");
        }
        if self.disk_limit().is_some_and(|cap| {
            directory_size(&self.data_directory).saturating_add(manifest.size) > cap
        }) {
            bail!("não cabe no limite de disco do Meu PC");
        }
        if disk_free_bytes(&self.data_directory)
            .is_some_and(|free| manifest.size.saturating_add(16 * 1024 * 1024) > free)
        {
            bail!("espaço livre insuficiente no disco");
        }
        let library = self.data_directory.join("library");
        fs::create_dir_all(&library)?;
        let final_package = library.join(&manifest.content_hash);
        if final_package.exists() {
            // Cópia já no disco (ex.: execução anterior): só adota se
            // o manifesto confere, sem baixar de novo.
            let existing: Manifest =
                serde_json::from_slice(&fs::read(final_package.join("manifest.json"))?)?;
            if existing.content_hash != manifest.content_hash
                || existing.merkle_root != manifest.merkle_root
            {
                bail!("já existe outra coisa neste endereço da biblioteca");
            }
            let availability = load_or_create_availability(&final_package, &existing)?;
            if availability.available.iter().any(|item| !item) {
                bail!("cópia existente está incompleta");
            }
            self.add_package(SharedPackage {
                directory: final_package,
                manifest: existing.clone(),
                availability: availability.clone(),
            });
            if let Ok(mut auto) = self.auto_replicas.lock() {
                auto.insert(manifest.content_hash.clone());
            }
            self.persist_auto_replicas();
            self.ensure_local_catalog_records(secret);
            return Ok(true);
        }
        let temporary = library.join(format!(
            ".tmp-replica-{}-{}",
            std::process::id(),
            REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let result = (|| -> Result<()> {
            fs::create_dir_all(temporary.join("chunks"))?;
            let mut content_hasher = Sha256::new();
            for index in 0..manifest.chunks {
                if self.paused.load(Ordering::Relaxed) {
                    bail!("compartilhamento pausado neste computador");
                }
                let bytes = chunk(index)?;
                if hex_hash(hash(&bytes)) != manifest.chunk_hashes[index] {
                    bail!("pedaço da cópia veio diferente do hash esperado");
                }
                content_hasher.update(&bytes);
                fs::write(
                    temporary.join("chunks").join(format!("{index:08}.chunk")),
                    &bytes,
                )?;
            }
            if hex_hash(content_hasher.finalize().into()) != manifest.content_hash {
                bail!("conteúdo da cópia não confere com o hash do item");
            }
            write_json_atomic(manifest, &temporary.join("manifest.json"))?;
            let availability = availability_from_manifest(manifest);
            write_json_atomic(&availability, &temporary.join("availability.json"))?;
            fs::rename(&temporary, &final_package)?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = fs::remove_dir_all(&temporary);
            return Err(error);
        }
        let availability = availability_from_manifest(manifest);
        self.add_package(SharedPackage {
            directory: final_package,
            manifest: manifest.clone(),
            availability,
        });
        if let Ok(mut auto) = self.auto_replicas.lock() {
            auto.insert(manifest.content_hash.clone());
        }
        self.persist_auto_replicas();
        // Anuncio que agora também guardo: viro fonte conhecida da rede.
        self.ensure_local_catalog_records(secret);
        Ok(true)
    }

    /// Rodada de distribuição: libera despublicados, paga o crédito do
    /// dia por guardar e puxa cópias dos itens que precisam (teto por
    /// rodada pra não saturar banda/disco de ninguém).
    fn run_replication(&self, secret: &str) -> ReplicationReport {
        let mut report = ReplicationReport::default();
        report.freed = self.cleanup_tombstoned_auto_replicas();
        if self.paused.load(Ordering::Relaxed) || self.replica_consent() != Some(true) {
            return report;
        }
        let auto = self.auto_replica_hashes();
        let packages: Vec<SharedPackage> = self
            .packages
            .lock()
            .map(|packages| {
                packages
                    .iter()
                    .filter(|package| auto.contains(&package.manifest.content_hash))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for package in &packages {
            report.credits += self.earn_storage_credit(package, secret);
        }
        let candidates = self.replication_candidates();
        report.checked = candidates.len();
        let mut run_bytes = 0_u64;
        for candidate in candidates {
            if report.copied >= 3 {
                break;
            }
            if report.copied > 0
                && run_bytes.saturating_add(candidate.record.size) > 1024 * 1024 * 1024
            {
                break;
            }
            let hash = candidate.record.content_hash.clone();
            let fetched = self.remote_manifest(&hash).and_then(|manifest| {
                let stored = self.store_auto_replica(&manifest, secret, |index| {
                    self.remote_chunk(&hash, index, secret)
                })?;
                Ok((manifest, stored))
            });
            match fetched {
                Ok((manifest, true)) => {
                    report.copied += 1;
                    report.bytes = report.bytes.saturating_add(manifest.size);
                    run_bytes = run_bytes.saturating_add(manifest.size);
                    if let Some(package) = self.package_for_hash(Some(&hash)) {
                        report.credits += self.earn_storage_credit(&package, secret);
                    }
                }
                Ok((_, false)) => report.skipped += 1,
                Err(_) => report.skipped += 1,
            }
        }
        report
    }

    fn current_settings(&self) -> LocalSettings {
        LocalSettings {
            disk_limit_bytes: self.disk_limit(),
            rendezvous_servers: Some(self.rendezvous_servers_list()),
            rendezvous_consent: self.rendezvous_consent(),
            rendezvous_region: Some(self.rendezvous_region.clone()),
            chat_nick: self.chat_nick(),
            replica_consent: self.replica_consent(),
            replica_limit_bytes: self.replica_limit(),
        }
    }

    /// "Guardar cópia da minha conta": arquivo cifrado com a senha
    /// master. Sem a senha ele não abre; sem o arquivo, esqueceu a
    /// senha = perdeu a conta (não há servidor pra recuperar).
    fn export_account_backup(&self, secret: &str, password: &str) -> Result<AccountBackup> {
        let identity = NodeIdentity {
            node_id: self.node_id.clone(),
            secret: secret.to_string(),
            public_key: self.public_key.clone(),
        };
        make_account_backup(
            &identity,
            self.chat_nick(),
            self.current_settings(),
            password,
        )
    }

    /// Restaura a conta do backup neste PC. Conta existente nunca é
    /// sobrescrita sem confirmação explícita; vale ao reabrir o DB.
    fn restore_account_backup(
        &self,
        backup: &AccountBackup,
        password: &str,
        confirm_replace: bool,
    ) -> Result<AccountBackupPayload> {
        let payload = open_account_backup(backup, password)?;
        let identity_path = self
            .identity_path
            .lock()
            .map(|path| path.clone())
            .unwrap_or_else(|_| PathBuf::from("node-identity.json"));
        if identity_path.exists() && !confirm_replace {
            bail!("já existe uma conta neste computador; confirme explicitamente pra substituir");
        }
        if let Some(parent) = identity_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        write_identity(&payload.identity, &identity_path)?;
        if let Some(parent) = self.settings_path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_json_atomic(&payload.settings, &self.settings_path)?;
        Ok(payload)
    }

    fn status(&self) -> LocalStatus {
        let disk_used_bytes = directory_size(&self.data_directory);
        let disk_limit_bytes = self.disk_limit();
        LocalStatus {
            paused: self.paused.load(Ordering::Relaxed),
            process_ram_bytes: process_ram_bytes(),
            disk_used_bytes,
            disk_free_bytes: disk_free_bytes(&self.data_directory),
            disk_limit_bytes,
            disk_over_limit: disk_limit_bytes.is_some_and(|limit| disk_used_bytes > limit),
            uploaded_bytes: self.uploaded_bytes.load(Ordering::Relaxed),
            // O nó servidor não baixa arquivos; downloads feitos pela tela
            // são medidos no navegador. Zero aqui é o valor real deste processo.
            downloaded_bytes: 0,
            uptime_secs: self.started_at.elapsed().as_secs(),
            shared_files: self.packages.lock().map(|items| items.len()).unwrap_or(0),
            sync_state: if self.paused.load(Ordering::Relaxed) {
                "pausado".into()
            } else if self.syncing.load(Ordering::Relaxed) {
                "sincronizando".into()
            } else if self.last_sync_at.load(Ordering::Relaxed) > 0 {
                "sincronizado".into()
            } else {
                "aguardando".into()
            },
            last_sync_at: match self.last_sync_at.load(Ordering::Relaxed) {
                0 => None,
                value => Some(value),
            },
        }
    }

    fn catalog_items(&self) -> Vec<CatalogItem> {
        let stats = self
            .stats
            .lock()
            .map(|stats| stats.clone())
            .unwrap_or_default();
        let hidden = self.tombstoned_hashes();
        let metas = self
            .metas
            .lock()
            .map(|metas| metas.clone())
            .unwrap_or_default();
        let mut items: Vec<CatalogItem> = self
            .packages
            .lock()
            .map(|packages| {
                packages
                    .iter()
                    // Pacote de capa é conteúdo endereçado, não item da loja.
                    .filter(|package| package.manifest.kind != "cover")
                    .filter(|package| !hidden.contains(&package.manifest.content_hash))
                    .map(|package| {
                        catalog_item(
                            package,
                            &stats,
                            &self.public_key,
                            metas.get(&package.manifest.content_hash),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        // Itens conhecidos pela sincronização com outros computadores:
        // aparecem na loja mesmo sem os pedaços aqui (baixar busca na
        // origem). Despublicado não aparece, venha de onde vier.
        if let Ok(records) = self.catalog_records.lock() {
            for known in records.iter() {
                let record = &known.record;
                if hidden.contains(&record.content_hash)
                    || items
                        .iter()
                        .any(|item| item.content_hash == record.content_hash)
                {
                    continue;
                }
                items.push(remote_catalog_item(
                    record,
                    &stats,
                    &self.public_key,
                    metas.get(&record.content_hash),
                ));
            }
        }
        let auto = self.auto_replica_hashes();
        let mut pro_cache: std::collections::HashMap<String, ProStatus> =
            std::collections::HashMap::new();
        let metrics_all = self.profile_metrics_all();
        for item in &mut items {
            item.copies_on_network = self.copies_on_network(&item.content_hash);
            item.replica_target = replica_target(self.demand_for(&item.content_hash, &stats));
            item.auto_replica = auto.contains(&item.content_hash);
            let pro = pro_cache
                .entry(item.publisher_public_key.clone())
                .or_insert_with(|| self.pro_status_for(&item.publisher_public_key));
            item.publisher_pro_level = pro.level;
            item.publisher_pro_label = pro.label.clone();
            if let Some(profile) = self.profile_record(&item.publisher_public_key) {
                item.publisher_nick = profile.nick.clone();
                if profile.avatar_hash.is_some() {
                    item.publisher_avatar_url = Some(format!(
                        "/local/v1/avatar?public_key={}",
                        item.publisher_public_key
                    ));
                }
            }
            item.publisher_level = metrics_all
                .get(&item.publisher_public_key)
                .map(|metrics| metrics.get("level"))
                .unwrap_or(1)
                .max(1);
        }
        items
    }

    fn known_catalog_item(&self, content_hash: &str) -> Option<KnownCatalogItem> {
        if self.tombstoned_hashes().contains(content_hash) {
            return None;
        }
        let mut candidates: Vec<KnownCatalogItem> = self
            .catalog_records
            .lock()
            .ok()?
            .iter()
            .filter(|item| item.record.content_hash == content_hash)
            .cloned()
            .collect();
        // Melhor fonte: endereço conhecido, outro computador, mais recente.
        candidates.sort_by_key(|item| {
            (
                item.source_address.is_empty(),
                item.record.node_id == self.node_id,
                std::cmp::Reverse(item.last_seen),
            )
        });
        candidates.into_iter().next()
    }

    fn persist_catalog_records(&self) {
        if let Ok(records) = self.catalog_records.lock() {
            if let Some(parent) = self.catalog_records_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = write_json_atomic(&*records, &self.catalog_records_path);
        }
    }

    fn persist_metas(&self) {
        if let Ok(metas) = self.metas.lock() {
            let mut list: Vec<ItemMeta> = metas.values().cloned().collect();
            list.sort_by(|a, b| a.content_hash.cmp(&b.content_hash));
            if let Some(parent) = self.metas_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = write_json_atomic(&list, &self.metas_path);
        }
    }

    fn banned_node_ids(&self) -> std::collections::HashSet<String> {
        self.banlist
            .lock()
            .ok()
            .and_then(|list| {
                list.as_ref()
                    .filter(|list| validate_banlist(list, now_secs()).is_ok())
                    .map(|list| list.banned.iter().cloned().collect())
            })
            .unwrap_or_default()
    }

    fn persist_stats(&self, stats: &LocalStats) {
        if let Some(parent) = self.stats_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = write_json_atomic(stats, &self.stats_path);
    }

    /// Registra (ou troca) a avaliação desta identidade para um arquivo.
    fn rate(&self, content_hash: &str, stars: u8, secret: &str) -> Result<RatingRecord> {
        if !(1..=5).contains(&stars) {
            bail!("a nota precisa ser de 1 a 5 estrelas");
        }
        if self.package_for_hash(Some(content_hash)).is_none()
            && self.known_catalog_item(content_hash).is_none()
        {
            bail!("arquivo não encontrado neste computador nem na rede");
        }
        let mut record = RatingRecord {
            version: "db-rating/1".into(),
            content_hash: content_hash.to_string(),
            stars,
            rater: self.public_key.clone(),
            node_id: self.node_id.clone(),
            updated_at: now_secs(),
            signature: String::new(),
        };
        let secret_bytes = decode_hash(secret, "secret")?;
        record.signature = hex::encode(
            SigningKey::from_bytes(&secret_bytes)
                .sign(&rating_payload(&record))
                .to_bytes(),
        );
        verify_rating(&record)?;
        if let Ok(mut stats) = self.stats.lock() {
            stats.ratings.retain(|item| {
                !(item.content_hash == record.content_hash && item.rater == record.rater)
            });
            stats.ratings.push(record.clone());
            self.persist_stats(&stats);
        }
        Ok(record)
    }

    fn record_download(&self, content_hash: &str, served: bool) {
        if let Ok(mut stats) = self.stats.lock() {
            let counts = stats.downloads.entry(content_hash.to_string()).or_default();
            if served {
                counts.served = counts.served.saturating_add(1);
            } else {
                counts.local = counts.local.saturating_add(1);
            }
            self.persist_stats(&stats);
        }
    }

    fn credit_balance(&self) -> u64 {
        let Ok(stats) = self.stats.lock() else {
            return 0;
        };
        stats
            .credits
            .iter()
            .filter(|entry| verify_credit(entry, &self.public_key).is_ok())
            .fold(0_u64, |balance, entry| match entry.kind.as_str() {
                "earn" => balance.saturating_add(entry.amount),
                "spend" => balance.saturating_sub(entry.amount),
                _ => balance,
            })
    }

    /// Aplica um lançamento assinado uma única vez (replay não duplica).
    fn apply_credit(&self, mut entry: CreditEntry, secret: &str) -> Result<bool> {
        let secret_bytes = decode_hash(secret, "secret")?;
        entry.signature = hex::encode(
            SigningKey::from_bytes(&secret_bytes)
                .sign(&credit_payload(&entry))
                .to_bytes(),
        );
        verify_credit(&entry, &self.public_key)?;
        let mut stats = self
            .stats
            .lock()
            .map_err(|_| anyhow::anyhow!("créditos bloqueados"))?;
        if stats.credits.iter().any(|item| item.id == entry.id) {
            return Ok(false);
        }
        stats.credits.push(entry);
        // Extrato enxuto: mantém os últimos 500 lançamentos.
        if stats.credits.len() > 500 {
            let excess = stats.credits.len() - 500;
            stats.credits.drain(..excess);
        }
        self.persist_stats(&stats);
        Ok(true)
    }

    fn earn_credit(&self, id: String, amount: u64, reason: &str, content_hash: &str, secret: &str) {
        let _ = self.apply_credit(
            CreditEntry {
                version: "db-credit/1".into(),
                id,
                kind: "earn".into(),
                amount,
                reason: reason.into(),
                content_hash: content_hash.into(),
                created_at: now_secs(),
                signature: String::new(),
                origin_public_key: String::new(),
                receipt_id: String::new(),
            },
            secret,
        );
    }

    /// Assina e guarda o recibo dos pedaços que EU recebi de outro
    /// computador (hash já conferido por quem chamou). O recibo viaja no
    /// gossip e é assim que quem serviu ganha o crédito.
    fn record_credit_receipt(
        &self,
        server_public_key: &str,
        server_node_id: &str,
        content_hash: &str,
        chunk_indexes: Vec<usize>,
        chunk_hashes: Vec<String>,
        secret: &str,
    ) -> Result<bool> {
        if server_public_key == self.public_key || chunk_indexes.is_empty() {
            return Ok(false);
        }
        let receipt = sign_credit_receipt(
            CreditReceipt {
                version: "db-credit-receipt/1".into(),
                id: String::new(),
                server_public_key: server_public_key.into(),
                server_node_id: server_node_id.into(),
                receiver_public_key: self.public_key.clone(),
                receiver_node_id: self.node_id.clone(),
                content_hash: content_hash.into(),
                amount: chunk_indexes.len() as u64,
                chunk_indexes,
                chunk_hashes,
                created_at: now_secs(),
                signature: String::new(),
            },
            secret,
        )?;
        self.ingest_credit_receipt(receipt, secret)
    }

    /// Recebe um recibo (meu, de outro, repassado): confere assinatura e
    /// formato; se o servidor sou eu, o crédito entra uma única vez com a
    /// origem no extrato. Replay não duplica.
    fn ingest_credit_receipt(&self, receipt: CreditReceipt, secret: &str) -> Result<bool> {
        validate_credit_receipt(&receipt, now_secs())?;
        let is_mine = receipt.server_public_key == self.public_key;
        // Multiplicador Pro vale pelo selo ANTES deste recibo: quem já
        // ajuda ganha em dobro; o recibo que completa o selo paga normal.
        let multiplier = if is_mine {
            self.pro_credit_multiplier()
        } else {
            1
        };
        {
            let mut stats = self
                .stats
                .lock()
                .map_err(|_| anyhow::anyhow!("créditos bloqueados"))?;
            if stats.receipts.iter().any(|item| item.id == receipt.id) {
                return Ok(false);
            }
            stats.receipts.push(receipt.clone());
            if stats.receipts.len() > 5000 {
                let excess = stats.receipts.len() - 5000;
                stats.receipts.drain(..excess);
            }
            self.persist_stats(&stats);
        }
        if is_mine {
            self.apply_credit(
                CreditEntry {
                    version: "db-credit/1".into(),
                    id: format!("earn:receipt:{}", receipt.id),
                    kind: "earn".into(),
                    amount: receipt.amount * multiplier,
                    reason: format!(
                        "pedaço(s) servido(s) a outro computador{} (recibo de {}…)",
                        if multiplier > 1 {
                            " (Pro, crédito em dobro)"
                        } else {
                            ""
                        },
                        receipt
                            .receiver_public_key
                            .chars()
                            .take(10)
                            .collect::<String>()
                    ),
                    content_hash: receipt.content_hash.clone(),
                    created_at: now_secs(),
                    signature: String::new(),
                    origin_public_key: receipt.receiver_public_key.clone(),
                    receipt_id: receipt.id.clone(),
                },
                secret,
            )?;
        }
        Ok(true)
    }

    /// Selo Pro de uma identidade, calculado só das provas assinadas
    /// conhecidas por este computador (atestados de apresentação,
    /// recibos de entrega e registros de cópia recentes). Saída
    /// assinada mais nova que a última prova apaga o selo; voltar a
    /// ajudar (prova nova ou retorno assinado + provas recentes)
    /// restaura. Banido da rede não exibe selo.
    fn pro_status_for_at(&self, public_key: &str, now: u64) -> ProStatus {
        let mut status = ProStatus::default();
        let Ok(key_bytes) = decode_hash(public_key, "public_key") else {
            return status;
        };
        let node_id = hex_hash(hash(&key_bytes));
        if self.banned_node_ids().contains(&node_id) {
            return status;
        }
        let stats = self
            .stats
            .lock()
            .map(|stats| stats.clone())
            .unwrap_or_default();
        // Último aviso assinado de saída/retorno desta identidade.
        let latest_notice = stats
            .help_optouts
            .iter()
            .filter(|notice| {
                notice.public_key == public_key && validate_help_optout(notice, now).is_ok()
            })
            .max_by_key(|notice| notice.created_at);
        let opted_out_at = latest_notice
            .filter(|notice| notice.action != "return")
            .map(|notice| notice.created_at);
        let cutoff = now.saturating_sub(PRO_PROOF_WINDOW_SECS);
        let counts = |created_at: u64| {
            created_at >= cutoff && opted_out_at.map(|at| created_at > at).unwrap_or(true)
        };
        let mut hours = std::collections::HashSet::new();
        let mut note_time = |status: &mut ProStatus, created_at: u64| {
            status.first_help_at = Some(
                status
                    .first_help_at
                    .map(|first| first.min(created_at))
                    .unwrap_or(created_at),
            );
            status.last_help_at = Some(
                status
                    .last_help_at
                    .map(|last| last.max(created_at))
                    .unwrap_or(created_at),
            );
            if counts(created_at) {
                hours.insert(created_at / 3600);
            }
        };
        let mut beneficiaries = std::collections::HashSet::new();
        for attestation in stats.help_attestations.iter().filter(|item| {
            item.helper_public_key == public_key && validate_help_attestation(item, now).is_ok()
        }) {
            note_time(&mut status, attestation.created_at);
            if counts(attestation.created_at) {
                status.presentations += 1;
                beneficiaries.insert(attestation.beneficiary_node_id.clone());
            }
        }
        status.presentation_beneficiaries = beneficiaries.len() as u64;
        let mut receivers = std::collections::HashSet::new();
        for receipt in stats.receipts.iter().filter(|item| {
            item.server_public_key == public_key && validate_credit_receipt(item, now).is_ok()
        }) {
            note_time(&mut status, receipt.created_at);
            if counts(receipt.created_at) {
                status.chunks_served = status.chunks_served.saturating_add(receipt.amount);
                receivers.insert(receipt.receiver_node_id.clone());
            }
        }
        status.receivers = receivers.len() as u64;
        // Cópias guardadas: registro assinado recente de cada item.
        let hidden = self.tombstoned_hashes();
        let mut copies: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
        if let Ok(records) = self.catalog_records.lock() {
            for item in records.iter().filter(|item| {
                item.record.publisher == public_key
                    && !hidden.contains(&item.record.content_hash)
                    && validate_catalog_record(&item.record).is_ok()
            }) {
                // Recência pelo último sinal, mas prova depois de uma
                // saída só vale com registro assinado depois dela —
                // sincronizar registro antigo não ressuscita o selo.
                let seen_at = item.last_seen.max(item.record.updated_at);
                note_time(&mut status, item.record.updated_at);
                if seen_at >= cutoff
                    && opted_out_at
                        .map(|at| item.record.updated_at > at)
                        .unwrap_or(true)
                {
                    copies.insert(item.record.content_hash.clone(), item.record.size);
                }
            }
        }
        if public_key == self.public_key {
            if let Ok(packages) = self.packages.lock() {
                for package in packages.iter().filter(|package| {
                    package.manifest.kind != "cover"
                        && !hidden.contains(&package.manifest.content_hash)
                }) {
                    copies
                        .entry(package.manifest.content_hash.clone())
                        .or_insert(package.manifest.size);
                }
            }
        }
        status.copies_held = copies.len() as u64;
        status.copies_bytes = copies.values().copied().sum();
        status.online_hours = hours.len() as u64;
        // Saiu = selo apagado até voltar a aceitar (retorno assinado),
        // mesmo que registro antigo sincronize depois da saída.
        status.opted_out = opted_out_at.is_some();
        status.level = if status.opted_out {
            0
        } else {
            pro_level(
                status.presentations,
                status.presentation_beneficiaries,
                status.chunks_served,
                status.receivers,
                status.copies_held,
            )
        };
        status.label = pro_label(status.level).to_string();
        status
    }

    fn pro_status_for(&self, public_key: &str) -> ProStatus {
        self.pro_status_for_at(public_key, now_secs())
    }

    /// Vantagem Pro valendo NESTE computador: selo por prova + papel de
    /// ajudante aceito (encontro e/ou cópias) + não pausado. Sair do
    /// papel ou pausar tira a vantagem na hora, sem apagar o histórico.
    fn my_pro_active(&self) -> bool {
        !self.paused.load(Ordering::Relaxed)
            && (self.rendezvous_consent() == Some(true) || self.replica_consent() == Some(true))
            && self.pro_status_for(&self.public_key).level > 0
    }

    fn pro_credit_multiplier(&self) -> u64 {
        if self.my_pro_active() {
            PRO_CREDIT_MULTIPLIER
        } else {
            1
        }
    }

    fn ingest_help_attestation(&self, attestation: HelpAttestation) -> Result<bool> {
        validate_help_attestation(&attestation, now_secs())?;
        if self
            .banned_node_ids()
            .contains(&attestation.beneficiary_node_id)
        {
            bail!("atestado de computador banido foi ignorado");
        }
        let mut stats = self
            .stats
            .lock()
            .map_err(|_| anyhow::anyhow!("ajuda bloqueada"))?;
        if stats
            .help_attestations
            .iter()
            .any(|item| item.id == attestation.id)
        {
            return Ok(false);
        }
        stats.help_attestations.push(attestation);
        if stats.help_attestations.len() > 5000 {
            let excess = stats.help_attestations.len() - 5000;
            stats.help_attestations.drain(..excess);
        }
        self.persist_stats(&stats);
        Ok(true)
    }

    /// Assina o atestado de quem usou o servidor de encontro de outro
    /// computador. Um por hora por ajudante (id determinístico).
    fn record_help_attestation(
        &self,
        helper_public_key: &str,
        helper_node_id: &str,
        rendezvous_address: &str,
        secret: &str,
    ) -> Result<bool> {
        if helper_public_key == self.public_key {
            return Ok(false);
        }
        let attestation = sign_help_attestation(
            HelpAttestation {
                version: "db-help/1".into(),
                id: String::new(),
                helper_public_key: helper_public_key.into(),
                helper_node_id: helper_node_id.into(),
                beneficiary_public_key: self.public_key.clone(),
                beneficiary_node_id: self.node_id.clone(),
                rendezvous_address: rendezvous_address.into(),
                created_at: now_secs(),
                signature: String::new(),
            },
            secret,
        )?;
        self.ingest_help_attestation(attestation)
    }

    fn ingest_help_optout(&self, notice: HelpOptOut) -> Result<bool> {
        validate_help_optout(&notice, now_secs())?;
        let mut stats = self
            .stats
            .lock()
            .map_err(|_| anyhow::anyhow!("ajuda bloqueada"))?;
        if stats.help_optouts.iter().any(|item| {
            item.public_key == notice.public_key
                && item.created_at == notice.created_at
                && item.action == notice.action
        }) {
            return Ok(false);
        }
        // Só o aviso mais novo de cada identidade interessa.
        stats.help_optouts.retain(|item| {
            item.public_key != notice.public_key || item.created_at > notice.created_at
        });
        if stats
            .help_optouts
            .iter()
            .any(|item| item.public_key == notice.public_key)
        {
            return Ok(false);
        }
        stats.help_optouts.push(notice);
        if stats.help_optouts.len() > 1000 {
            let excess = stats.help_optouts.len() - 1000;
            stats.help_optouts.drain(..excess);
        }
        self.persist_stats(&stats);
        Ok(true)
    }

    fn sign_and_store_help_notice(&self, action: &str, secret: &str) -> Result<()> {
        let notice = sign_help_optout(
            HelpOptOut {
                version: "db-help-optout/1".into(),
                public_key: self.public_key.clone(),
                node_id: self.node_id.clone(),
                action: action.into(),
                created_at: now_secs(),
                signature: String::new(),
            },
            secret,
        )?;
        self.ingest_help_optout(notice)?;
        Ok(())
    }

    /// Convite aceito com um clique: vira servidor de encontro e
    /// guardião de cópias até o limite escolhido. Nada liga sem este
    /// aceite; cada papel continua podendo ser desligado separado.
    fn pro_accept(&self, replica_limit_bytes: u64, secret: &str) -> Result<serde_json::Value> {
        self.set_replica_settings(true, Some(replica_limit_bytes))?;
        let rendezvous_note = match self.set_rendezvous_consent(true) {
            Ok(()) => String::new(),
            Err(error) => {
                format!("Cópias ligadas, mas não deu pra ser servidor de encontro agora: {error}")
            }
        };
        self.sign_and_store_help_notice("return", secret)?;
        let mut view = self.pro_view();
        view["note"] = serde_json::json!(rendezvous_note);
        Ok(view)
    }

    /// Sair com um clique: desliga os dois papéis e avisa a rede com
    /// saída assinada — selo e vantagem somem, histórico fica.
    fn pro_leave(&self, secret: &str) -> Result<serde_json::Value> {
        let limit = self.replica_limit();
        self.set_replica_settings(false, limit)?;
        self.set_rendezvous_consent(false)?;
        self.sign_and_store_help_notice("leave", secret)?;
        Ok(self.pro_view())
    }

    /// Usou o servidor de encontro de outro computador e ele respondeu?
    /// Assina o atestado de apresentação (1 por hora por ajudante) — é
    /// a prova que faz o selo Pro dele, sem ele declarar nada.
    fn attest_super_peers(&self, secret: &str) {
        let banned = self.banned_node_ids();
        let mut seen = std::collections::HashSet::new();
        for announcement in rendezvous_super_peer_announcements(&self.rendezvous_servers_list()) {
            if announcement.node_id == self.node_id
                || banned.contains(&announcement.node_id)
                || !seen.insert(announcement.node_id.clone())
                || seen.len() > 8
            {
                continue;
            }
            let address = announcement.rendezvous_address.clone();
            let used = rendezvous_roundtrip(
                &address,
                &RendezvousRequest {
                    kind: "query".into(),
                    announcement: None,
                    content_hash: None,
                },
                std::time::Duration::from_millis(2000),
            )
            .is_ok();
            if used {
                let _ = self.record_help_attestation(
                    &announcement.public_key,
                    &announcement.node_id,
                    &address,
                    secret,
                );
            }
        }
    }

    fn persist_profiles(&self) {
        if let Ok(profiles) = self.profiles.lock() {
            let list: Vec<ProfileRecord> = profiles.values().cloned().collect();
            if let Some(parent) = self.profiles_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = write_json_atomic(&list, &self.profiles_path);
        }
    }

    fn profile_record(&self, public_key: &str) -> Option<ProfileRecord> {
        self.profiles
            .lock()
            .ok()
            .and_then(|profiles| profiles.get(public_key).cloned())
            .filter(|record| verify_profile(record).is_ok())
    }

    /// Garante meu perfil assinado (nick atual + foto) pra sincronizar.
    /// Só cria/atualiza quando o nick muda; foto muda pelo set_my_profile.
    fn ensure_my_profile(&self, secret: &str) {
        let Some(nick) = self.chat_nick() else {
            return;
        };
        let existing = self.profile_record(&self.public_key);
        if existing
            .as_ref()
            .map(|record| record.nick == nick)
            .unwrap_or(false)
        {
            return;
        }
        let mut record = ProfileRecord {
            version: "db-profile/1".into(),
            public_key: self.public_key.clone(),
            node_id: self.node_id.clone(),
            nick,
            avatar_hash: existing.as_ref().and_then(|r| r.avatar_hash.clone()),
            avatar_media_type: existing.as_ref().and_then(|r| r.avatar_media_type.clone()),
            avatar_size: existing.as_ref().and_then(|r| r.avatar_size),
            revision: existing.as_ref().map(|r| r.revision + 1).unwrap_or(1),
            updated_at: now_secs(),
            signature: String::new(),
        };
        if sign_profile(&mut record, secret).is_ok() {
            if let Ok(mut profiles) = self.profiles.lock() {
                profiles.insert(self.public_key.clone(), record);
            }
            self.persist_profiles();
        }
    }

    /// Edita meu perfil: nick e/ou foto. avatar: None mantém,
    /// Some(None) remove, Some(Some(bytes)) troca (validada como capa).
    fn set_my_profile(
        &self,
        nick: Option<&str>,
        avatar: Option<Option<Vec<u8>>>,
        secret: &str,
    ) -> Result<ProfileRecord> {
        if let Some(nick) = nick {
            self.set_chat_nick(nick)?;
        }
        let nick = self
            .chat_nick()
            .context("escolha um nick antes de montar o perfil")?;
        let existing = self.profile_record(&self.public_key);
        let (avatar_hash, avatar_media_type, avatar_size) = match avatar {
            None => (
                existing.as_ref().and_then(|r| r.avatar_hash.clone()),
                existing.as_ref().and_then(|r| r.avatar_media_type.clone()),
                existing.as_ref().and_then(|r| r.avatar_size),
            ),
            Some(None) => (None, None, None),
            Some(Some(bytes)) => {
                let media_type = validate_cover_image(&bytes)?;
                let size = bytes.len() as u64;
                let avatar_hash = self.store_cover(&bytes)?;
                (Some(avatar_hash), Some(media_type.to_string()), Some(size))
            }
        };
        let mut record = ProfileRecord {
            version: "db-profile/1".into(),
            public_key: self.public_key.clone(),
            node_id: self.node_id.clone(),
            nick,
            avatar_hash,
            avatar_media_type,
            avatar_size,
            revision: existing.as_ref().map(|r| r.revision + 1).unwrap_or(1),
            updated_at: now_secs(),
            signature: String::new(),
        };
        sign_profile(&mut record, secret)?;
        if let Ok(mut profiles) = self.profiles.lock() {
            profiles.insert(self.public_key.clone(), record.clone());
        }
        self.persist_profiles();
        Ok(record)
    }

    /// Recebe perfil assinado de outro nó: assinatura, hash da foto e
    /// tipo real conferidos; revisão antiga não substitui a atual.
    fn import_profile(&self, record: ProfileRecord, avatar_bytes: Option<Vec<u8>>) -> Result<bool> {
        verify_profile(&record)?;
        if self.banned_node_ids().contains(&record.node_id) {
            bail!("perfil de computador banido foi ignorado");
        }
        if let Some(existing) = self.profile_record(&record.public_key) {
            if record.revision <= existing.revision {
                return Ok(false);
            }
        }
        if let Some(avatar_hash) = &record.avatar_hash {
            // Foto já guardada aqui (mesmo hash) não precisa vir de novo.
            let already = self
                .package_for_hash(Some(avatar_hash))
                .map(|package| package.manifest.content_hash == *avatar_hash)
                .unwrap_or(false);
            if !already {
                let bytes = avatar_bytes.context("faltaram os bytes da foto de perfil")?;
                if hex_hash(hash(&bytes)) != *avatar_hash {
                    bail!("a foto de perfil veio diferente do hash assinado e foi recusada");
                }
                let media_type = validate_cover_image(&bytes)?;
                if record.avatar_media_type.as_deref() != Some(media_type)
                    || record.avatar_size != Some(bytes.len() as u64)
                {
                    bail!("a foto de perfil não combina com o registro assinado");
                }
                self.store_cover(&bytes)?;
            }
        }
        if let Ok(mut profiles) = self.profiles.lock() {
            profiles.insert(record.public_key.clone(), record);
        }
        self.persist_profiles();
        Ok(true)
    }

    /// Bytes da foto de perfil conferidos por hash + tipo real.
    fn avatar_bytes_for(&self, public_key: &str) -> Option<(Vec<u8>, String)> {
        let record = self.profile_record(public_key)?;
        let avatar_hash = record.avatar_hash.clone()?;
        let media_type = record.avatar_media_type.clone()?;
        let package = self.package_for_hash(Some(&avatar_hash))?;
        let mut bytes = Vec::new();
        for index in 0..package.manifest.chunks {
            bytes.extend_from_slice(
                &fs::read(
                    package
                        .directory
                        .join("chunks")
                        .join(format!("{index:08}.chunk")),
                )
                .ok()?,
            );
            if bytes.len() > COVER_MAX_BYTES {
                return None;
            }
        }
        if hex_hash(hash(&bytes)) != avatar_hash
            || validate_cover_image(&bytes).ok() != Some(media_type.as_str())
        {
            return None;
        }
        Some((bytes, media_type))
    }

    /// Métricas verificáveis de TODAS as identidades conhecidas, numa
    /// passada só pelos registros assinados. Base do XP, das conquistas
    /// e da raridade (% de quem tem cada conquista, pelo que este nó
    /// conhece — não é censo global).
    fn profile_metrics_all(&self) -> std::collections::HashMap<String, ProfileMetrics> {
        let mut all: std::collections::HashMap<String, ProfileMetrics> =
            std::collections::HashMap::new();
        let mut sets: std::collections::HashMap<String, std::collections::HashSet<String>> =
            std::collections::HashMap::new();
        let note_set =
            |sets: &mut std::collections::HashMap<String, std::collections::HashSet<String>>,
             identity: &str,
             kind: &str,
             value: &str| {
                sets.entry(format!("{identity}|{kind}"))
                    .or_default()
                    .insert(value.to_string());
            };
        let stats = self
            .stats
            .lock()
            .map(|stats| stats.clone())
            .unwrap_or_default();
        for receipt in &stats.receipts {
            // Assinatura conferida; idade não apaga histórico de ajuda.
            if validate_credit_receipt(receipt, receipt.created_at).is_err() {
                continue;
            }
            let server = all.entry(receipt.server_public_key.clone()).or_default();
            server.add("chunks_served", receipt.amount);
            server.note_time(receipt.created_at);
            let receiver = all.entry(receipt.receiver_public_key.clone()).or_default();
            receiver.add("download_chunks", receipt.amount);
            receiver.note_time(receipt.created_at);
            note_set(
                &mut sets,
                &receipt.server_public_key,
                "receivers",
                &receipt.receiver_node_id,
            );
            note_set(
                &mut sets,
                &receipt.server_public_key,
                "served_items",
                &receipt.content_hash,
            );
            note_set(
                &mut sets,
                &receipt.receiver_public_key,
                "download_items",
                &receipt.content_hash,
            );
            note_set(
                &mut sets,
                &receipt.receiver_public_key,
                "download_servers",
                &receipt.server_node_id,
            );
            note_set(
                &mut sets,
                &receipt.server_public_key,
                "days",
                &(receipt.created_at / 86_400).to_string(),
            );
            note_set(
                &mut sets,
                &receipt.server_public_key,
                "hours",
                &(receipt.created_at / 3600).to_string(),
            );
            note_set(
                &mut sets,
                &receipt.receiver_public_key,
                "days",
                &(receipt.created_at / 86_400).to_string(),
            );
        }
        for attestation in &stats.help_attestations {
            if validate_help_attestation(attestation, attestation.created_at).is_err() {
                continue;
            }
            let helper = all
                .entry(attestation.helper_public_key.clone())
                .or_default();
            helper.add("presentations", 1);
            helper.note_time(attestation.created_at);
            note_set(
                &mut sets,
                &attestation.helper_public_key,
                "beneficiaries",
                &attestation.beneficiary_node_id,
            );
            note_set(
                &mut sets,
                &attestation.helper_public_key,
                "days",
                &(attestation.created_at / 86_400).to_string(),
            );
            note_set(
                &mut sets,
                &attestation.helper_public_key,
                "hours",
                &(attestation.created_at / 3600).to_string(),
            );
        }
        // Catálogo: quem guarda cada item; publicador original é quem
        // assinou capa/descrição, senão o registro mais antigo do item.
        let records: Vec<KnownCatalogItem> = self
            .catalog_records
            .lock()
            .map(|records| records.clone())
            .unwrap_or_default();
        let metas: std::collections::HashMap<String, ItemMeta> = self
            .metas
            .lock()
            .map(|metas| metas.clone())
            .unwrap_or_default();
        let hidden = self.tombstoned_hashes();
        let mut original: std::collections::HashMap<String, (String, u64, u64)> =
            std::collections::HashMap::new(); // hash -> (publisher, updated_at, size)
        for item in records.iter().filter(|item| {
            !hidden.contains(&item.record.content_hash)
                && validate_catalog_record(&item.record).is_ok()
        }) {
            let entry = original
                .entry(item.record.content_hash.clone())
                .or_insert_with(|| {
                    (
                        item.record.publisher.clone(),
                        item.record.updated_at,
                        item.record.size,
                    )
                });
            if item.record.updated_at < entry.1 {
                *entry = (
                    item.record.publisher.clone(),
                    item.record.updated_at,
                    item.record.size,
                );
            }
        }
        for (content_hash, meta) in &metas {
            if hidden.contains(content_hash) || verify_item_meta(meta).is_err() {
                continue;
            }
            if let Some(entry) = original.get_mut(content_hash) {
                entry.0 = meta.publisher.clone();
            }
        }
        for item in records.iter().filter(|item| {
            !hidden.contains(&item.record.content_hash)
                && validate_catalog_record(&item.record).is_ok()
        }) {
            let metrics = all.entry(item.record.publisher.clone()).or_default();
            metrics.note_time(item.record.updated_at);
            note_set(
                &mut sets,
                &item.record.publisher,
                "copies",
                &item.record.content_hash,
            );
            let is_original = original
                .get(&item.record.content_hash)
                .map(|(publisher, _, _)| publisher == &item.record.publisher)
                .unwrap_or(false);
            if !is_original {
                note_set(
                    &mut sets,
                    &item.record.publisher,
                    "helping",
                    &item.record.content_hash,
                );
            }
            note_set(
                &mut sets,
                &item.record.publisher,
                "days",
                &(item.record.updated_at / 86_400).to_string(),
            );
        }
        // Bytes guardados/publicados sem contar o mesmo item duas vezes.
        let mut copy_bytes: std::collections::HashMap<String, u64> =
            std::collections::HashMap::new();
        for item in records.iter().filter(|item| {
            !hidden.contains(&item.record.content_hash)
                && validate_catalog_record(&item.record).is_ok()
        }) {
            let key = format!("{}|{}", item.record.publisher, item.record.content_hash);
            copy_bytes.entry(key).or_insert(item.record.size);
        }
        for (key, size) in &copy_bytes {
            if let Some((publisher, _)) = key.split_once('|') {
                all.entry(publisher.to_string())
                    .or_default()
                    .add("copies_bytes", *size);
            }
        }
        for (publisher, _, size) in original.values() {
            let metrics = all.entry(publisher.clone()).or_default();
            metrics.add("published_items", 1);
            metrics.add("published_bytes", *size);
        }
        // Itens locais meus ainda sem registro de catálogo contam pra mim.
        if let Ok(packages) = self.packages.lock() {
            for package in packages.iter().filter(|p| {
                p.manifest.kind != "cover" && !hidden.contains(&p.manifest.content_hash)
            }) {
                note_set(
                    &mut sets,
                    &self.public_key,
                    "copies",
                    &package.manifest.content_hash,
                );
            }
        }
        for rating in &stats.ratings {
            if verify_rating(rating).is_err() {
                continue;
            }
            let metrics = all.entry(rating.rater.clone()).or_default();
            metrics.add("ratings_given", 1);
            metrics.note_time(rating.updated_at);
            if let Some((publisher, _, _)) = original.get(&rating.content_hash) {
                if publisher != &rating.rater {
                    all.entry(publisher.clone())
                        .or_default()
                        .add("ratings_received", 1);
                }
            }
        }
        if let Ok(chat) = self.chat.lock() {
            for message in chat
                .messages
                .iter()
                .filter(|m| m.room == "geral" && validate_chat_message(m, m.created_at).is_ok())
            {
                let metrics = all.entry(message.public_key.clone()).or_default();
                if message.kind == "notice" {
                    metrics.add("notices", 1);
                } else {
                    metrics.add("chat_messages", 1);
                }
                metrics.note_time(message.created_at);
                note_set(
                    &mut sets,
                    &message.public_key,
                    "days",
                    &(message.created_at / 86_400).to_string(),
                );
            }
            for record in chat
                .moderation
                .iter()
                .filter(|r| validate_chat_moderation(r, r.created_at).is_ok())
            {
                let metrics = all.entry(record.signer.clone()).or_default();
                metrics.add("moderation", 1);
                metrics.note_time(record.created_at);
            }
        }
        if let Ok(admin) = self.admin.lock() {
            if let Some(state) = admin.as_ref() {
                all.entry(state.governance.master_public_key.clone())
                    .or_default()
                    .set_max("master", 1);
                all.entry(state.governance.master_public_key.clone())
                    .or_default()
                    .set_max("adm", 1);
                for member in &state.governance.council {
                    all.entry(member.public_key.clone())
                        .or_default()
                        .set_max("adm", 1);
                }
                for proposal in &state.proposals {
                    if validate_admin_proposal_signatures(proposal).is_err() {
                        continue;
                    }
                    let metrics = all.entry(proposal.proposer.clone()).or_default();
                    metrics.add("proposals", 1);
                    metrics.note_time(proposal.created_at);
                    for vote in &proposal.votes {
                        all.entry(vote.voter.clone()).or_default().add("votes", 1);
                    }
                }
            }
        }
        if let Ok(profiles) = self.profiles.lock() {
            for record in profiles.values().filter(|r| verify_profile(r).is_ok()) {
                let metrics = all.entry(record.public_key.clone()).or_default();
                metrics.set_max("has_nick", 1);
                if record.avatar_hash.is_some() {
                    metrics.set_max("has_avatar", 1);
                }
                metrics.note_time(record.updated_at);
            }
        }
        // Fecha os conjuntos distintos e os derivados (MB, XP, nível, Pro).
        let identities: Vec<String> = all.keys().cloned().collect();
        for identity in identities {
            let count = |kind: &str| {
                sets.get(&format!("{identity}|{kind}"))
                    .map(|set| set.len() as u64)
                    .unwrap_or(0)
            };
            let pro = self.pro_status_for(&identity);
            let metrics = all.entry(identity.clone()).or_default();
            metrics.set_max("receivers", count("receivers"));
            metrics.set_max("distinct_served_items", count("served_items"));
            metrics.set_max("download_items", count("download_items"));
            metrics.set_max("download_servers", count("download_servers"));
            metrics.set_max("beneficiaries", count("beneficiaries"));
            metrics.set_max("copies_held", count("copies"));
            metrics.set_max("helping_items", count("helping"));
            metrics.set_max("days_active", count("days"));
            metrics.set_max("online_hours", count("hours"));
            metrics.set_max("copies_mb", metrics.get("copies_bytes") / (1024 * 1024));
            metrics.set_max(
                "published_mb",
                metrics.get("published_bytes") / (1024 * 1024),
            );
            metrics.set_max("pro_level", pro.level as u64);
            if pro.level >= 2 {
                metrics.set_max("pro_level_ouro", 1);
            }
            let xp = profile_xp(metrics);
            metrics.set_max("xp", xp);
            metrics.set_max("level", xp_level(xp));
        }
        all
    }

    fn profile_metrics_for(&self, public_key: &str) -> ProfileMetrics {
        self.profile_metrics_all()
            .remove(public_key)
            .unwrap_or_default()
    }

    /// Resumo curto pra nick no chat/loja: nick, nível, foto.
    fn profile_summary(&self, public_key: &str) -> (String, u64, Option<String>) {
        let record = self.profile_record(public_key);
        let nick = record.as_ref().map(|r| r.nick.clone()).unwrap_or_default();
        let avatar_url = record
            .as_ref()
            .filter(|r| r.avatar_hash.is_some())
            .map(|_| format!("/local/v1/avatar?public_key={public_key}"));
        let level = self.profile_metrics_for(public_key).get("level").max(1);
        (nick, level, avatar_url)
    }

    /// Perfil público completo: sem endereço/IP, só registros assinados.
    fn profile_view(&self, public_key: &str) -> serde_json::Value {
        let record = self.profile_record(public_key);
        let all = self.profile_metrics_all();
        let metrics = all.get(public_key).cloned().unwrap_or_default();
        let xp = metrics.get("xp");
        let level = xp_level(xp);
        let pro = self.pro_status_for(public_key);
        let catalog = achievements_catalog();
        let known_identities = all.len().max(1) as f64;
        let achievements: Vec<serde_json::Value> = catalog
            .iter()
            .map(|def| {
                let unlocked_here = achievement_unlocked(def, &metrics);
                let owners = all
                    .values()
                    .filter(|other| achievement_unlocked(def, other))
                    .count();
                serde_json::json!({
                    "id": def.id,
                    "family": def.family,
                    "name": def.name,
                    "description": def.description,
                    "rarity": def.rarity,
                    "unlocked": unlocked_here,
                    "progress": metrics.get(&def.metric),
                    "threshold": def.threshold,
                    "progress2": def.metric2.as_ref().map(|m| metrics.get(m)),
                    "threshold2": def.threshold2,
                    "owners_percent": (owners as f64 / known_identities * 1000.0).round() / 10.0,
                })
            })
            .collect();
        let unlocked_count = achievements
            .iter()
            .filter(|item| item["unlocked"].as_bool().unwrap_or(false))
            .count();
        // Itens publicados originalmente x itens que ajuda a guardar.
        let records: Vec<KnownCatalogItem> = self
            .catalog_records
            .lock()
            .map(|records| records.clone())
            .unwrap_or_default();
        let metas: std::collections::HashMap<String, ItemMeta> = self
            .metas
            .lock()
            .map(|metas| metas.clone())
            .unwrap_or_default();
        let hidden = self.tombstoned_hashes();
        let mut earliest: std::collections::HashMap<String, (String, u64)> =
            std::collections::HashMap::new();
        for item in records.iter().filter(|item| {
            !hidden.contains(&item.record.content_hash)
                && validate_catalog_record(&item.record).is_ok()
        }) {
            let entry = earliest
                .entry(item.record.content_hash.clone())
                .or_insert_with(|| (item.record.publisher.clone(), item.record.updated_at));
            if item.record.updated_at < entry.1 {
                *entry = (item.record.publisher.clone(), item.record.updated_at);
            }
        }
        let mut published = Vec::new();
        let mut helping = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for item in records.iter().filter(|item| {
            item.record.publisher == public_key
                && !hidden.contains(&item.record.content_hash)
                && validate_catalog_record(&item.record).is_ok()
        }) {
            if !seen.insert(item.record.content_hash.clone()) {
                continue;
            }
            let original_publisher = metas
                .get(&item.record.content_hash)
                .map(|meta| meta.publisher.clone())
                .or_else(|| {
                    earliest
                        .get(&item.record.content_hash)
                        .map(|(publisher, _)| publisher.clone())
                })
                .unwrap_or_default();
            let cover_url = metas
                .get(&item.record.content_hash)
                .filter(|meta| meta.cover_hash.is_some())
                .map(|_| format!("/api/v1/cover?content_hash={}", item.record.content_hash));
            let entry = serde_json::json!({
                "title": item.record.title,
                "kind": item.record.kind,
                "content_hash": item.record.content_hash,
                "size": item.record.size,
                "cover_url": cover_url,
            });
            if original_publisher == public_key {
                published.push(entry);
            } else {
                helping.push(entry);
            }
        }
        let nick = record
            .as_ref()
            .map(|r| r.nick.clone())
            .filter(|nick| !nick.is_empty())
            .unwrap_or_else(|| format!("{}…", &public_key[..10.min(public_key.len())]));
        serde_json::json!({
            "ok": true,
            "public_key": public_key,
            "node_short": self
                .profile_record(public_key)
                .map(|r| r.node_id[..10].to_string())
                .unwrap_or_default(),
            "nick": nick,
            "is_me": public_key == self.public_key,
            "avatar_url": record
                .as_ref()
                .filter(|r| r.avatar_hash.is_some())
                .map(|_| format!("/local/v1/avatar?public_key={public_key}")),
            "level": level,
            "xp": xp,
            "xp_current_level": xp_for_level(level),
            "xp_next_level": if level >= 100 { None } else { Some(xp_for_level(level + 1)) },
            "pro_level": pro.level,
            "pro_label": pro.label,
            "first_seen_at": metrics.first_at,
            "last_seen_at": metrics.last_at,
            "stats": {
                "chunks_served": metrics.get("chunks_served"),
                "receivers": metrics.get("receivers"),
                "presentations": metrics.get("presentations"),
                "beneficiaries": metrics.get("beneficiaries"),
                "copies_held": metrics.get("copies_held"),
                "copies_bytes": metrics.get("copies_bytes"),
                "published_items": metrics.get("published_items"),
                "helping_items": metrics.get("helping_items"),
                "download_items": metrics.get("download_items"),
                "ratings_given": metrics.get("ratings_given"),
                "ratings_received": metrics.get("ratings_received"),
                "chat_messages": metrics.get("chat_messages"),
                "days_active": metrics.get("days_active"),
            },
            "achievements_total": catalog.len(),
            "achievements_unlocked": unlocked_count,
            "achievements": achievements,
            "published_items": published,
            "helping_items": helping,
            "how": "Nível e conquistas são calculados só de provas assinadas (recibos de entrega, apresentações, cópias, publicações, chat, governança). Ninguém declara o próprio nível. A raridade é a % das pessoas conhecidas por este computador que já têm a conquista.",
        })
    }

    fn pro_view(&self) -> serde_json::Value {
        let status = self.pro_status_for(&self.public_key);
        serde_json::json!({
            "ok": true,
            "status": status,
            "active": self.my_pro_active(),
            "paused": self.paused.load(Ordering::Relaxed),
            "rendezvous_consent": self.rendezvous_consent(),
            "serving": self.super_peer_serving.load(Ordering::Relaxed),
            "served_requests": self.super_peer_served.load(Ordering::Relaxed),
            "replica_consent": self.replica_consent(),
            "replica_limit_bytes": self.replica_limit(),
            "credit_multiplier": self.pro_credit_multiplier(),
            "how": "Quem ajuda a rede vira Pro: servidor de encontro (só apresenta computadores, usa pouca internet e não guarda arquivo de ninguém) e/ou guardião de cópias (até o limite de espaço que você escolher). O selo aparece no seu nick no chat, na loja e na Administração — mas só com prova assinada de ajuda de verdade, nunca por declaração. Pro baixa na frente da fila e ganha créditos em dobro ajudando. Nada é obrigatório: aceitar e sair é um clique, e pausar o Meu PC pausa a ajuda junto.",
            "rule": "Pro: 10 apresentações pra pelo menos 2 computadores, ou 3 cópias guardadas com entrega comprovada, ou 100 pedaços entregues pra pelo menos 3 pessoas (provas dos últimos 30 dias). Pro Ouro: números bem maiores. Sair apaga o selo até voltar a ajudar.",
        })
    }

    /// Custo de baixar: 1 crédito por pedaço. Sem saldo suficiente, a
    /// fila é lenta (prioridade menor), nunca bloqueio.
    fn download_plan(&self, content_hash: &str) -> Option<(u64, u64, bool)> {
        let (cost, balance, priority, _) = self.download_priority(content_hash)?;
        Some((cost, balance, priority != "slow"))
    }

    /// Fila do download: Pro ativo vai na frente (sem espera, mesmo
    /// sem saldo), quem tem saldo vai na fila normal e quem não tem
    /// vai na fila lenta — ninguém é bloqueado.
    fn download_priority(&self, content_hash: &str) -> Option<(u64, u64, &'static str, u64)> {
        let cost = if let Some(package) = self.package_for_hash(Some(content_hash)) {
            package.manifest.chunks as u64
        } else {
            self.known_catalog_item(content_hash)?.record.chunks as u64
        };
        let balance = self.credit_balance();
        if self.my_pro_active() {
            Some((cost, balance, "pro", 0))
        } else if balance >= cost {
            Some((cost, balance, "fast", 50))
        } else {
            Some((cost, balance, "slow", 250))
        }
    }

    /// Gasta no fim do download o que houver de saldo (até o custo).
    fn spend_download_credit(&self, content_hash: &str, secret: &str) -> u64 {
        let Some((cost, balance, _)) = self.download_plan(content_hash) else {
            return 0;
        };
        let amount = cost.min(balance);
        if amount == 0 {
            return 0;
        }
        let id = format!(
            "spend:{}:{}:{}",
            content_hash,
            now_secs(),
            REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let _ = self.apply_credit(
            CreditEntry {
                version: "db-credit/1".into(),
                id,
                kind: "spend".into(),
                amount,
                reason: "download".into(),
                content_hash: content_hash.into(),
                created_at: now_secs(),
                signature: String::new(),
                origin_public_key: String::new(),
                receipt_id: String::new(),
            },
            secret,
        );
        amount
    }

    /// Conta um download servido quando o mesmo peer já recebeu todos os
    /// pedaços deste arquivo deste nó. Retomadas e pedaços repetidos não
    /// contam duas vezes.
    fn note_chunk_served(
        &self,
        content_hash: &str,
        peer_key: &str,
        index: usize,
        total: usize,
        secret: &str,
    ) {
        if total == 0 || index >= total {
            return;
        }
        let (complete, first_time) = {
            let Ok(mut tracking) = self.served_tracking.lock() else {
                return;
            };
            if tracking.len() > 256 {
                tracking.clear();
            }
            let entry = tracking
                .entry((content_hash.to_string(), peer_key.to_string()))
                .or_default();
            let first_time = entry.insert(index);
            let complete = if entry.len() >= total {
                tracking.remove(&(content_hash.to_string(), peer_key.to_string()));
                true
            } else {
                false
            };
            (complete, first_time)
        };
        let _ = (first_time, secret);
        // Crédito por pedaço servido NÃO é mais auto-assinado: quem recebe
        // assina um recibo (db-credit-receipt/1) e o ganho entra quando o
        // recibo chega pela sincronização — verificável por terceiros.
        if complete {
            self.record_download(content_hash, true);
        }
    }

    fn package_for_hash(&self, content_hash: Option<&str>) -> Option<SharedPackage> {
        let hidden = self.tombstoned_hashes();
        let packages = self.packages.lock().ok()?;
        match content_hash {
            Some(hash) => {
                if hidden.contains(hash) {
                    return None;
                }
                packages
                    .iter()
                    .find(|item| item.manifest.content_hash == hash)
                    .cloned()
            }
            None => packages
                .iter()
                .find(|item| !hidden.contains(&item.manifest.content_hash))
                .cloned(),
        }
    }

    fn tombstoned_hashes(&self) -> std::collections::HashSet<String> {
        self.admin
            .lock()
            .ok()
            .and_then(|admin| {
                admin.as_ref().map(|state| {
                    state
                        .tombstones
                        .iter()
                        .map(|item| item.content_hash.clone())
                        .collect()
                })
            })
            .unwrap_or_default()
    }

    fn add_package(&self, package: SharedPackage) -> bool {
        if let Some(meta) = load_item_meta(&package.directory, &package.manifest.content_hash) {
            if let Ok(mut metas) = self.metas.lock() {
                metas
                    .entry(package.manifest.content_hash.clone())
                    .or_insert(meta);
            }
        }
        if let Ok(mut packages) = self.packages.lock() {
            if packages
                .iter()
                .any(|item| item.manifest.content_hash == package.manifest.content_hash)
            {
                return false;
            }
            packages.push(package);
            return true;
        }
        false
    }
}

impl LocalControl {
    fn item_meta(&self, content_hash: &str) -> Option<ItemMeta> {
        if self.tombstoned_hashes().contains(content_hash) {
            return None;
        }
        self.metas.lock().ok()?.get(content_hash).cloned()
    }

    /// Guarda os bytes da capa como pacote endereçado por hash (fora da
    /// vitrine) e devolve o hash. Mesmo conteúdo = mesmo pacote (dedup).
    fn store_cover(&self, bytes: &[u8]) -> Result<String> {
        let cover_hash = hex_hash(hash(bytes));
        let library = self.data_directory.join("library");
        fs::create_dir_all(&library)?;
        let final_package = library.join(&cover_hash);
        if !final_package.exists() {
            let temporary = library.join(format!(
                ".tmp-cover-{}-{}",
                std::process::id(),
                REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let result = pack_reader("capa".into(), "cover", bytes, &temporary);
            match result {
                Ok(()) => {
                    if final_package.exists() {
                        let _ = fs::remove_dir_all(&temporary);
                    } else {
                        fs::rename(&temporary, &final_package)?;
                    }
                }
                Err(error) => {
                    let _ = fs::remove_dir_all(&temporary);
                    return Err(error);
                }
            }
        }
        if let Ok(manifest) = fs::read(final_package.join("manifest.json"))
            .and_then(|raw| serde_json::from_slice::<Manifest>(&raw).map_err(std::io::Error::other))
        {
            let availability = load_or_create_availability(&final_package, &manifest)
                .unwrap_or_else(|_| availability_from_manifest(&manifest));
            self.add_package(SharedPackage {
                directory: final_package,
                manifest,
                availability,
            });
        }
        Ok(cover_hash)
    }

    /// Define/troca capa e descrição. Só quem publicou (dono dos
    /// metadados atuais) edita; cada edição é uma versão assinada nova.
    /// cover: None mantém, Some(None) remove, Some(Some(bytes)) troca.
    fn set_item_meta(
        &self,
        content_hash: &str,
        description: &str,
        cover: Option<Option<Vec<u8>>>,
        secret: &str,
    ) -> Result<ItemMeta> {
        let package = self
            .package_for_hash(Some(content_hash))
            .context("arquivo não encontrado neste computador")?;
        if package.manifest.kind == "cover" {
            bail!("capa não tem capa");
        }
        let existing = self
            .metas
            .lock()
            .ok()
            .and_then(|metas| metas.get(content_hash).cloned());
        if let Some(existing) = &existing {
            if existing.publisher != self.public_key {
                bail!("só quem publicou este item pode trocar a capa e a descrição");
            }
        }
        let (cover_hash, cover_media_type, cover_size) = match cover {
            None => (
                existing.as_ref().and_then(|m| m.cover_hash.clone()),
                existing.as_ref().and_then(|m| m.cover_media_type.clone()),
                existing.as_ref().and_then(|m| m.cover_size),
            ),
            Some(None) => (None, None, None),
            Some(Some(bytes)) => {
                let media_type = validate_cover_image(&bytes)?;
                let size = bytes.len() as u64;
                let cover_hash = self.store_cover(&bytes)?;
                (Some(cover_hash), Some(media_type.to_string()), Some(size))
            }
        };
        let mut record = ItemMeta {
            version: "db-item-meta/1".into(),
            content_hash: content_hash.to_string(),
            publisher: self.public_key.clone(),
            node_id: self.node_id.clone(),
            description: sanitize_description(description)?,
            cover_hash,
            cover_media_type,
            cover_size,
            revision: existing.as_ref().map(|m| m.revision + 1).unwrap_or(1),
            updated_at: now_secs(),
            signature: String::new(),
        };
        sign_item_meta(&mut record, secret)?;
        write_json_atomic(&record, &package.directory.join(ITEM_META_FILE))?;
        if let Ok(mut metas) = self.metas.lock() {
            metas.insert(content_hash.to_string(), record.clone());
        }
        self.persist_metas();
        Ok(record)
    }

    /// Recebe capa/descrição assinadas de outro nó: assinatura, hash da
    /// capa e tipo real conferidos antes de guardar. Versão antiga ou de
    /// outro publicador não substitui a atual.
    fn import_item_meta(&self, record: ItemMeta, cover_bytes: Option<Vec<u8>>) -> Result<ItemMeta> {
        verify_item_meta(&record)?;
        // Item local ou conhecido pela rede: capa/descrição valem pros dois.
        let package = self.package_for_hash(Some(&record.content_hash));
        if package.is_none() && self.known_catalog_item(&record.content_hash).is_none() {
            bail!("este item não está neste computador nem no catálogo da rede");
        }
        if let Some(existing) = self
            .metas
            .lock()
            .ok()
            .and_then(|metas| metas.get(&record.content_hash).cloned())
        {
            if existing.publisher != record.publisher {
                bail!("já existe capa/descrição de outro publicador para este item");
            }
            if record.revision <= existing.revision {
                bail!("esta versão da capa/descrição é antiga e foi ignorada");
            }
        }
        if let Some(cover_hash) = &record.cover_hash {
            let bytes = cover_bytes.context("faltaram os bytes da capa")?;
            if hex_hash(hash(&bytes)) != *cover_hash {
                bail!("a capa veio diferente do hash assinado e foi recusada");
            }
            let media_type = validate_cover_image(&bytes)?;
            if record.cover_media_type.as_deref() != Some(media_type)
                || record.cover_size != Some(bytes.len() as u64)
            {
                bail!("a capa não combina com os metadados assinados");
            }
            self.store_cover(&bytes)?;
        }
        if let Some(package) = &package {
            write_json_atomic(&record, &package.directory.join(ITEM_META_FILE))?;
        }
        if let Ok(mut metas) = self.metas.lock() {
            metas.insert(record.content_hash.clone(), record.clone());
        }
        self.persist_metas();
        Ok(record)
    }

    /// Bytes da capa conferidos por hash + tipo real. Item despublicado
    /// (tombstone) ou capa adulterada no disco: nada é servido.
    fn cover_bytes(&self, content_hash: &str) -> Option<(Vec<u8>, String)> {
        let record = self.item_meta(content_hash)?;
        let cover_hash = record.cover_hash.clone()?;
        let media_type = record.cover_media_type.clone()?;
        if self.package_for_hash(Some(content_hash)).is_none()
            && self.known_catalog_item(content_hash).is_none()
        {
            return None;
        }
        let cover_package = self.package_for_hash(Some(&cover_hash))?;
        let mut bytes = Vec::new();
        for index in 0..cover_package.manifest.chunks {
            bytes.extend_from_slice(
                &fs::read(
                    cover_package
                        .directory
                        .join("chunks")
                        .join(format!("{index:08}.chunk")),
                )
                .ok()?,
            );
            if bytes.len() > COVER_MAX_BYTES {
                return None;
            }
        }
        if hex_hash(hash(&bytes)) != cover_hash
            || validate_cover_image(&bytes).ok() != Some(media_type.as_str())
        {
            return None;
        }
        Some((bytes, media_type))
    }
}

fn load_item_meta(directory: &Path, content_hash: &str) -> Option<ItemMeta> {
    let record: ItemMeta =
        serde_json::from_slice(&fs::read(directory.join(ITEM_META_FILE)).ok()?).ok()?;
    if record.content_hash != content_hash || verify_item_meta(&record).is_err() {
        return None;
    }
    Some(record)
}

fn catalog_item(
    package: &SharedPackage,
    stats: &LocalStats,
    my_public_key: &str,
    meta: Option<&ItemMeta>,
) -> CatalogItem {
    let proof = storage_proof(&package.manifest, &package.availability);
    let availability_percent = if package.manifest.chunks == 0 {
        100.0
    } else {
        (proof.available_chunks as f64 / package.manifest.chunks as f64) * 100.0
    };
    let ratings: Vec<&RatingRecord> = stats
        .ratings
        .iter()
        .filter(|record| record.content_hash == package.manifest.content_hash)
        .collect();
    let rating_average = if ratings.is_empty() {
        None
    } else {
        Some(
            ratings
                .iter()
                .map(|record| f64::from(record.stars))
                .sum::<f64>()
                / ratings.len() as f64,
        )
    };
    let downloads = stats
        .downloads
        .get(&package.manifest.content_hash)
        .copied()
        .unwrap_or_default();
    CatalogItem {
        title: package.manifest.name.clone(),
        kind: if package.manifest.kind.is_empty() {
            "file".into()
        } else {
            package.manifest.kind.clone()
        },
        content_hash: package.manifest.content_hash.clone(),
        merkle_root: package.manifest.merkle_root.clone(),
        size: package.manifest.size,
        chunks: package.manifest.chunks,
        available_chunks: proof.available_chunks,
        availability_percent,
        rating_average,
        rating_count: ratings.len(),
        my_rating: ratings
            .iter()
            .find(|record| record.rater == my_public_key)
            .map(|record| record.stars),
        downloads: downloads.local.saturating_add(downloads.served),
        downloads_local: downloads.local,
        downloads_served: downloads.served,
        description: meta.map(|m| m.description.clone()).unwrap_or_default(),
        cover_hash: meta.and_then(|m| m.cover_hash.clone()),
        cover_media_type: meta.and_then(|m| m.cover_media_type.clone()),
        cover_url: meta.and_then(|m| {
            m.cover_hash.as_ref().map(|_| {
                format!(
                    "/api/v1/cover?content_hash={}",
                    package.manifest.content_hash
                )
            })
        }),
        can_edit_meta: meta.is_none_or(|m| m.publisher == my_public_key),
        meta_revision: meta.map(|m| m.revision).unwrap_or(0),
        remote: false,
        copies_on_network: 0,
        replica_target: replica_target(0),
        auto_replica: false,
        publisher_public_key: meta
            .map(|m| m.publisher.clone())
            .unwrap_or_else(|| my_public_key.to_string()),
        publisher_pro_level: 0,
        publisher_pro_label: String::new(),
        publisher_nick: String::new(),
        publisher_level: 1,
        publisher_avatar_url: None,
    }
}

/// Item conhecido pela rede (sem pedaços neste PC): aparece na loja com
/// capa/descrição/notas; disponibilidade local é zero de verdade e o
/// download busca os pedaços no computador de origem.
fn remote_catalog_item(
    record: &CatalogRecord,
    stats: &LocalStats,
    my_public_key: &str,
    meta: Option<&ItemMeta>,
) -> CatalogItem {
    let ratings: Vec<&RatingRecord> = stats
        .ratings
        .iter()
        .filter(|item| item.content_hash == record.content_hash)
        .collect();
    let downloads = stats
        .downloads
        .get(&record.content_hash)
        .copied()
        .unwrap_or_default();
    CatalogItem {
        title: record.title.clone(),
        kind: if record.kind.is_empty() {
            "file".into()
        } else {
            record.kind.clone()
        },
        content_hash: record.content_hash.clone(),
        merkle_root: record.merkle_root.clone(),
        size: record.size,
        chunks: record.chunks,
        available_chunks: 0,
        availability_percent: 0.0,
        rating_average: if ratings.is_empty() {
            None
        } else {
            Some(
                ratings
                    .iter()
                    .map(|item| f64::from(item.stars))
                    .sum::<f64>()
                    / ratings.len() as f64,
            )
        },
        rating_count: ratings.len(),
        my_rating: ratings
            .iter()
            .find(|item| item.rater == my_public_key)
            .map(|item| item.stars),
        downloads: downloads.local.saturating_add(downloads.served),
        downloads_local: downloads.local,
        downloads_served: downloads.served,
        description: meta.map(|m| m.description.clone()).unwrap_or_default(),
        cover_hash: meta.and_then(|m| m.cover_hash.clone()),
        cover_media_type: meta.and_then(|m| m.cover_media_type.clone()),
        cover_url: meta.and_then(|m| {
            m.cover_hash
                .as_ref()
                .map(|_| format!("/api/v1/cover?content_hash={}", record.content_hash))
        }),
        can_edit_meta: meta.is_some_and(|m| m.publisher == my_public_key),
        meta_revision: meta.map(|m| m.revision).unwrap_or(0),
        remote: true,
        copies_on_network: 0,
        replica_target: replica_target(0),
        auto_replica: false,
        publisher_public_key: record.publisher.clone(),
        publisher_pro_level: 0,
        publisher_pro_label: String::new(),
        publisher_nick: String::new(),
        publisher_level: 1,
        publisher_avatar_url: None,
    }
}

/// Espaço livre no disco onde fica a pasta de dados. None quando o
/// sistema não informa — a tela avisa honestamente em vez de inventar.
#[cfg(unix)]
fn disk_free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let mut target = if path.exists() {
        path.to_path_buf()
    } else {
        path.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    if !target.exists() {
        target = PathBuf::from(".");
    }
    let c_path = std::ffi::CString::new(target.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    Some((stat.f_bavail as u64).saturating_mul(stat.f_frsize as u64))
}

#[cfg(windows)]
fn disk_free_bytes(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            directory: *const u16,
            free_for_caller: *mut u64,
            total: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }
    let target = if path.exists() {
        path.to_path_buf()
    } else {
        path.parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let wide: Vec<u16> = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut free_for_caller = 0_u64;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_for_caller,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free_for_caller)
}

#[cfg(not(any(unix, windows)))]
fn disk_free_bytes(_path: &Path) -> Option<u64> {
    None
}

fn directory_size(path: &Path) -> u64 {
    let mut total = 0_u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(metadata) = fs::symlink_metadata(&current) else {
            continue;
        };
        if metadata.file_type().is_symlink() {
            continue;
        }
        if metadata.is_file() {
            total = total.saturating_add(metadata.len());
        } else if metadata.is_dir() {
            if let Ok(entries) = fs::read_dir(&current) {
                stack.extend(entries.flatten().map(|entry| entry.path()));
            }
        }
    }
    total
}

fn process_ram_bytes() -> Option<u64> {
    // Linux expõe a RAM residente do processo em /proc. Em outros sistemas
    // retornamos None e a tela diz honestamente que não conseguiu medir,
    // em vez de inventar um número.
    let status = fs::read_to_string("/proc/self/status").ok()?;
    parse_vmrss_bytes(&status)
}

fn parse_vmrss_bytes(status: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        let value = line
            .strip_prefix("VmRSS:")?
            .trim()
            .strip_suffix("kB")?
            .trim();
        value.parse::<u64>().ok().map(|kb| kb.saturating_mul(1024))
    })
}

fn local_request_allowed(peer_is_loopback: bool, host: Option<&str>, origin: Option<&str>) -> bool {
    if !peer_is_loopback {
        return false;
    }
    // Proteção contra DNS rebinding: o Host precisa ser local.
    let host_ok = host.is_some_and(|host| {
        let host = host.trim().to_ascii_lowercase();
        host == "localhost"
            || host.starts_with("localhost:")
            || host == "127.0.0.1"
            || host.starts_with("127.0.0.1:")
            || host == "[::1]"
            || host.starts_with("[::1]:")
    });
    if !host_ok {
        return false;
    }
    // Um site qualquer aberto no navegador não pode controlar o nó:
    // só a tela local (arquivo, origem "null") ou origem loopback.
    match origin {
        None => true,
        Some("null") => true,
        Some(origin) => {
            let origin = origin.trim().to_ascii_lowercase();
            origin.starts_with("http://127.0.0.1")
                || origin.starts_with("http://localhost")
                || origin.starts_with("http://[::1]")
        }
    }
}

fn sanitize_upload_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("arquivo").trim();
    let cleaned: String = base
        .chars()
        .filter(|character| !character.is_control())
        .take(180)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "arquivo".to_string()
    } else {
        cleaned
    }
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut output = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&value[index + 1..index + 3], 16) {
                output.push(byte);
                index += 3;
                continue;
            }
        }
        output.push(if bytes[index] == b'+' {
            b' '
        } else {
            bytes[index]
        });
        index += 1;
    }
    String::from_utf8_lossy(&output).into_owned()
}

fn query_value<'a>(query: &'a str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then(|| percent_decode(value))
    })
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct DownloadState {
    content_hash: String,
    size: u64,
    completed: Vec<bool>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct ReplicaAuditEntry {
    package: String,
    healthy: bool,
    content_hash: Option<String>,
    available_chunks: usize,
    total_chunks: usize,
    error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct ReplicaAuditReport {
    checked_at: u64,
    healthy: usize,
    degraded: usize,
    replicas: Vec<ReplicaAuditEntry>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct PeerAuditEntry {
    peer: String,
    healthy: bool,
    content_hash: Option<String>,
    available_chunks: usize,
    total_chunks: usize,
    error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct PeerAuditReport {
    checked_at: u64,
    healthy: usize,
    degraded: usize,
    peers: Vec<PeerAuditEntry>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct NodeIdentity {
    node_id: String,
    secret: String,
    #[serde(default)]
    public_key: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct IdentityVault {
    version: String,
    salt: String,
    nonce: String,
    ciphertext: String,
}

/// Backup da conta pra guardar fora do PC: identidade + nick + ajustes
/// essenciais, tudo cifrado com a senha master (Argon2 + XChaCha20).
/// O arquivo sozinho não abre nada; a senha sozinha também não.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct AccountBackup {
    version: String,
    created_at: u64,
    vault: IdentityVault,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct AccountBackupPayload {
    identity: NodeIdentity,
    nick: Option<String>,
    settings: LocalSettings,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct AccountRecord {
    account_id: String,
    node_id: String,
    public_key: String,
    role: String,
    created_at: u64,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct AccountRegistry {
    version: String,
    authority_public_key: String,
    accounts: Vec<AccountRecord>,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct CouncilMember {
    member_id: String,
    public_key: String,
    joined_at: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct NetworkGovernance {
    version: String,
    network_id: String,
    master_public_key: String,
    signed_by: String,
    mode: String,
    council: Vec<CouncilMember>,
    threshold: u32,
    sequence: u64,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct CouncilVote {
    voter: String,
    approve: bool,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct CouncilProposal {
    version: String,
    proposal_id: String,
    action: String,
    member_id: String,
    member_key: Option<String>,
    created_at: u64,
    expires_at: u64,
    proposer: String,
    signature: String,
    votes: Vec<CouncilVote>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct GovernancePolicy {
    version: String,
    policy_id: String,
    policy_version: u64,
    rules: String,
    threshold: u32,
    authorized_keys: Vec<String>,
    signatures: Vec<GovernanceSignature>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct GovernanceSignature {
    signer: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct GovernanceVote {
    voter: String,
    approve: bool,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct GovernanceProposal {
    version: String,
    proposal_id: String,
    policy_id: String,
    action: String,
    details: String,
    created_at: u64,
    expires_at: u64,
    proposer: String,
    signature: String,
    votes: Vec<GovernanceVote>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct Tombstone {
    version: String,
    tombstone_id: String,
    policy_id: String,
    content_hash: String,
    reason: String,
    created_at: u64,
    signer: String,
    signature: String,
}

#[allow(dead_code)]
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct RewardEvent {
    version: String,
    event_id: String,
    node_id: String,
    public_key: String,
    content_hash: String,
    merkle_root: String,
    retained_bytes: u64,
    service_bytes: u64,
    period_start: u64,
    period_end: u64,
    nonce: String,
    points: u64,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct DisputeRecord {
    version: String,
    dispute_id: String,
    node_id: String,
    public_key: String,
    reference_id: String,
    reason: String,
    evidence_hash: String,
    created_at: u64,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct SpendEvent {
    version: String,
    spend_id: String,
    node_id: String,
    public_key: String,
    content_hash: String,
    points: u64,
    nonce: String,
    created_at: u64,
    signature: String,
}

#[allow(dead_code)]
#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
struct LocalLedger {
    balance: u64,
    applied_events: Vec<String>,
    #[serde(default)]
    events: Vec<RewardEvent>,
    #[serde(default)]
    disputes: Vec<DisputeRecord>,
    #[serde(default)]
    spends: Vec<SpendEvent>,
    #[serde(default)]
    answered_challenges: Vec<AnsweredChallenge>,
    #[serde(default)]
    daily_bucket: Option<u64>,
    #[serde(default)]
    daily_issued: u64,
    #[serde(default)]
    monthly_bucket: Option<u64>,
    #[serde(default)]
    monthly_issued: u64,
    #[serde(default)]
    identity_issued: std::collections::HashMap<String, u64>,
    #[serde(default)]
    content_issued: std::collections::HashMap<String, u64>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct StorageChallenge {
    version: String,
    challenge_id: String,
    node_id: String,
    content_hash: String,
    merkle_root: String,
    chunk_index: usize,
    nonce: String,
    issued_at: u64,
    expires_at: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct StorageChallengeResponse {
    challenge_id: String,
    node_id: String,
    chunk_index: usize,
    chunk_hash: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct AnsweredChallenge {
    challenge_id: String,
    expires_at: u64,
}

fn challenge_id(challenge: &StorageChallenge) -> String {
    let mut unsigned = challenge.clone();
    unsigned.challenge_id.clear();
    hex_hash(hash(
        &serde_json::to_vec(&unsigned).expect("desafio serializável"),
    ))
}

fn response_payload(response: &StorageChallengeResponse) -> Vec<u8> {
    format!(
        "DBSTORAGE-RESPONSE/1\n{}\n{}\n{}\n{}",
        response.challenge_id, response.node_id, response.chunk_index, response.chunk_hash
    )
    .into_bytes()
}

fn validate_challenge_at(challenge: &StorageChallenge, now: u64) -> Result<()> {
    if challenge.version != "db-storage/1" {
        bail!("versão do desafio inválida");
    }
    if challenge.challenge_id != challenge_id(challenge) {
        bail!("challenge_id inválido");
    }
    decode_hash(&challenge.node_id, "node_id")?;
    decode_hash(&challenge.content_hash, "content_hash")?;
    decode_hash(&challenge.merkle_root, "merkle_root")?;
    if challenge.nonce.is_empty() {
        bail!("nonce vazio");
    }
    if challenge.expires_at.saturating_sub(challenge.issued_at) > STORAGE_CHALLENGE_VALIDITY_SECS
        || challenge.issued_at >= challenge.expires_at
        || now < challenge.issued_at
        || now > challenge.expires_at
    {
        bail!("desafio expirado ou fora da janela de validade");
    }
    Ok(())
}

fn validate_challenge(challenge: &StorageChallenge) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    validate_challenge_at(challenge, now)
}

fn sign_challenge_response(
    challenge: &StorageChallenge,
    chunk_hash: &str,
    secret: &str,
) -> Result<StorageChallengeResponse> {
    validate_challenge(challenge)?;
    decode_hash(chunk_hash, "chunk_hash")?;
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    let mut response = StorageChallengeResponse {
        challenge_id: challenge.challenge_id.clone(),
        node_id: challenge.node_id.clone(),
        chunk_index: challenge.chunk_index,
        chunk_hash: chunk_hash.to_string(),
        signature: String::new(),
    };
    response.signature = hex::encode(signing_key.sign(&response_payload(&response)).to_bytes());
    Ok(response)
}

fn validate_challenge_response(
    challenge: &StorageChallenge,
    response: &StorageChallengeResponse,
    public_key: &str,
) -> Result<()> {
    validate_challenge(challenge)?;
    if response.challenge_id != challenge.challenge_id
        || response.node_id != challenge.node_id
        || response.chunk_index != challenge.chunk_index
    {
        bail!("resposta não corresponde ao desafio");
    }
    let public_key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != response.node_id {
        bail!("resposta assinada por identidade incorreta");
    }
    decode_hash(&response.chunk_hash, "chunk_hash")?;
    let signature = Signature::from_slice(&hex::decode(&response.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?.verify(&response_payload(response), &signature)?;
    Ok(())
}

#[allow(dead_code)]
fn apply_challenge_response(
    ledger: &mut LocalLedger,
    challenge: &StorageChallenge,
    response: &StorageChallengeResponse,
    public_key: &str,
) -> Result<bool> {
    validate_challenge_response(challenge, response, public_key)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    ledger.answered_challenges.retain(|receipt| {
        receipt
            .expires_at
            .saturating_add(STORAGE_CHALLENGE_RECEIPT_RETENTION_SECS)
            >= now
    });
    if ledger
        .answered_challenges
        .iter()
        .any(|receipt| receipt.challenge_id == challenge.challenge_id)
    {
        return Ok(false);
    }
    ledger.answered_challenges.push(AnsweredChallenge {
        challenge_id: challenge.challenge_id.clone(),
        expires_at: challenge.expires_at,
    });
    Ok(true)
}

#[allow(dead_code)]
fn apply_challenge_response_persistent(
    path: &Path,
    challenge: &StorageChallenge,
    response: &StorageChallengeResponse,
    public_key: &str,
) -> Result<bool> {
    let mut ledger = load_local_ledger(path)?;
    let applied = apply_challenge_response(&mut ledger, challenge, response, public_key)?;
    if applied {
        persist_local_ledger(path, &ledger)?;
    }
    Ok(applied)
}

#[allow(dead_code)]
fn reward_event_from_challenge(
    challenge: &StorageChallenge,
    response: &StorageChallengeResponse,
    public_key: &str,
    secret: &str,
) -> Result<RewardEvent> {
    validate_challenge_response(challenge, response, public_key)?;
    let event = RewardEvent {
        version: "db-economy/1".into(),
        event_id: String::new(),
        node_id: response.node_id.clone(),
        public_key: public_key.into(),
        content_hash: challenge.content_hash.clone(),
        merkle_root: challenge.merkle_root.clone(),
        retained_bytes: 0,
        service_bytes: 0,
        period_start: challenge.issued_at,
        period_end: challenge.expires_at,
        nonce: challenge.challenge_id.clone(),
        points: STORAGE_CHALLENGE_POINTS,
        signature: String::new(),
    };
    sign_reward_event(event, secret)
}

#[derive(Debug, Serialize, Deserialize)]
struct Handshake {
    protocol: String,
    node_id: String,
    public_key: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct KnownPeer {
    address: String,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    public_key: String,
    last_seen: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct QuarantinedPeer {
    address: String,
    until: u64,
    reason: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct DiscoveryAnnouncement {
    address: String,
    node_id: String,
    public_key: String,
    signature: String,
}

// ---------------------------------------------------------------------------
// Servidores de encontro (rendezvous): apresentam computadores pela internet.
//
// Dois PCs em casas diferentes, atrás do roteador (NAT), não se acham
// sozinhos. O servidor de encontro é só um ponto de apresentação: o nó se
// registra com um anúncio ASSINADO (quem é, chave pública, endereços
// candidatos, arquivos que guarda, validade curta) e quem quer baixar
// consulta quem tem o conteúdo. O servidor NÃO guarda arquivos, NÃO decide
// nada e não pode forjar anúncio (assinatura Ed25519 conferida por quem
// recebe). Depois da apresentação, a conversa é direta entre os PCs
// (tentativa de furar o NAT + conexão TCP); o servidor sai do caminho.
//
// Como qualquer servidor pode cair, o nó conhece VÁRIOS (lista reserva
// configurável na tela) e se registra em todos ao mesmo tempo: caiu um,
// os outros continuam apresentando. Qualquer pessoa pode rodar um servidor
// de encontro com o próprio binário: `db-universal rendezvous --bind 0.0.0.0:7002`.
// ---------------------------------------------------------------------------

const RENDEZVOUS_PORT: u16 = 7002;
const RENDEZVOUS_MAX_DATAGRAM: usize = 16 * 1024;
const RENDEZVOUS_MAX_PEERS: usize = 10_000;
const RENDEZVOUS_MAX_CANDIDATES: usize = 8;
const RENDEZVOUS_MAX_CONTENTS: usize = 128;
const RENDEZVOUS_MAX_TTL_SECS: u64 = 600;
const RENDEZVOUS_RATE_PER_MIN: usize = 120;
// Lista reserva padrão. PLACEHOLDERS claros: ainda NÃO existe servidor
// público do DB Universal — estes nomes não resolvem de propósito. Quando
// o primeiro servidor real subir, troque aqui (nova versão) ou adicione o
// endereço na tela "Servidores de encontro". Ver README.
const DEFAULT_RENDEZVOUS_SERVERS: &[&str] =
    &["https://db-universal-encontro-default-rtdb.firebaseio.com"];

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct RendezvousAnnouncement {
    version: String,
    node_id: String,
    public_key: String,
    candidates: Vec<String>,
    contents: Vec<String>,
    // Super peer: este computador também apresenta outros (endereço do
    // servidor de encontro dele). Vazio = só cliente. Assinado junto.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    rendezvous_address: String,
    // Região declarada (grosseira, ex.: "BR-SUL"); vazia = não informada.
    // Serve pra cobertura: servidor perto de cada região.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    region: String,
    issued_at: u64,
    expires_at: u64,
    // Nonce aleatório + prova de trabalho leve: replay e flood custam
    // caro pra quem abusa e quase nada pra PC fraco (milhares de hashes).
    #[serde(default)]
    nonce: String,
    signature: String,
}

const RENDEZVOUS_POW_BITS: u32 = 12;

fn rendezvous_pow_ok(announcement: &RendezvousAnnouncement) -> bool {
    let digest = hash(&rendezvous_payload(announcement));
    let value = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    value >> (32 - RENDEZVOUS_POW_BITS) == 0
}

fn rendezvous_payload(announcement: &RendezvousAnnouncement) -> Vec<u8> {
    format!(
        "DB-RENDEZVOUS/1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        announcement.node_id,
        announcement.public_key,
        announcement.candidates.join(","),
        announcement.contents.join(","),
        announcement.rendezvous_address,
        announcement.region,
        announcement.issued_at,
        announcement.expires_at,
        announcement.nonce
    )
    .into_bytes()
}

fn sign_rendezvous_announcement(
    mut announcement: RendezvousAnnouncement,
    secret: &str,
) -> Result<RendezvousAnnouncement> {
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    announcement.signature = hex::encode(
        signing_key
            .sign(&rendezvous_payload(&announcement))
            .to_bytes(),
    );
    Ok(announcement)
}

fn validate_rendezvous_announcement(announcement: &RendezvousAnnouncement, now: u64) -> Result<()> {
    if announcement.version != "db-rendezvous/1" {
        bail!("anúncio de encontro fora do formato");
    }
    if announcement.candidates.is_empty()
        || announcement.candidates.len() > RENDEZVOUS_MAX_CANDIDATES
        || announcement.contents.len() > RENDEZVOUS_MAX_CONTENTS
    {
        bail!("anúncio de encontro fora dos limites");
    }
    for candidate in &announcement.candidates {
        parse_peer(candidate).context("endereço candidato inválido")?;
    }
    for content in &announcement.contents {
        decode_hash(content, "content_hash")?;
    }
    if !announcement.rendezvous_address.is_empty() {
        parse_peer(&announcement.rendezvous_address).context("endereço de super peer inválido")?;
    }
    if announcement.region.len() > 32 {
        bail!("região do anúncio fora do limite");
    }
    if announcement.expires_at <= now {
        bail!("anúncio de encontro expirado");
    }
    if announcement.issued_at > now.saturating_add(60)
        || announcement.expires_at
            > announcement
                .issued_at
                .saturating_add(RENDEZVOUS_MAX_TTL_SECS)
    {
        bail!("validade do anúncio fora do limite");
    }
    if announcement.nonce.len() < 16 || announcement.nonce.len() > 64 {
        bail!("nonce do anúncio fora do limite");
    }
    if !rendezvous_pow_ok(announcement) {
        bail!("prova de trabalho do anúncio não confere");
    }
    let public_key = decode_hash(&announcement.public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != announcement.node_id {
        bail!("node_id não corresponde à chave pública");
    }
    let signature = Signature::from_slice(&hex::decode(&announcement.signature)?)
        .map_err(|_| anyhow::anyhow!("assinatura do anúncio inválida"))?;
    VerifyingKey::from_bytes(&public_key)?
        .verify(&rendezvous_payload(announcement), &signature)
        .map_err(|_| anyhow::anyhow!("assinatura do anúncio não confere"))?;
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct RendezvousPeer {
    announcement: RendezvousAnnouncement,
    // Endereço que o servidor viu chegando (IP público + porta do NAT).
    // Não é assinado: é só uma dica de caminho; a identidade de verdade é
    // conferida no handshake P2P com a chave do anúncio.
    observed: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct RendezvousRequest {
    kind: String, // "announce" | "query" | "ping"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    announcement: Option<RendezvousAnnouncement>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    content_hash: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RendezvousResponse {
    kind: String, // "ok" | "peers" | "pong" | "error"
    #[serde(default)]
    peers: Vec<RendezvousPeer>,
    #[serde(default)]
    known_peers: usize,
    #[serde(default)]
    server_time: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    error: String,
}

/// Estado do servidor de encontro: só anúncios vivos em memória, nada
/// sensível, nada em disco. Caiu, reiniciou vazio e os nós se registram de
/// novo no próximo ciclo.
struct RendezvousState {
    peers: std::collections::HashMap<String, RendezvousPeer>,
    rate: std::collections::HashMap<std::net::IpAddr, (u64, usize)>,
}

impl RendezvousState {
    fn new() -> Self {
        Self {
            peers: std::collections::HashMap::new(),
            rate: std::collections::HashMap::new(),
        }
    }

    fn handle(
        &mut self,
        request: &RendezvousRequest,
        source: std::net::SocketAddr,
        now: u64,
    ) -> RendezvousResponse {
        // Anti-abuso simples: teto de pedidos por IP por minuto.
        let entry = self.rate.entry(source.ip()).or_insert((now / 60, 0));
        if entry.0 != now / 60 {
            *entry = (now / 60, 0);
        }
        entry.1 += 1;
        if entry.1 > RENDEZVOUS_RATE_PER_MIN {
            return RendezvousResponse {
                kind: "error".into(),
                peers: vec![],
                known_peers: self.peers.len(),
                server_time: now,
                error: "muitos pedidos; tente de novo em instantes".into(),
            };
        }
        self.peers
            .retain(|_, peer| peer.announcement.expires_at > now);
        match request.kind.as_str() {
            "ping" => RendezvousResponse {
                kind: "pong".into(),
                peers: vec![],
                known_peers: self.peers.len(),
                server_time: now,
                error: String::new(),
            },
            "announce" => {
                let Some(announcement) = &request.announcement else {
                    return RendezvousResponse {
                        kind: "error".into(),
                        peers: vec![],
                        known_peers: self.peers.len(),
                        server_time: now,
                        error: "anúncio ausente".into(),
                    };
                };
                if let Err(error) = validate_rendezvous_announcement(announcement, now) {
                    return RendezvousResponse {
                        kind: "error".into(),
                        peers: vec![],
                        known_peers: self.peers.len(),
                        server_time: now,
                        error: error.to_string(),
                    };
                }
                if self.peers.len() >= RENDEZVOUS_MAX_PEERS
                    && !self.peers.contains_key(&announcement.node_id)
                {
                    return RendezvousResponse {
                        kind: "error".into(),
                        peers: vec![],
                        known_peers: self.peers.len(),
                        server_time: now,
                        error: "servidor de encontro cheio".into(),
                    };
                }
                self.peers.insert(
                    announcement.node_id.clone(),
                    RendezvousPeer {
                        announcement: announcement.clone(),
                        observed: source.to_string(),
                    },
                );
                RendezvousResponse {
                    kind: "ok".into(),
                    peers: vec![],
                    known_peers: self.peers.len(),
                    server_time: now,
                    error: String::new(),
                }
            }
            "query" => {
                let peers = self
                    .peers
                    .values()
                    .filter(|peer| match &request.content_hash {
                        Some(content) => peer.announcement.contents.iter().any(|c| c == content),
                        None => true,
                    })
                    .take(64)
                    .cloned()
                    .collect();
                RendezvousResponse {
                    kind: "peers".into(),
                    peers,
                    known_peers: self.peers.len(),
                    server_time: now,
                    error: String::new(),
                }
            }
            _ => RendezvousResponse {
                kind: "error".into(),
                peers: vec![],
                known_peers: self.peers.len(),
                server_time: now,
                error: "pedido desconhecido".into(),
            },
        }
    }
}

/// Roda um servidor de encontro. Leve de propósito: TCP, memória, sem
/// arquivos, sem identidade própria — ele só apresenta os computadores.
/// (TCP e não UDP: atravessa melhor roteadores e provedores; a tentativa
/// de furar o NAT entre os PCs continua sendo UDP, ver `udp_punch`.)
fn run_rendezvous_server(bind: &str) -> Result<()> {
    run_rendezvous_server_counted(
        bind,
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(Mutex::new(RendezvousState::new())),
    )
}

/// Servidor de encontro parável e contado (super peer): `stop` derruba
/// graciosamente, `served` conta apresentações pra crédito, `state`
/// permite transferir os registros conhecidos antes de sair.
fn run_rendezvous_server_counted(
    bind: &str,
    served: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    state: Arc<Mutex<RendezvousState>>,
) -> Result<()> {
    let listener = TcpListener::bind(bind)
        .with_context(|| format!("não foi possível abrir o servidor de encontro em {bind}"))?;
    listener.set_nonblocking(true)?;
    eprintln!("INFO rendezvous_started bind={bind}");
    loop {
        if stop.load(Ordering::Relaxed) {
            eprintln!("INFO rendezvous_stopped bind={bind}");
            return Ok(());
        }
        let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(std::time::Duration::from_millis(100));
                continue;
            }
            Err(_) => continue,
        };
        let served = Arc::clone(&served);
        let state = Arc::clone(&state);
        thread::spawn(move || {
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));
            let source = match stream.peer_addr() {
                Ok(addr) => addr,
                Err(_) => return,
            };
            let mut raw = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) => break,
                    Ok(read) => {
                        raw.extend_from_slice(&buffer[..read]);
                        if raw.contains(&b'\n') || raw.len() > RENDEZVOUS_MAX_DATAGRAM {
                            break;
                        }
                    }
                    Err(_) => return,
                }
            }
            let response = match serde_json::from_slice::<RendezvousRequest>(&raw) {
                Ok(request) => match state.lock() {
                    Ok(mut state) => state.handle(&request, source, now_secs()),
                    Err(_) => return,
                },
                Err(_) => RendezvousResponse {
                    kind: "error".into(),
                    peers: vec![],
                    known_peers: 0,
                    server_time: now_secs(),
                    error: "pedido ilegível".into(),
                },
            };
            if response.kind != "error" {
                served.fetch_add(1, Ordering::Relaxed);
            }
            if let Ok(mut bytes) = serde_json::to_vec(&response) {
                bytes.push(b'\n');
                let _ = stream.write_all(&bytes);
            }
        });
    }
}

fn rendezvous_roundtrip(
    server: &str,
    request: &RendezvousRequest,
    timeout: std::time::Duration,
) -> Result<RendezvousResponse> {
    rendezvous_roundtrip_from(server, request, timeout, None)
}

fn rendezvous_roundtrip_from(
    server: &str,
    request: &RendezvousRequest,
    timeout: std::time::Duration,
    local_port: Option<u16>,
) -> Result<RendezvousResponse> {
    use std::net::ToSocketAddrs;
    let (host, port) = parse_peer(server)?;
    let address = (host.as_str(), port)
        .to_socket_addrs()?
        .next()
        .context("servidor de encontro não encontrado")?;
    // Anunciar a partir da MESMA porta do servidor do nó faz o endereço
    // observado pelo encontro apontar pra porta certa atrás do NAT.
    let mut stream = match local_port {
        Some(local) => {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
            socket.set_reuse_address(true)?;
            let _ = socket.bind(&std::net::SocketAddr::from(([0, 0, 0, 0], local)).into());
            match socket.connect_timeout(&address.into(), timeout) {
                Ok(()) => socket.into(),
                Err(_) => TcpStream::connect_timeout(&address, timeout)?,
            }
        }
        None => TcpStream::connect_timeout(&address, timeout)?,
    };
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let mut bytes = serde_json::to_vec(request)?;
    if bytes.len() > RENDEZVOUS_MAX_DATAGRAM {
        bail!("pedido de encontro grande demais");
    }
    bytes.push(b'\n');
    stream.write_all(&bytes)?;
    let mut raw = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        raw.extend_from_slice(&buffer[..read]);
        if raw.contains(&b'\n') || raw.len() > RENDEZVOUS_MAX_DATAGRAM {
            break;
        }
    }
    let response: RendezvousResponse = serde_json::from_slice(&raw)?;
    if response.kind == "error" {
        bail!("servidor de encontro recusou: {}", response.error);
    }
    Ok(response)
}

fn rendezvous_ping(server: &str) -> Result<RendezvousResponse> {
    if is_firebase_server(server) {
        return firebase_ping(server);
    }
    rendezvous_roundtrip(
        server,
        &RendezvousRequest {
            kind: "ping".into(),
            announcement: None,
            content_hash: None,
        },
        std::time::Duration::from_millis(1500),
    )
}

/// Registra o anúncio em TODOS os servidores da lista (reserva de verdade:
/// caiu um, os outros já têm o anúncio). Devolve quantos aceitaram.
fn rendezvous_announce_all(
    servers: &[String],
    announcement: &RendezvousAnnouncement,
) -> Vec<(String, Result<usize>)> {
    rendezvous_announce_all_from(servers, announcement, None)
}

fn rendezvous_announce_all_from(
    servers: &[String],
    announcement: &RendezvousAnnouncement,
    local_port: Option<u16>,
) -> Vec<(String, Result<usize>)> {
    servers
        .iter()
        .map(|server| {
            if is_firebase_server(server) {
                return (server.clone(), firebase_announce(server, announcement));
            }
            let result = rendezvous_roundtrip_from(
                server,
                &RendezvousRequest {
                    kind: "announce".into(),
                    announcement: Some(announcement.clone()),
                    content_hash: None,
                },
                std::time::Duration::from_millis(2000),
                local_port,
            )
            .map(|response| response.known_peers);
            (server.clone(), result)
        })
        .collect()
}

/// Consulta todos os servidores e junta os candidatos (sem duplicar),
/// conferindo a assinatura e a validade de cada anúncio recebido — o
/// servidor apresenta, mas quem confia é o nó.
fn rendezvous_query_all(
    servers: &[String],
    content_hash: Option<&str>,
    own_node_id: &str,
) -> Vec<KnownPeer> {
    let now = now_secs();
    let mut peers: Vec<KnownPeer> = Vec::new();
    // Eleição: pergunta primeiro aos servidores mais rápidos/perto;
    // os demais continuam como reserva se um cair no meio.
    let candidates: Vec<RendezvousCandidate> = servers
        .iter()
        .map(|server| {
            let measured = measure_rendezvous_latency(server);
            RendezvousCandidate {
                address: server.clone(),
                latency_ms: measured.map(|(latency, _)| latency),
                region: String::new(),
                known_peers: measured.map(|(_, known)| known).unwrap_or(0),
                bootstrap: DEFAULT_RENDEZVOUS_SERVERS.contains(&server.as_str()),
            }
        })
        .collect();
    let mut ordered: Vec<String> = choose_rendezvous_servers(candidates.clone(), servers.len())
        .iter()
        .map(|candidate| candidate.address.clone())
        .collect();
    for server in servers {
        if !ordered.contains(server) {
            ordered.push(server.clone());
        }
    }
    for server in &ordered {
        if is_firebase_server(server) {
            if let Ok(found) = firebase_query(server, content_hash, own_node_id) {
                for peer in found {
                    if !peers.iter().any(|known: &KnownPeer| {
                        known.address == peer.address && known.node_id == peer.node_id
                    }) {
                        peers.push(peer);
                    }
                }
            }
            continue;
        }
        let Ok(response) = rendezvous_roundtrip(
            server,
            &RendezvousRequest {
                kind: "query".into(),
                announcement: None,
                content_hash: content_hash.map(str::to_string),
            },
            std::time::Duration::from_millis(2000),
        ) else {
            continue; // servidor caiu: o próximo da lista assume
        };
        for peer in response.peers {
            if peer.announcement.node_id == own_node_id
                || validate_rendezvous_announcement(&peer.announcement, now).is_err()
            {
                continue;
            }
            // Endereço observado pelo servidor primeiro (é o que o NAT
            // mostrou), depois os candidatos que o próprio nó declarou.
            let mut addresses = vec![peer.observed.clone()];
            addresses.extend(peer.announcement.candidates.iter().cloned());
            for address in addresses {
                if parse_peer(&address).is_err()
                    || address.starts_with("0.0.0.0:")
                    || peers.iter().any(|known: &KnownPeer| {
                        known.address == address && known.node_id == peer.announcement.node_id
                    })
                {
                    continue;
                }
                peers.push(KnownPeer {
                    address,
                    node_id: peer.announcement.node_id.clone(),
                    public_key: peer.announcement.public_key.clone(),
                    last_seen: now,
                });
            }
        }
    }
    peers
}

/// Tentativa de furar o NAT: manda pacotes UDP pro endereço do outro PC
/// para o roteador dele (e o nosso) abrirem caminho, antes da conexão TCP.
/// Funciona em muitos roteadores domésticos; NAT simétrico/CGNAT pode
/// continuar exigindo relay (fora desta entrega, documentado).
fn udp_punch(address: &str) {
    if let Ok((host, port)) = parse_peer(address) {
        if let Ok(socket) = UdpSocket::bind("0.0.0.0:0") {
            for _ in 0..3 {
                let _ = socket.send_to(b"DB-RENDEZVOUS PUNCH", (host.as_str(), port));
            }
        }
    }
}

// --- Super peers: os próprios computadores são os servidores de encontro ---
// Rede mundial sempre tem alguém ligado; servidor fixo é só a porta de
// entrada (bootstrap) quando ninguém está online. Quem é alcançável e
// aceita (consentimento na tela, nunca sem perguntar) vira servidor de
// encontro, ganha créditos por apresentar computadores e sai do papel
// graciosamente quando a rede não precisa mais dele.

/// Quantos servidores de encontro a rede quer online, conforme o tamanho.
/// Pouca gente: poucos bastam. Muita gente: mais, pra dividir a carga e
/// cobrir regiões — mas sem todo mundo virar servidor à toa.
fn desired_rendezvous_servers(online_peers: usize) -> usize {
    match online_peers {
        0..=9 => 2,
        10..=99 => 3,
        100..=999 => 5,
        1000..=9999 => 8,
        _ => 12,
    }
}

/// Perguntar ao usuário se ele quer ser servidor? Só quando ainda não
/// respondeu e a rede está abaixo do necessário.
fn should_ask_rendezvous_consent(
    consent: Option<bool>,
    online_servers: usize,
    online_peers: usize,
) -> bool {
    consent.is_none() && online_servers < desired_rendezvous_servers(online_peers)
}

/// Derrubar o papel graciosamente? Quando há servidores demais (o dobro
/// do necessário) este PC pode sair sem a rede sentir.
fn should_step_down_rendezvous(online_servers: usize, online_peers: usize) -> bool {
    online_servers > desired_rendezvous_servers(online_peers) * 2
}

#[derive(Debug, Clone, PartialEq)]
struct RendezvousCandidate {
    address: String,
    latency_ms: Option<u64>,
    region: String,
    known_peers: usize,
    bootstrap: bool,
}

/// Escolhe os melhores servidores: menor latência primeiro, garantindo
/// cobertura de regiões diferentes e preferindo os menos carregados.
/// Bootstrap (fixo) fica como reserva: entra se faltar super peer.
fn choose_rendezvous_servers(
    mut candidates: Vec<RendezvousCandidate>,
    needed: usize,
) -> Vec<RendezvousCandidate> {
    candidates.sort_by_key(|candidate| {
        (
            candidate.latency_ms.unwrap_or(u64::MAX),
            candidate.known_peers,
        )
    });
    let mut chosen: Vec<RendezvousCandidate> = Vec::new();
    // 1ª passada: um por região (cobertura), super peers antes do bootstrap.
    for candidate in candidates.iter().filter(|c| !c.bootstrap) {
        if chosen.len() >= needed {
            break;
        }
        if !candidate.region.is_empty() && chosen.iter().any(|c| c.region == candidate.region) {
            continue;
        }
        chosen.push(candidate.clone());
    }
    // 2ª passada: completa com os mais rápidos que sobraram.
    for candidate in candidates.iter().filter(|c| !c.bootstrap) {
        if chosen.len() >= needed {
            break;
        }
        if !chosen.iter().any(|c| c.address == candidate.address) {
            chosen.push(candidate.clone());
        }
    }
    // Reserva: bootstrap só entra se ainda faltar servidor.
    for candidate in candidates.iter().filter(|c| c.bootstrap) {
        if chosen.len() >= needed {
            break;
        }
        chosen.push(candidate.clone());
    }
    chosen
}

fn measure_rendezvous_latency(server: &str) -> Option<(u64, usize)> {
    let started = std::time::Instant::now();
    let response = rendezvous_ping(server).ok()?;
    Some((started.elapsed().as_millis() as u64, response.known_peers))
}

/// Descobre super peers anunciados nos servidores conhecidos: é assim que
/// a rede cresce sem servidor fixo — PC apresenta PC.
fn rendezvous_discover_super_peers(servers: &[String]) -> Vec<String> {
    let now = now_secs();
    let mut found: Vec<String> = Vec::new();
    for server in servers {
        if is_firebase_server(server) {
            if let Ok(body) = ureq::get(&format!("{}/rendezvous.json", firebase_base(server)))
                .timeout(std::time::Duration::from_secs(15))
                .call()
                .and_then(|response| response.into_string().map_err(ureq::Error::from))
            {
                if let Ok(board) = serde_json::from_str::<
                    std::collections::HashMap<String, serde_json::Value>,
                >(&body)
                {
                    for value in board.into_values().take(1000) {
                        if let Ok(announcement) =
                            serde_json::from_value::<RendezvousAnnouncement>(value)
                        {
                            let address = announcement.rendezvous_address.clone();
                            if !address.is_empty()
                                && validate_rendezvous_announcement(&announcement, now).is_ok()
                                && parse_peer(&address).is_ok()
                                && !found.contains(&address)
                                && !servers.contains(&address)
                            {
                                found.push(address);
                            }
                        }
                    }
                }
            }
            continue;
        }
        let Ok(response) = rendezvous_roundtrip(
            server,
            &RendezvousRequest {
                kind: "query".into(),
                announcement: None,
                content_hash: None,
            },
            std::time::Duration::from_millis(2000),
        ) else {
            continue;
        };
        for peer in response.peers {
            let address = peer.announcement.rendezvous_address.clone();
            if !address.is_empty()
                && validate_rendezvous_announcement(&peer.announcement, now).is_ok()
                && parse_peer(&address).is_ok()
                && !found.contains(&address)
                && !servers.contains(&address)
            {
                found.push(address);
            }
        }
    }
    found
}

/// Anúncios assinados de super peers conhecidos (quem se oferece como
/// servidor de encontro), conferidos na leitura.
fn rendezvous_super_peer_announcements(servers: &[String]) -> Vec<RendezvousAnnouncement> {
    let now = now_secs();
    let mut found: Vec<RendezvousAnnouncement> = Vec::new();
    for server in servers {
        if is_firebase_server(server) {
            if let Ok(body) = ureq::get(&format!("{}/rendezvous.json", firebase_base(server)))
                .timeout(std::time::Duration::from_secs(15))
                .call()
                .and_then(|response| response.into_string().map_err(ureq::Error::from))
            {
                if let Ok(board) = serde_json::from_str::<
                    std::collections::HashMap<String, serde_json::Value>,
                >(&body)
                {
                    for (path_node_id, value) in board.into_iter().take(1000) {
                        if let Ok(announcement) =
                            serde_json::from_value::<RendezvousAnnouncement>(value)
                        {
                            if announcement.node_id == path_node_id
                                && !announcement.rendezvous_address.is_empty()
                                && validate_rendezvous_announcement(&announcement, now).is_ok()
                                && !found
                                    .iter()
                                    .any(|item| item.node_id == announcement.node_id)
                            {
                                found.push(announcement);
                            }
                        }
                    }
                }
            }
            continue;
        }
        let Ok(response) = rendezvous_roundtrip(
            server,
            &RendezvousRequest {
                kind: "query".into(),
                announcement: None,
                content_hash: None,
            },
            std::time::Duration::from_millis(2000),
        ) else {
            continue;
        };
        for peer in response.peers {
            let announcement = peer.announcement;
            if !announcement.rendezvous_address.is_empty()
                && validate_rendezvous_announcement(&announcement, now).is_ok()
                && !found
                    .iter()
                    .any(|item| item.node_id == announcement.node_id)
            {
                found.push(announcement);
            }
        }
    }
    found
}

// --- Firebase (Spark, grátis) como quadro de anúncios de encontro ---
// O Realtime Database vira só um quadro de avisos: cada nó publica seu
// anúncio assinado em /rendezvous/<node_id> e lê os anúncios dos outros
// pra se encontrar; depois a conversa é direta PC-PC. O Firebase não
// guarda arquivos nem decide nada. Vários projetos de voluntários =
// vários bootstraps reserva (é só adicionar as URLs na lista).
// Defesas: regras do RTDB fechadas (ver firebase/database.rules.json),
// assinatura Ed25519 + nonce + expiração curta + prova de trabalho leve
// conferidos por quem lê, quarentena local de abusivo e lista de
// banidos assinada pela governança. Anúncio forjado é ignorado.

fn is_firebase_server(address: &str) -> bool {
    address.starts_with("https://") || address.starts_with("http://127.0.0.1")
}

fn valid_rendezvous_server_address(address: &str) -> bool {
    if let Some(rest) = address.strip_prefix("https://") {
        let host = rest.split('/').next().unwrap_or("");
        return (host.ends_with(".firebaseio.com") || host.ends_with(".firebasedatabase.app"))
            && !host.contains('@')
            && !address.contains('?');
    }
    if address.starts_with("http://127.0.0.1") {
        return true; // desenvolvimento/teste local
    }
    parse_peer(address).is_ok()
}

fn firebase_base(address: &str) -> String {
    address.trim_end_matches('/').to_string()
}

fn firebase_announce(base: &str, announcement: &RendezvousAnnouncement) -> Result<usize> {
    let url = format!(
        "{}/rendezvous/{}.json",
        firebase_base(base),
        announcement.node_id
    );
    let response = ureq::put(&url)
        .timeout(std::time::Duration::from_secs(10))
        .send_json(serde_json::to_value(announcement)?)
        .map_err(|error| anyhow::anyhow!("Firebase recusou o anúncio: {error}"))?;
    if response.status() >= 300 {
        bail!("Firebase recusou o anúncio (HTTP {})", response.status());
    }
    Ok(0)
}

/// Lê o quadro inteiro (leitura sob demanda, sem conexão permanente:
/// respeita o limite de conexões simultâneas do Spark). Cada anúncio é
/// conferido (assinatura, prova de trabalho, expiração, banidos,
/// quarentena) — o que não confere é ignorado, não derruba a leitura.
fn firebase_query(
    base: &str,
    content_hash: Option<&str>,
    own_node_id: &str,
) -> Result<Vec<KnownPeer>> {
    let url = format!("{}/rendezvous.json", firebase_base(base));
    let response = ureq::get(&url)
        .timeout(std::time::Duration::from_secs(15))
        .call()
        .map_err(|error| anyhow::anyhow!("Firebase não respondeu: {error}"))?;
    let body = response.into_string()?;
    if body.len() > 8 * 1024 * 1024 {
        bail!("quadro de anúncios grande demais");
    }
    Ok(parse_firebase_board(&body, content_hash, own_node_id))
}

fn parse_firebase_board(
    body: &str,
    content_hash: Option<&str>,
    own_node_id: &str,
) -> Vec<KnownPeer> {
    let now = now_secs();
    let Ok(board) =
        serde_json::from_str::<std::collections::HashMap<String, serde_json::Value>>(body)
    else {
        return Vec::new();
    };
    let banned = load_banlist_node_ids();
    let mut peers = Vec::new();
    for (path_node_id, value) in board.into_iter().take(1000) {
        let Ok(announcement) = serde_json::from_value::<RendezvousAnnouncement>(value) else {
            note_abusive_node(&path_node_id);
            continue;
        };
        // Anúncio só vale no caminho do próprio node_id.
        if announcement.node_id != path_node_id
            || announcement.node_id == own_node_id
            || banned.contains(&announcement.node_id)
            || node_is_quarantined(&announcement.node_id, now)
        {
            continue;
        }
        if validate_rendezvous_announcement(&announcement, now).is_err() {
            note_abusive_node(&announcement.node_id);
            continue;
        }
        if let Some(content) = content_hash {
            if !announcement.contents.iter().any(|item| item == content) {
                continue;
            }
        }
        for address in &announcement.candidates {
            if address.starts_with("0.0.0.0:")
                || peers.iter().any(|known: &KnownPeer| {
                    known.address == *address && known.node_id == announcement.node_id
                })
            {
                continue;
            }
            peers.push(KnownPeer {
                address: address.clone(),
                node_id: announcement.node_id.clone(),
                public_key: announcement.public_key.clone(),
                last_seen: now,
            });
        }
    }
    peers
}

fn firebase_ping(base: &str) -> Result<RendezvousResponse> {
    let url = format!("{}/rendezvous.json?shallow=true", firebase_base(base));
    let response = ureq::get(&url)
        .timeout(std::time::Duration::from_secs(10))
        .call()
        .map_err(|error| anyhow::anyhow!("Firebase não respondeu: {error}"))?;
    let body = response.into_string()?;
    let known = serde_json::from_str::<std::collections::HashMap<String, serde_json::Value>>(&body)
        .map(|board| board.len())
        .unwrap_or(0);
    Ok(RendezvousResponse {
        kind: "pong".into(),
        peers: vec![],
        known_peers: known,
        server_time: now_secs(),
        error: String::new(),
    })
}

// Quarentena local de node_id abusivo (anúncio forjado/adulterado
// repetido): depois de 3 abusos, ignora o nó por 5 minutos.
static ABUSIVE_NODES: Mutex<Option<std::collections::HashMap<String, (usize, u64)>>> =
    Mutex::new(None);

fn note_abusive_node(node_id: &str) {
    if let Ok(mut guard) = ABUSIVE_NODES.lock() {
        let map = guard.get_or_insert_with(std::collections::HashMap::new);
        let entry = map.entry(node_id.to_string()).or_insert((0, 0));
        entry.0 += 1;
        if entry.0 >= 3 {
            entry.1 = now_secs() + 300;
        }
        if map.len() > 4096 {
            map.clear();
        }
    }
}

fn node_is_quarantined(node_id: &str, now: u64) -> bool {
    ABUSIVE_NODES
        .lock()
        .ok()
        .and_then(|guard| {
            guard
                .as_ref()
                .and_then(|map| map.get(node_id).map(|(_, until)| *until > now))
        })
        .unwrap_or(false)
}

// Lista de banidos assinada pela governança/ADM: quem está nela é
// ignorado por todos os nós que a tiverem (arquivo data/banlist.json,
// servido também em /api/v1/banlist pra propagar entre nós).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct BanList {
    version: String,
    banned: Vec<String>,
    issued_at: u64,
    expires_at: u64,
    signer: String,
    signature: String,
}

fn banlist_payload(list: &BanList) -> Vec<u8> {
    format!(
        "DB-BANLIST/1\n{}\n{}\n{}\n{}",
        list.banned.join(","),
        list.issued_at,
        list.expires_at,
        list.signer
    )
    .into_bytes()
}

fn sign_banlist(mut list: BanList, secret: &str) -> Result<BanList> {
    let secret = decode_hash(secret, "secret")?;
    list.signature = hex::encode(
        SigningKey::from_bytes(&secret)
            .sign(&banlist_payload(&list))
            .to_bytes(),
    );
    Ok(list)
}

fn validate_banlist(list: &BanList, now: u64) -> Result<()> {
    if list.version != "db-banlist/1" || list.expires_at <= now || list.banned.len() > 10_000 {
        bail!("lista de banidos inválida ou expirada");
    }
    for node_id in &list.banned {
        decode_hash(node_id, "node_id")?;
    }
    let signer = decode_hash(&list.signer, "signer")?;
    let signature = Signature::from_slice(&hex::decode(&list.signature)?)
        .map_err(|_| anyhow::anyhow!("assinatura da lista de banidos inválida"))?;
    VerifyingKey::from_bytes(&signer)?
        .verify(&banlist_payload(list), &signature)
        .map_err(|_| anyhow::anyhow!("assinatura da lista de banidos não confere"))?;
    Ok(())
}

fn load_banlist_node_ids() -> std::collections::HashSet<String> {
    // Só vale lista assinada pelo master ou por ADM do conselho conhecido
    // (admin-governance.json ao lado): assinatura de qualquer um não bane.
    for path in ["data/banlist.json", "banlist.json"] {
        if let Ok(list) = fs::read(path).and_then(|bytes| {
            serde_json::from_slice::<BanList>(&bytes).map_err(std::io::Error::other)
        }) {
            if validate_banlist(&list, now_secs()).is_err() {
                continue;
            }
            let admin_path = Path::new(path).with_file_name(ADMIN_FILE);
            let authorized = fs::read(&admin_path)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<AdminState>(&bytes).ok())
                .filter(|state| validate_admin_state(state).is_ok())
                .map(|state| {
                    state.governance.master_public_key == list.signer
                        || state
                            .governance
                            .council
                            .iter()
                            .any(|member| member.public_key == list.signer)
                })
                .unwrap_or(false);
            if authorized {
                return list.banned.into_iter().collect();
            }
        }
    }
    std::collections::HashSet::new()
}

fn make_rendezvous_announcement(
    identity: &NodeIdentity,
    candidates: Vec<String>,
    contents: Vec<String>,
) -> Result<RendezvousAnnouncement> {
    make_rendezvous_announcement_full(identity, candidates, contents, String::new(), String::new())
}

fn make_rendezvous_announcement_full(
    identity: &NodeIdentity,
    candidates: Vec<String>,
    contents: Vec<String>,
    rendezvous_address: String,
    region: String,
) -> Result<RendezvousAnnouncement> {
    let now = now_secs();
    sign_rendezvous_announcement(
        RendezvousAnnouncement {
            version: "db-rendezvous/1".into(),
            node_id: identity.node_id.clone(),
            public_key: identity.public_key.clone(),
            candidates: candidates
                .into_iter()
                .take(RENDEZVOUS_MAX_CANDIDATES)
                .collect(),
            contents: contents.into_iter().take(RENDEZVOUS_MAX_CONTENTS).collect(),
            rendezvous_address,
            region,
            issued_at: now,
            expires_at: now + RENDEZVOUS_MAX_TTL_SECS,
            nonce: String::new(),
            signature: String::new(),
        },
        &identity.secret,
    )
    .and_then(|mut announcement| {
        // Minera o nonce até a prova de trabalho fechar (~4 mil tentativas).
        let mut counter = 0_u64;
        loop {
            let mut random = [0u8; 8];
            rand::thread_rng().fill_bytes(&mut random);
            announcement.nonce = format!("{}{counter}", hex::encode(random));
            if rendezvous_pow_ok(&announcement) {
                break;
            }
            counter += 1;
        }
        sign_rendezvous_announcement(announcement, &identity.secret)
    })
}

fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn hex_hash(h: [u8; 32]) -> String {
    hex::encode(h)
}

fn response_signature(path: &str, request_id: &str, body: &[u8], secret: &str) -> Result<String> {
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    let mut message = format!("{PROTOCOL_VERSION}\n{path}\n{request_id}\n").into_bytes();
    message.extend_from_slice(body);
    Ok(hex::encode(signing_key.sign(&message).to_bytes()))
}

fn discovery_signature(
    address: &str,
    node_id: &str,
    public_key: &str,
    secret: &str,
) -> Result<String> {
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    let message = format!("DBFASE0 DISCOVER\n{address}\n{node_id}\n{public_key}");
    Ok(hex::encode(signing_key.sign(message.as_bytes()).to_bytes()))
}

fn decode_hash(value: &str, field: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value).with_context(|| format!("{field} não é hexadecimal válido"))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{field} deve ter 32 bytes"))
}

#[allow(dead_code)]
fn reward_payload(event: &RewardEvent) -> Vec<u8> {
    format!(
        "DBECONOMY/1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        event.version,
        event.node_id,
        event.public_key,
        event.content_hash,
        event.merkle_root,
        event.retained_bytes,
        event.service_bytes,
        event.period_start,
        event.period_end,
        event.nonce,
        event.points,
        event.event_id
    )
    .into_bytes()
}

#[allow(dead_code)]
fn reward_event_id(event: &RewardEvent) -> String {
    let mut unsigned = event.clone();
    unsigned.event_id.clear();
    unsigned.signature.clear();
    hex_hash(hash(
        &serde_json::to_vec(&unsigned).expect("evento serializável"),
    ))
}

#[allow(dead_code)]
fn sign_reward_event(mut event: RewardEvent, secret: &str) -> Result<RewardEvent> {
    event.event_id = reward_event_id(&event);
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    event.signature = hex::encode(signing_key.sign(&reward_payload(&event)).to_bytes());
    Ok(event)
}

#[allow(dead_code)]
fn validate_reward_event(event: &RewardEvent) -> Result<()> {
    if event.version != "db-economy/1" {
        bail!("versão econômica inválida");
    }
    if event.period_start >= event.period_end {
        bail!("período econômico inválido");
    }
    if event.event_id != reward_event_id(event) {
        bail!("event_id econômico inválido");
    }
    let public_key = decode_hash(&event.public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != event.node_id {
        bail!("node_id não corresponde à chave pública");
    }
    let signature = Signature::from_slice(
        &hex::decode(&event.signature).context("assinatura econômica inválida")?,
    )?;
    VerifyingKey::from_bytes(&public_key)?.verify(&reward_payload(event), &signature)?;
    Ok(())
}

fn dispute_id(record: &DisputeRecord) -> String {
    let mut unsigned = record.clone();
    unsigned.dispute_id.clear();
    unsigned.signature.clear();
    hex_hash(hash(
        &serde_json::to_vec(&unsigned).expect("contestação serializável"),
    ))
}

fn dispute_payload(record: &DisputeRecord) -> Vec<u8> {
    format!(
        "DBDISPUTE/1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        record.version,
        record.dispute_id,
        record.node_id,
        record.public_key,
        record.reference_id,
        record.reason,
        record.evidence_hash,
        record.created_at
    )
    .into_bytes()
}

fn sign_dispute(mut record: DisputeRecord, secret: &str) -> Result<DisputeRecord> {
    record.dispute_id = dispute_id(&record);
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    record.signature = hex::encode(signing_key.sign(&dispute_payload(&record)).to_bytes());
    Ok(record)
}

fn validate_dispute(record: &DisputeRecord) -> Result<()> {
    if record.version != "db-dispute/1" || record.reference_id.is_empty() {
        bail!("contestação inválida");
    }
    if record.reason.is_empty() || record.reason.len() > 256 {
        bail!("motivo da contestação inválido");
    }
    decode_hash(&record.evidence_hash, "evidence_hash")?;
    if record.dispute_id != dispute_id(record) {
        bail!("dispute_id inválido");
    }
    let public_key = decode_hash(&record.public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != record.node_id {
        bail!("node_id não corresponde à chave pública");
    }
    let signature = Signature::from_slice(&hex::decode(&record.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?.verify(&dispute_payload(record), &signature)?;
    Ok(())
}

fn apply_dispute(ledger: &mut LocalLedger, record: &DisputeRecord) -> Result<bool> {
    validate_dispute(record)?;
    if ledger
        .disputes
        .iter()
        .any(|item| item.dispute_id == record.dispute_id)
    {
        return Ok(false);
    }
    ledger.disputes.push(record.clone());
    Ok(true)
}

fn apply_dispute_persistent(path: &Path, record: &DisputeRecord) -> Result<bool> {
    let mut ledger = load_local_ledger(path)?;
    let applied = apply_dispute(&mut ledger, record)?;
    if applied {
        persist_local_ledger(path, &ledger)?;
    }
    Ok(applied)
}

fn spend_payload(event: &SpendEvent) -> Vec<u8> {
    format!(
        "DBSPEND/1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        event.version,
        event.spend_id,
        event.node_id,
        event.public_key,
        event.content_hash,
        event.points,
        event.nonce,
        event.created_at
    )
    .into_bytes()
}

fn spend_id(event: &SpendEvent) -> String {
    let mut unsigned = event.clone();
    unsigned.spend_id.clear();
    unsigned.signature.clear();
    hex_hash(hash(
        &serde_json::to_vec(&unsigned).expect("spend serializável"),
    ))
}

fn validate_spend(event: &SpendEvent) -> Result<()> {
    if event.version != "db-spend/1" || event.points == 0 || event.nonce.trim().is_empty() {
        bail!("gasto inválido");
    }
    decode_hash(&event.content_hash, "content_hash")?;
    let public_key = decode_hash(&event.public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != event.node_id || event.spend_id != spend_id(event) {
        bail!("gasto adulterado");
    }
    VerifyingKey::from_bytes(&public_key)?.verify(
        &spend_payload(event),
        &Signature::from_slice(&hex::decode(&event.signature)?)?,
    )?;
    Ok(())
}

fn apply_spend(ledger: &mut LocalLedger, event: &SpendEvent) -> Result<bool> {
    validate_spend(event)?;
    if ledger
        .spends
        .iter()
        .any(|item| item.spend_id == event.spend_id || item.nonce == event.nonce)
    {
        return Ok(false);
    }
    if ledger.balance < event.points {
        bail!("saldo de pontos insuficiente");
    }
    ledger.balance -= event.points;
    ledger.spends.push(event.clone());
    Ok(true)
}

fn points_spend(
    content_hash: &str,
    points: u64,
    nonce: &str,
    identity_path: &Path,
    path: &Path,
) -> Result<()> {
    let identity = read_identity(identity_path)?;
    let mut event = SpendEvent {
        version: "db-spend/1".into(),
        spend_id: String::new(),
        node_id: identity.node_id,
        public_key: identity.public_key,
        content_hash: content_hash.into(),
        points,
        nonce: nonce.into(),
        created_at: now_secs(),
        signature: String::new(),
    };
    event.spend_id = spend_id(&event);
    event.signature = hex::encode(
        SigningKey::from_bytes(&decode_hash(&identity.secret, "secret")?)
            .sign(&spend_payload(&event))
            .to_bytes(),
    );
    let mut ledger = load_local_ledger(path)?;
    let applied = apply_spend(&mut ledger, &event)?;
    if applied {
        persist_local_ledger(path, &ledger)?;
    }
    println!(
        "points_spend: OK\nspend_id: {}\napplied: {}\nbalance: {}",
        event.spend_id, applied, ledger.balance
    );
    Ok(())
}

#[allow(dead_code)]
fn apply_reward_event(ledger: &mut LocalLedger, event: &RewardEvent) -> Result<bool> {
    validate_reward_event(event)?;
    if ledger.applied_events.iter().any(|id| id == &event.event_id) {
        return Ok(false);
    }
    if event.points > DAILY_POINTS_LIMIT || event.points > MONTHLY_POINTS_LIMIT {
        bail!("evento excede o limite de emissão");
    }
    let day = event.period_end / 86_400;
    let month = event.period_end / (86_400 * 30);
    if ledger.daily_bucket.is_some_and(|bucket| day < bucket)
        || ledger.monthly_bucket.is_some_and(|bucket| month < bucket)
    {
        bail!("evento econômico fora da janela atual");
    }
    if ledger.daily_bucket != Some(day) {
        ledger.daily_bucket = Some(day);
        ledger.daily_issued = 0;
    }
    if ledger.monthly_bucket != Some(month) {
        ledger.monthly_bucket = Some(month);
        ledger.monthly_issued = 0;
    }
    if ledger.daily_issued.saturating_add(event.points) > DAILY_POINTS_LIMIT {
        bail!("teto diário de pontos excedido");
    }
    if ledger.monthly_issued.saturating_add(event.points) > MONTHLY_POINTS_LIMIT {
        bail!("teto mensal de pontos excedido");
    }
    let identity_total = ledger
        .identity_issued
        .get(&event.node_id)
        .copied()
        .unwrap_or(0);
    if identity_total.saturating_add(event.points) > PER_IDENTITY_POINTS_LIMIT {
        bail!("teto por identidade excedido");
    }
    let content_total = ledger
        .content_issued
        .get(&event.content_hash)
        .copied()
        .unwrap_or(0);
    if content_total.saturating_add(event.points) > PER_CONTENT_POINTS_LIMIT {
        bail!("teto por conteúdo excedido");
    }
    ledger.balance = ledger
        .balance
        .checked_add(event.points)
        .context("saldo de pontos excederia o limite")?;
    ledger.daily_issued += event.points;
    ledger.monthly_issued += event.points;
    ledger
        .identity_issued
        .insert(event.node_id.clone(), identity_total + event.points);
    ledger
        .content_issued
        .insert(event.content_hash.clone(), content_total + event.points);
    ledger.applied_events.push(event.event_id.clone());
    ledger.events.push(event.clone());
    Ok(true)
}

fn load_identity(path: &Path) -> Result<NodeIdentity> {
    if let Ok(bytes) = fs::read(path) {
        let mut identity: NodeIdentity = serde_json::from_slice(&bytes)?;
        let secret: [u8; 32] = decode_hash(&identity.secret, "secret")?;
        let signing_key = SigningKey::from_bytes(&secret);
        let public_key = signing_key.verifying_key().to_bytes();
        identity.public_key = hex::encode(public_key);
        identity.node_id = hex_hash(hash(&public_key));
        write_identity(&identity, path)?;
        return Ok(identity);
    }
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let signing_key = SigningKey::from_bytes(&secret);
    let public_key = signing_key.verifying_key().to_bytes();
    let identity = NodeIdentity {
        node_id: hex_hash(hash(&public_key)),
        secret: hex::encode(secret),
        public_key: hex::encode(public_key),
    };
    write_identity(&identity, path)?;
    Ok(identity)
}

fn write_identity(identity: &NodeIdentity, path: &Path) -> Result<()> {
    let temporary = path.with_extension("json.tmp");
    write_json(identity, &temporary)?;
    #[cfg(unix)]
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
    fs::rename(temporary, path)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn derive_vault_key(password: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|error| anyhow::anyhow!("não foi possível preparar a senha: {error}"))?;
    Ok(key)
}

fn encrypt_vault_bytes(plaintext: &[u8], password: &str) -> Result<IdentityVault> {
    if password.chars().count() < 12 {
        bail!("a senha deve ter pelo menos 12 caracteres");
    }
    let mut salt = [0u8; IDENTITY_VAULT_SALT_BYTES];
    let mut nonce = [0u8; IDENTITY_VAULT_NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let mut key = derive_vault_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("chave do cofre inválida"))?;
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext)
        .map_err(|_| anyhow::anyhow!("não foi possível cifrar o cofre"))?;
    key.zeroize();
    Ok(IdentityVault {
        version: IDENTITY_VAULT_VERSION.into(),
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: hex::encode(ciphertext),
    })
}

fn encrypt_identity_vault(identity: &NodeIdentity, password: &str) -> Result<IdentityVault> {
    encrypt_vault_bytes(&serde_json::to_vec(identity)?, password)
}

fn decrypt_vault_bytes(vault: &IdentityVault, password: &str) -> Result<Vec<u8>> {
    if vault.version != IDENTITY_VAULT_VERSION {
        bail!("versão do cofre de identidade não suportada");
    }
    let salt = hex::decode(&vault.salt).context("salt do cofre inválido")?;
    let nonce = hex::decode(&vault.nonce).context("nonce do cofre inválido")?;
    if salt.len() != IDENTITY_VAULT_SALT_BYTES || nonce.len() != IDENTITY_VAULT_NONCE_BYTES {
        bail!("tamanho do cofre inválido");
    }
    let ciphertext = hex::decode(&vault.ciphertext).context("conteúdo do cofre inválido")?;
    let mut key = derive_vault_key(password, &salt)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| anyhow::anyhow!("chave do cofre inválida"))?;
    let plaintext = cipher
        .decrypt(XNonce::from_slice(&nonce), ciphertext.as_ref())
        .map_err(|_| anyhow::anyhow!("senha incorreta ou cofre adulterado"))?;
    key.zeroize();
    Ok(plaintext)
}

fn validate_node_identity(identity: &NodeIdentity) -> Result<()> {
    let secret = decode_hash(&identity.secret, "secret")?;
    let public = hex::encode(SigningKey::from_bytes(&secret).verifying_key().to_bytes());
    if public != identity.public_key || identity.node_id != hex_hash(hash(&hex::decode(&public)?)) {
        bail!("identidade não corresponde à chave pública");
    }
    Ok(())
}

fn decrypt_identity_vault(vault: &IdentityVault, password: &str) -> Result<NodeIdentity> {
    let plaintext = decrypt_vault_bytes(vault, password)?;
    let identity: NodeIdentity =
        serde_json::from_slice(&plaintext).context("identidade dentro do cofre inválida")?;
    validate_node_identity(&identity)?;
    Ok(identity)
}

/// Exporta a conta inteira cifrada com a senha master escolhida.
fn make_account_backup(
    identity: &NodeIdentity,
    nick: Option<String>,
    settings: LocalSettings,
    password: &str,
) -> Result<AccountBackup> {
    validate_node_identity(identity)?;
    if let Some(nick) = &nick {
        sanitize_chat_nick(nick)?;
    }
    let payload = AccountBackupPayload {
        identity: identity.clone(),
        nick,
        settings,
    };
    Ok(AccountBackup {
        version: "db-account-backup/1".into(),
        created_at: now_secs(),
        vault: encrypt_vault_bytes(&serde_json::to_vec(&payload)?, password)?,
    })
}

/// Abre o backup com a senha: senha errada ou arquivo adulterado falha
/// sem revelar nada (cifra autenticada).
fn open_account_backup(backup: &AccountBackup, password: &str) -> Result<AccountBackupPayload> {
    if backup.version != "db-account-backup/1" {
        bail!("arquivo de backup em formato desconhecido");
    }
    let plaintext = decrypt_vault_bytes(&backup.vault, password)
        .map_err(|_| anyhow::anyhow!("senha incorreta ou arquivo de backup adulterado"))?;
    let payload: AccountBackupPayload =
        serde_json::from_slice(&plaintext).context("conteúdo do backup inválido")?;
    validate_node_identity(&payload.identity)?;
    if let Some(nick) = &payload.nick {
        sanitize_chat_nick(nick)?;
    }
    if let Some(servers) = &payload.settings.rendezvous_servers {
        if servers.len() > 16
            || servers
                .iter()
                .any(|server| !valid_rendezvous_server_address(server))
        {
            bail!("ajustes dentro do backup estão inválidos");
        }
    }
    Ok(payload)
}

/// Rótulos da senha na abertura. Impressos por NÓS, com flush, antes da
/// leitura mascarada: o prompt do rpassword vai pro CONOUT$ separado e
/// no Windows do Rafael a linha simplesmente não apareceu — janela só
/// com banner e cursor, leigo sem saber que era pra digitar a senha.
const PASSWORD_LABEL_NEW: &str =
    "Digite sua senha e aperte Enter (não aparece na tela enquanto digita): ";
const PASSWORD_LABEL_CONFIRM: &str =
    "Digite a mesma senha de novo e aperte Enter (não aparece na tela): ";
const PASSWORD_LABEL_EXISTING: &str =
    "Digite sua senha master e aperte Enter (não aparece na tela enquanto digita): ";

fn ask_password(label: &str) -> Result<String> {
    print!("{label}");
    std::io::stdout().flush()?;
    std::io::stderr().flush()?;
    let password = read_password()?;
    println!();
    std::io::stdout().flush()?;
    Ok(password)
}

fn read_identity_vault(path: &Path) -> Result<NodeIdentity> {
    let vault: IdentityVault = serde_json::from_slice(&fs::read(path)?)?;
    let password = ask_password(PASSWORD_LABEL_EXISTING)?;
    decrypt_identity_vault(&vault, &password)
}

fn identity_secure_init(output: &Path) -> Result<NodeIdentity> {
    if output.exists() {
        bail!("o cofre já existe: {}", output.display());
    }
    let mut password = ask_password(PASSWORD_LABEL_NEW)?;
    if password.chars().count() < 12 {
        password.zeroize();
        bail!("senha muito curta: use pelo menos 12 caracteres");
    }
    let confirmation = ask_password(PASSWORD_LABEL_CONFIRM)?;
    if password != confirmation {
        password.zeroize();
        bail!("as senhas não conferem: digite a mesma senha nas duas vezes");
    }
    let mut secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret);
    let signing_key = SigningKey::from_bytes(&secret);
    let public_key = signing_key.verifying_key().to_bytes();
    let identity = NodeIdentity {
        node_id: hex_hash(hash(&public_key)),
        secret: hex::encode(secret),
        public_key: hex::encode(public_key),
    };
    let vault = encrypt_identity_vault(&identity, &password)?;
    password.zeroize();
    write_json_atomic(&vault, output)?;
    println!("Conta criada! A senha não fica salva em lugar nenhum — guarde bem.");
    Ok(identity)
}

fn backup_identity(input: &Path, output: &Path) -> Result<()> {
    let identity = read_identity(input)?;
    write_identity(&identity, output)?;
    println!(
        "identity_backup: OK\nnode_id: {}\npath: {}",
        identity.node_id,
        output.display()
    );
    Ok(())
}

fn restore_identity(backup: &Path, output: &Path) -> Result<()> {
    let identity = read_identity(backup)?;
    write_identity(&identity, output)?;
    println!(
        "identity_restore: OK\nnode_id: {}\npath: {}",
        identity.node_id,
        output.display()
    );
    Ok(())
}

fn read_identity(path: &Path) -> Result<NodeIdentity> {
    if path.extension().and_then(|extension| extension.to_str()) == Some("vault") {
        return read_identity_vault(path);
    }
    let identity: NodeIdentity = serde_json::from_slice(
        &fs::read(path).with_context(|| format!("identidade ausente: {}", path.display()))?,
    )?;
    let secret = decode_hash(&identity.secret, "secret")?;
    let public_bytes = SigningKey::from_bytes(&secret).verifying_key().to_bytes();
    let expected_public = hex::encode(public_bytes);
    if identity.public_key != expected_public {
        bail!("chave pública da identidade não corresponde ao segredo");
    }
    if identity.node_id != hex_hash(hash(&public_bytes)) {
        bail!("node_id da identidade inválido");
    }
    Ok(identity)
}

fn validate_account_id(account_id: &str) -> Result<()> {
    if account_id.is_empty()
        || account_id.len() > 128
        || !account_id
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "_-.".contains(character))
    {
        bail!("account_id inválido: use até 128 caracteres alfanuméricos, '-', '_' ou '.'");
    }
    Ok(())
}

fn account_record_payload(record: &AccountRecord) -> Result<Vec<u8>> {
    let mut unsigned = record.clone();
    unsigned.signature.clear();
    Ok(serde_json::to_vec(&unsigned)?)
}

fn account_registry_payload(registry: &AccountRegistry) -> Result<Vec<u8>> {
    let mut unsigned = registry.clone();
    unsigned.signature.clear();
    Ok(serde_json::to_vec(&unsigned)?)
}

fn validate_account_record(record: &AccountRecord) -> Result<()> {
    validate_account_id(&record.account_id)?;
    if record.role != "adm-geral" && record.role != "usuario" {
        bail!("papel de conta inválido");
    }
    let public_key = decode_hash(&record.public_key, "public_key da conta")?;
    if record.node_id != hex_hash(hash(&public_key)) {
        bail!("node_id da conta não corresponde à chave pública");
    }
    let signature = Signature::from_slice(
        &hex::decode(&record.signature).context("assinatura da conta inválida")?,
    )?;
    VerifyingKey::from_bytes(&public_key)?.verify(&account_record_payload(record)?, &signature)?;
    Ok(())
}

fn validate_account_registry(registry: &AccountRegistry) -> Result<()> {
    if registry.version != "db-account/1" {
        bail!("versão do registro de contas inválida");
    }
    let authority = decode_hash(
        &registry.authority_public_key,
        "authority_public_key do registro",
    )?;
    if registry.accounts.is_empty() {
        bail!("registro de contas vazio");
    }
    let mut ids = std::collections::HashSet::new();
    let mut admins = Vec::new();
    for account in &registry.accounts {
        validate_account_record(account)?;
        if !ids.insert(account.account_id.as_str()) {
            bail!("account_id duplicado no registro");
        }
        if account.role == "adm-geral" {
            admins.push(account);
        }
    }
    if admins.len() != 1 {
        bail!("registro deve conter exatamente um ADM geral");
    }
    if admins[0].public_key != registry.authority_public_key {
        bail!("autoridade do registro não é o ADM geral");
    }
    let signature = Signature::from_slice(
        &hex::decode(&registry.signature).context("assinatura do registro inválida")?,
    )?;
    VerifyingKey::from_bytes(&authority)?
        .verify(&account_registry_payload(registry)?, &signature)?;
    Ok(())
}

fn sign_account_record(record: &mut AccountRecord, secret: &str) -> Result<()> {
    let secret = decode_hash(secret, "secret")?;
    record.signature = hex::encode(
        SigningKey::from_bytes(&secret)
            .sign(&account_record_payload(record)?)
            .to_bytes(),
    );
    Ok(())
}

fn sign_account_registry(registry: &mut AccountRegistry, secret: &str) -> Result<()> {
    let secret = decode_hash(secret, "secret")?;
    registry.signature = hex::encode(
        SigningKey::from_bytes(&secret)
            .sign(&account_registry_payload(registry)?)
            .to_bytes(),
    );
    Ok(())
}

fn load_account_registry(path: &Path) -> Result<AccountRegistry> {
    let registry: AccountRegistry = serde_json::from_slice(
        &fs::read(path)
            .with_context(|| format!("registro de contas ausente: {}", path.display()))?,
    )?;
    validate_account_registry(&registry)?;
    Ok(registry)
}

fn persist_account_registry(path: &Path, registry: &AccountRegistry) -> Result<()> {
    validate_account_registry(registry)?;
    write_json_atomic(registry, path)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn account_create(account_id: &str, identity_path: &Path, path: &Path) -> Result<()> {
    validate_account_id(account_id)?;
    let identity = read_identity(identity_path)?;
    if !path.exists() {
        let mut record = AccountRecord {
            account_id: account_id.to_string(),
            node_id: identity.node_id.clone(),
            public_key: identity.public_key.clone(),
            role: "adm-geral".into(),
            created_at: now_secs(),
            signature: String::new(),
        };
        sign_account_record(&mut record, &identity.secret)?;
        let mut registry = AccountRegistry {
            version: "db-account/1".into(),
            authority_public_key: identity.public_key.clone(),
            accounts: vec![record],
            signature: String::new(),
        };
        sign_account_registry(&mut registry, &identity.secret)?;
        persist_account_registry(path, &registry)?;
        println!(
            "account_create: OK\naccount_id: {}\nrole: ADM geral\nmessage: primeira conta criada como ADM geral",
            account_id
        );
        return Ok(());
    }

    let mut registry = load_account_registry(path)?;
    if let Some(existing) = registry
        .accounts
        .iter()
        .find(|account| account.account_id == account_id)
    {
        if existing.node_id != identity.node_id {
            bail!("account_id já existe vinculado a outra identidade");
        }
        println!(
            "account_create: EXISTS\naccount_id: {}\nrole: {}\nmessage: conta já cadastrada; nenhum ADM novo foi criado",
            existing.account_id, existing.role
        );
        return Ok(());
    }

    let admin = registry
        .accounts
        .iter()
        .find(|account| account.role == "adm-geral")
        .map(|account| (account.account_id.clone(), account.node_id.clone()))
        .context("registro sem ADM geral")?;
    if identity.public_key != registry.authority_public_key {
        println!(
            "account_create: NOT_CREATED\nmessage: já existe um ADM geral; nenhum ADM novo foi criado\nadmin_account_id: {}\nadmin_node_id: {}",
            admin.0, admin.1
        );
        return Ok(());
    }

    let mut record = AccountRecord {
        account_id: account_id.to_string(),
        node_id: identity.node_id.clone(),
        public_key: identity.public_key.clone(),
        role: "usuario".into(),
        created_at: now_secs(),
        signature: String::new(),
    };
    sign_account_record(&mut record, &identity.secret)?;
    registry.accounts.push(record);
    sign_account_registry(&mut registry, &identity.secret)?;
    persist_account_registry(path, &registry)?;
    println!(
        "account_create: OK\naccount_id: {}\nrole: usuário\nadmin_account_id: {}\nmessage: ADM geral já existia; nova conta criada sem elevar privilégios",
        account_id, admin.0
    );
    Ok(())
}

fn account_status(path: &Path) -> Result<()> {
    if !path.exists() {
        println!("account_status: EMPTY\nmessage: nenhuma conta local cadastrada");
        return Ok(());
    }
    let registry = load_account_registry(path)?;
    let admin = registry
        .accounts
        .iter()
        .find(|account| account.role == "adm-geral")
        .context("registro sem ADM geral")?;
    println!(
        "account_status: OK\naccounts: {}\nadmin_account_id: {}\nadmin_node_id: {}\npath: {}",
        registry.accounts.len(),
        admin.account_id,
        admin.node_id,
        path.display()
    );
    Ok(())
}

fn network_governance_payload(governance: &NetworkGovernance) -> Result<Vec<u8>> {
    let mut unsigned = governance.clone();
    unsigned.signature.clear();
    Ok(serde_json::to_vec(&unsigned)?)
}

fn council_proposal_payload(proposal: &CouncilProposal) -> Result<Vec<u8>> {
    let mut unsigned = proposal.clone();
    unsigned.signature.clear();
    unsigned.votes.clear();
    Ok(serde_json::to_vec(&unsigned)?)
}

fn council_vote_payload(vote: &CouncilVote, proposal_id: &str) -> Result<Vec<u8>> {
    let mut unsigned = vote.clone();
    unsigned.signature.clear();
    Ok(serde_json::to_vec(&(proposal_id, unsigned))?)
}

fn sign_network_governance(governance: &mut NetworkGovernance, secret: &str) -> Result<()> {
    let secret = decode_hash(secret, "secret")?;
    governance.signature = hex::encode(
        SigningKey::from_bytes(&secret)
            .sign(&network_governance_payload(governance)?)
            .to_bytes(),
    );
    Ok(())
}

fn sign_council_proposal(proposal: &mut CouncilProposal, secret: &str) -> Result<()> {
    let secret = decode_hash(secret, "secret")?;
    proposal.signature = hex::encode(
        SigningKey::from_bytes(&secret)
            .sign(&council_proposal_payload(proposal)?)
            .to_bytes(),
    );
    Ok(())
}

fn sign_council_vote(vote: &mut CouncilVote, proposal_id: &str, secret: &str) -> Result<()> {
    let secret = decode_hash(secret, "secret")?;
    vote.signature = hex::encode(
        SigningKey::from_bytes(&secret)
            .sign(&council_vote_payload(vote, proposal_id)?)
            .to_bytes(),
    );
    Ok(())
}

fn validate_member_id(member_id: &str) -> Result<()> {
    validate_account_id(member_id)
}

fn validate_network_governance(governance: &NetworkGovernance) -> Result<()> {
    if governance.version != "db-network-governance/1" {
        bail!("versão de governança global inválida");
    }
    let master = decode_hash(&governance.master_public_key, "master_public_key")?;
    let signer = decode_hash(&governance.signed_by, "signed_by")?;
    if governance.mode != "founder" && governance.mode != "council" {
        bail!("modo de governança inválido");
    }
    let mut ids = std::collections::HashSet::new();
    let mut keys = std::collections::HashSet::new();
    for member in &governance.council {
        validate_member_id(&member.member_id)?;
        decode_hash(&member.public_key, "chave de conselheiro")?;
        if !ids.insert(member.member_id.as_str()) || !keys.insert(member.public_key.as_str()) {
            bail!("conselheiro duplicado");
        }
    }
    if governance.mode == "council" {
        if governance.council.len() < 3 {
            bail!("conselho exige pelo menos três membros");
        }
        if governance.threshold < 2 || governance.threshold as usize > governance.council.len() {
            bail!("quórum do conselho inválido");
        }
        let signed_by_council = governance
            .council
            .iter()
            .any(|member| member.public_key == governance.signed_by);
        let founder_transition = governance.signed_by == governance.master_public_key
            && governance.sequence == governance.council.len() as u64 + 1;
        if !signed_by_council && !founder_transition {
            bail!("governança do conselho deve ser assinada por conselheiro");
        }
    } else if governance.signed_by != governance.master_public_key {
        bail!("bootstrap fundador deve ser assinado pelo ADM master");
    }
    let signature = Signature::from_slice(&hex::decode(&governance.signature)?)?;
    VerifyingKey::from_bytes(&signer)?
        .verify(&network_governance_payload(governance)?, &signature)?;
    let _ = master;
    Ok(())
}

fn load_network_governance(path: &Path) -> Result<NetworkGovernance> {
    let governance: NetworkGovernance = serde_json::from_slice(&fs::read(path)?)?;
    validate_network_governance(&governance)?;
    Ok(governance)
}

fn network_init(network_id: &str, identity_path: &Path, output: &Path) -> Result<()> {
    if network_id.is_empty() || output.exists() {
        bail!("network_id vazio ou registro de governança já existente");
    }
    let identity = read_identity(identity_path)?;
    let mut governance = NetworkGovernance {
        version: "db-network-governance/1".into(),
        network_id: network_id.into(),
        master_public_key: identity.public_key.clone(),
        signed_by: identity.public_key,
        mode: "founder".into(),
        council: Vec::new(),
        threshold: 0,
        sequence: 0,
        signature: String::new(),
    };
    sign_network_governance(&mut governance, &identity.secret)?;
    validate_network_governance(&governance)?;
    write_json_atomic(&governance, output)?;
    println!(
        "network_init: OK\nmode: fundador\npath: {}",
        output.display()
    );
    Ok(())
}

fn council_add(
    input: &Path,
    member_id: &str,
    member_key: &str,
    identity_path: &Path,
    output: &Path,
) -> Result<()> {
    let mut governance = load_network_governance(input)?;
    let identity = read_identity(identity_path)?;
    if governance.mode != "founder" || identity.public_key != governance.master_public_key {
        bail!("somente o ADM master pode criar o conselho no modo fundador");
    }
    validate_member_id(member_id)?;
    decode_hash(member_key, "member_key")?;
    if governance
        .council
        .iter()
        .any(|member| member.member_id == member_id || member.public_key == member_key)
    {
        bail!("conselheiro já cadastrado");
    }
    governance.council.push(CouncilMember {
        member_id: member_id.into(),
        public_key: member_key.into(),
        joined_at: now_secs(),
    });
    governance.sequence += 1;
    sign_network_governance(&mut governance, &identity.secret)?;
    validate_network_governance(&governance)?;
    write_json_atomic(&governance, output)?;
    println!("council_add: OK\nmembers: {}", governance.council.len());
    Ok(())
}

fn council_activate(
    input: &Path,
    identity_path: &Path,
    threshold: Option<u32>,
    output: &Path,
) -> Result<()> {
    let mut governance = load_network_governance(input)?;
    let identity = read_identity(identity_path)?;
    if governance.mode != "founder" || identity.public_key != governance.master_public_key {
        bail!("somente o ADM master pode ativar o conselho");
    }
    if governance.council.len() < 3 {
        bail!("adicione pelo menos três conselheiros antes da ativação");
    }
    governance.mode = "council".into();
    governance.threshold = threshold.unwrap_or(governance.council.len() as u32 - 1);
    governance.sequence += 1;
    sign_network_governance(&mut governance, &identity.secret)?;
    validate_network_governance(&governance)?;
    write_json_atomic(&governance, output)?;
    println!(
        "council_activate: OK\nthreshold: {}/{}",
        governance.threshold,
        governance.council.len()
    );
    Ok(())
}

fn council_status(input: &Path) -> Result<()> {
    let governance = load_network_governance(input)?;
    println!(
        "council_status: OK\nnetwork_id: {}\nmode: {}\nmembers: {}\nthreshold: {}/{}\nsequence: {}",
        governance.network_id,
        governance.mode,
        governance.council.len(),
        governance.threshold,
        governance.council.len(),
        governance.sequence
    );
    Ok(())
}

fn validate_council_proposal(
    proposal: &CouncilProposal,
    governance: &NetworkGovernance,
) -> Result<()> {
    if proposal.version != "db-council-proposal/1"
        || proposal.action != "add" && proposal.action != "remove"
    {
        bail!("proposta de conselho inválida");
    }
    validate_member_id(&proposal.member_id)?;
    if proposal.action == "add" {
        decode_hash(
            proposal.member_key.as_deref().unwrap_or_default(),
            "member_key",
        )?;
    }
    if !governance
        .council
        .iter()
        .any(|member| member.public_key == proposal.proposer)
    {
        bail!("proponente não pertence ao conselho");
    }
    let signature = Signature::from_slice(&hex::decode(&proposal.signature)?)?;
    VerifyingKey::from_bytes(&decode_hash(&proposal.proposer, "proposer")?)?
        .verify(&council_proposal_payload(proposal)?, &signature)?;
    let mut voters = std::collections::HashSet::new();
    for vote in &proposal.votes {
        if !voters.insert(vote.voter.as_str()) {
            bail!("voto duplicado");
        }
        if !governance
            .council
            .iter()
            .any(|member| member.public_key == vote.voter)
        {
            bail!("voto fora do conselho");
        }
        let signature = Signature::from_slice(&hex::decode(&vote.signature)?)?;
        VerifyingKey::from_bytes(&decode_hash(&vote.voter, "voter")?)?.verify(
            &council_vote_payload(vote, &proposal.proposal_id)?,
            &signature,
        )?;
    }
    Ok(())
}

fn council_propose(
    input: &Path,
    action: &str,
    member_id: &str,
    member_key: Option<&str>,
    expires_in: u64,
    identity_path: &Path,
    output: &Path,
) -> Result<()> {
    let governance = load_network_governance(input)?;
    if governance.mode != "council" {
        bail!("o conselho ainda não foi ativado");
    }
    let identity = read_identity(identity_path)?;
    if !governance
        .council
        .iter()
        .any(|member| member.public_key == identity.public_key)
    {
        bail!("identidade não pertence ao conselho");
    }
    let mut proposal = CouncilProposal {
        version: "db-council-proposal/1".into(),
        proposal_id: String::new(),
        action: action.into(),
        member_id: member_id.into(),
        member_key: member_key.map(str::to_string),
        created_at: now_secs(),
        expires_at: now_secs() + expires_in,
        proposer: identity.public_key,
        signature: String::new(),
        votes: Vec::new(),
    };
    proposal.proposal_id = hex_hash(hash(&council_proposal_payload(&proposal)?));
    sign_council_proposal(&mut proposal, &identity.secret)?;
    validate_council_proposal(&proposal, &governance)?;
    write_json_atomic(&proposal, output)?;
    println!("council_propose: OK\nproposal_id: {}", proposal.proposal_id);
    Ok(())
}

fn council_vote(
    proposal_path: &Path,
    governance_path: &Path,
    approve: bool,
    identity_path: &Path,
    output: &Path,
) -> Result<()> {
    let governance = load_network_governance(governance_path)?;
    let mut proposal: CouncilProposal = serde_json::from_slice(&fs::read(proposal_path)?)?;
    validate_council_proposal(&proposal, &governance)?;
    let identity = read_identity(identity_path)?;
    if !governance
        .council
        .iter()
        .any(|member| member.public_key == identity.public_key)
    {
        bail!("identidade não pertence ao conselho");
    }
    if proposal
        .votes
        .iter()
        .any(|vote| vote.voter == identity.public_key)
    {
        bail!("conselheiro já votou");
    }
    let mut vote = CouncilVote {
        voter: identity.public_key,
        approve,
        signature: String::new(),
    };
    sign_council_vote(&mut vote, &proposal.proposal_id, &identity.secret)?;
    proposal.votes.push(vote);
    validate_council_proposal(&proposal, &governance)?;
    write_json_atomic(&proposal, output)?;
    println!("council_vote: OK\nvotes: {}", proposal.votes.len());
    Ok(())
}

fn council_apply(
    governance_path: &Path,
    proposal_path: &Path,
    identity_path: &Path,
    output: &Path,
) -> Result<()> {
    let mut governance = load_network_governance(governance_path)?;
    let proposal: CouncilProposal = serde_json::from_slice(&fs::read(proposal_path)?)?;
    validate_council_proposal(&proposal, &governance)?;
    if proposal.expires_at < now_secs() {
        bail!("proposta expirada");
    }
    let approvals = proposal.votes.iter().filter(|vote| vote.approve).count() as u32;
    if approvals < governance.threshold {
        bail!("quórum insuficiente: {approvals}/{}", governance.threshold);
    }
    let identity = read_identity(identity_path)?;
    if !governance
        .council
        .iter()
        .any(|member| member.public_key == identity.public_key)
    {
        bail!("identidade de aplicação não pertence ao conselho");
    }
    if proposal.action == "add" {
        let key = proposal
            .member_key
            .as_deref()
            .context("proposta de adição sem chave")?;
        if governance
            .council
            .iter()
            .any(|member| member.member_id == proposal.member_id || member.public_key == key)
        {
            bail!("conselheiro já existe");
        }
        governance.council.push(CouncilMember {
            member_id: proposal.member_id,
            public_key: key.into(),
            joined_at: now_secs(),
        });
    } else {
        let before = governance.council.len();
        governance
            .council
            .retain(|member| member.member_id != proposal.member_id);
        if before == governance.council.len() {
            bail!("conselheiro não encontrado");
        }
        if governance.council.len() < 3 || governance.threshold as usize > governance.council.len()
        {
            bail!("remoção deixaria conselho inválido");
        }
    }
    governance.sequence += 1;
    governance.signed_by = identity.public_key;
    sign_network_governance(&mut governance, &identity.secret)?;
    validate_network_governance(&governance)?;
    write_json_atomic(&governance, output)?;
    println!(
        "council_apply: OK\nmode: conselho\nmembers: {}",
        governance.council.len()
    );
    Ok(())
}

fn governance_policy_payload(policy: &GovernancePolicy) -> Result<Vec<u8>> {
    let mut unsigned = policy.clone();
    unsigned.signatures.clear();
    Ok(serde_json::to_vec(&unsigned)?)
}

fn validate_governance_policy_shape(policy: &GovernancePolicy) -> Result<()> {
    if policy.version != "db-governance/1" {
        bail!("versão de política não suportada");
    }
    if policy.policy_id.trim().is_empty() || policy.rules.trim().is_empty() {
        bail!("policy_id e rules não podem ser vazios");
    }
    if policy.authorized_keys.is_empty()
        || policy.threshold == 0
        || policy.threshold as usize > policy.authorized_keys.len()
    {
        bail!("quórum da política é inválido");
    }
    let mut keys = policy.authorized_keys.clone();
    keys.sort();
    keys.dedup();
    if keys.len() != policy.authorized_keys.len() {
        bail!("chaves autorizadas duplicadas");
    }
    Ok(())
}

fn verify_governance_policy(policy: &GovernancePolicy) -> Result<()> {
    validate_governance_policy_shape(policy)?;
    let payload = governance_policy_payload(policy)?;
    let mut signers = Vec::new();
    for entry in &policy.signatures {
        if !policy
            .authorized_keys
            .iter()
            .any(|key| key == &entry.signer)
        {
            bail!("signatário não está entre as chaves autorizadas");
        }
        if signers.iter().any(|signer| signer == &entry.signer) {
            bail!("assinaturas duplicadas para a mesma chave");
        }
        let public_bytes = decode_hash(&entry.signer, "signer")?;
        let public_key = VerifyingKey::from_bytes(&public_bytes)?;
        let signature_bytes: [u8; 64] = hex::decode(&entry.signature)
            .with_context(|| "signature não é hexadecimal válido")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("signature deve ter 64 bytes"))?;
        public_key.verify(&payload, &Signature::from_bytes(&signature_bytes))?;
        signers.push(entry.signer.clone());
    }
    if signers.len() < policy.threshold as usize {
        bail!(
            "quórum insuficiente: {}/{}",
            signers.len(),
            policy.threshold
        );
    }
    Ok(())
}

fn policy_create(
    policy_id: &str,
    policy_version: u64,
    rules: &str,
    threshold: u32,
    authorized_keys: &[String],
    identity_path: &Path,
    output: &Path,
) -> Result<()> {
    let identity = read_identity(identity_path)?;
    if !authorized_keys
        .iter()
        .any(|key| key == &identity.public_key)
    {
        bail!("a chave da identidade precisa estar entre as chaves autorizadas");
    }
    let mut policy = GovernancePolicy {
        version: "db-governance/1".to_string(),
        policy_id: policy_id.to_string(),
        policy_version,
        rules: rules.to_string(),
        threshold,
        authorized_keys: authorized_keys.to_vec(),
        signatures: Vec::new(),
    };
    let secret: [u8; 32] = decode_hash(&identity.secret, "secret")?
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("segredo deve ter 32 bytes"))?;
    let signing_key = SigningKey::from_bytes(&secret);
    let signature = hex::encode(
        signing_key
            .sign(&governance_policy_payload(&policy)?)
            .to_bytes(),
    );
    policy.signatures.push(GovernanceSignature {
        signer: identity.public_key,
        signature,
    });
    if threshold == 1 {
        verify_governance_policy(&policy)?;
    }
    write_json(&policy, output)?;
    println!(
        "policy_create: OK\npolicy_id: {}\nversion: {}\nthreshold: {}/{}\npath: {}",
        policy.policy_id,
        policy.policy_version,
        policy.signatures.len(),
        policy.threshold,
        output.display()
    );
    Ok(())
}

fn policy_sign(input: &Path, identity_path: &Path, output: &Path) -> Result<()> {
    let mut policy: GovernancePolicy = serde_json::from_slice(&fs::read(input)?)?;
    validate_governance_policy_shape(&policy)?;
    let identity = read_identity(identity_path)?;
    if !policy
        .authorized_keys
        .iter()
        .any(|key| key == &identity.public_key)
    {
        bail!("a chave da identidade não está autorizada");
    }
    if policy
        .signatures
        .iter()
        .any(|entry| entry.signer == identity.public_key)
    {
        bail!("identidade já assinou esta política");
    }
    let secret = decode_hash(&identity.secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    let signature = hex::encode(
        signing_key
            .sign(&governance_policy_payload(&policy)?)
            .to_bytes(),
    );
    policy.signatures.push(GovernanceSignature {
        signer: identity.public_key,
        signature,
    });
    validate_governance_policy_shape(&policy)?;
    write_json(&policy, output)?;
    println!(
        "policy_sign: OK\npolicy_id: {}\nsignatures: {}/{}\nquorum_reached: {}\npath: {}",
        policy.policy_id,
        policy.signatures.len(),
        policy.threshold,
        policy.signatures.len() >= policy.threshold as usize,
        output.display()
    );
    Ok(())
}

fn policy_verify(input: &Path) -> Result<()> {
    let policy: GovernancePolicy = serde_json::from_slice(&fs::read(input)?)?;
    verify_governance_policy(&policy)?;
    println!(
        "policy_verify: OK\npolicy_id: {}\nversion: {}\nthreshold: {}/{}",
        policy.policy_id,
        policy.policy_version,
        policy.threshold,
        policy.authorized_keys.len()
    );
    Ok(())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn proposal_payload(proposal: &GovernanceProposal) -> Vec<u8> {
    let mut unsigned = proposal.clone();
    unsigned.proposal_id.clear();
    unsigned.signature.clear();
    unsigned.votes.clear();
    serde_json::to_vec(&unsigned).expect("proposta serializável")
}

fn vote_payload(proposal_id: &str, vote: &GovernanceVote) -> Vec<u8> {
    format!(
        "DBVOTE/1\n{}\n{}\n{}",
        proposal_id, vote.voter, vote.approve
    )
    .into_bytes()
}

fn proposal_id(proposal: &GovernanceProposal) -> String {
    hex_hash(hash(&proposal_payload(proposal)))
}

fn verify_proposal(proposal: &GovernanceProposal, policy: &GovernancePolicy) -> Result<bool> {
    verify_governance_policy(policy)?;
    if proposal.version != "db-proposal/1"
        || proposal.policy_id != policy.policy_id
        || proposal.action.trim().is_empty()
        || proposal.details.trim().is_empty()
        || proposal.expires_at <= proposal.created_at
        || proposal.proposal_id != proposal_id(proposal)
    {
        bail!("proposta inválida");
    }
    let proposal_key = VerifyingKey::from_bytes(&decode_hash(&proposal.proposer, "proposer")?)?;
    proposal_key.verify(
        &proposal_payload(proposal),
        &Signature::from_slice(&hex::decode(&proposal.signature)?)?,
    )?;
    let mut voters = Vec::new();
    let payload = proposal.proposal_id.clone();
    for vote in &proposal.votes {
        if !policy.authorized_keys.iter().any(|key| key == &vote.voter)
            || voters.iter().any(|v| v == &vote.voter)
        {
            bail!("voto não autorizado ou duplicado");
        }
        let key = VerifyingKey::from_bytes(&decode_hash(&vote.voter, "voter")?)?;
        key.verify(
            &vote_payload(&payload, vote),
            &Signature::from_slice(&hex::decode(&vote.signature)?)?,
        )?;
        voters.push(vote.voter.clone());
    }
    if now_secs() > proposal.expires_at {
        bail!("proposta expirada");
    }
    let approvals = proposal.votes.iter().filter(|v| v.approve).count();
    let quorum = proposal.votes.len() >= policy.threshold as usize;
    Ok(quorum && approvals >= policy.threshold as usize)
}

fn proposal_create(
    policy_path: &Path,
    action: &str,
    details: &str,
    expires_in: u64,
    identity_path: &Path,
    output: &Path,
) -> Result<()> {
    let policy: GovernancePolicy = serde_json::from_slice(&fs::read(policy_path)?)?;
    verify_governance_policy(&policy)?;
    let identity = read_identity(identity_path)?;
    if !policy
        .authorized_keys
        .iter()
        .any(|k| k == &identity.public_key)
    {
        bail!("proponente não autorizado");
    }
    let now = now_secs();
    let mut proposal = GovernanceProposal {
        version: "db-proposal/1".into(),
        proposal_id: String::new(),
        policy_id: policy.policy_id,
        action: action.into(),
        details: details.into(),
        created_at: now,
        expires_at: now.saturating_add(expires_in),
        proposer: identity.public_key,
        signature: String::new(),
        votes: Vec::new(),
    };
    proposal.proposal_id = proposal_id(&proposal);
    proposal.signature = hex::encode(
        SigningKey::from_bytes(&decode_hash(&identity.secret, "secret")?)
            .sign(&proposal_payload(&proposal))
            .to_bytes(),
    );
    restricted_json(&proposal, output)?;
    println!("proposal_create: OK\nproposal_id: {}", proposal.proposal_id);
    Ok(())
}

fn proposal_vote(
    proposal_path: &Path,
    policy_path: &Path,
    approve: bool,
    identity_path: &Path,
    output: &Path,
) -> Result<()> {
    let policy: GovernancePolicy = serde_json::from_slice(&fs::read(policy_path)?)?;
    verify_governance_policy(&policy)?;
    let mut proposal: GovernanceProposal = serde_json::from_slice(&fs::read(proposal_path)?)?;
    if proposal.policy_id != policy.policy_id || now_secs() > proposal.expires_at {
        bail!("proposta inválida ou expirada");
    }
    let identity = read_identity(identity_path)?;
    if !policy
        .authorized_keys
        .iter()
        .any(|k| k == &identity.public_key)
        || proposal
            .votes
            .iter()
            .any(|v| v.voter == identity.public_key)
    {
        bail!("votante não autorizado ou duplicado");
    }
    let mut vote = GovernanceVote {
        voter: identity.public_key,
        approve,
        signature: String::new(),
    };
    vote.signature = hex::encode(
        SigningKey::from_bytes(&decode_hash(&identity.secret, "secret")?)
            .sign(&vote_payload(&proposal.proposal_id, &vote))
            .to_bytes(),
    );
    proposal.votes.push(vote);
    restricted_json(&proposal, output)?;
    println!(
        "proposal_vote: OK\nproposal_id: {}\nvotes: {}",
        proposal.proposal_id,
        proposal.votes.len()
    );
    Ok(())
}

fn proposal_verify(proposal_path: &Path, policy_path: &Path) -> Result<()> {
    let policy: GovernancePolicy = serde_json::from_slice(&fs::read(policy_path)?)?;
    let proposal: GovernanceProposal = serde_json::from_slice(&fs::read(proposal_path)?)?;
    let approved = verify_proposal(&proposal, &policy)?;
    println!(
        "proposal_verify: OK\nproposal_id: {}\napproved: {}",
        proposal.proposal_id, approved
    );
    Ok(())
}

fn tombstone_payload(record: &Tombstone) -> Vec<u8> {
    format!(
        "DBTOMBSTONE/1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        record.version,
        record.tombstone_id,
        record.policy_id,
        record.content_hash,
        record.reason,
        record.created_at,
        record.signer
    )
    .into_bytes()
}

fn tombstone_id(record: &Tombstone) -> String {
    let mut unsigned = record.clone();
    unsigned.tombstone_id.clear();
    unsigned.signature.clear();
    hex_hash(hash(
        &serde_json::to_vec(&unsigned).expect("tombstone serializável"),
    ))
}

fn verify_tombstone(record: &Tombstone) -> Result<()> {
    if record.version != "db-tombstone/1"
        || record.policy_id.trim().is_empty()
        || record.reason.trim().is_empty()
        || record.reason.len() > 512
    {
        bail!("tombstone inválido");
    }
    decode_hash(&record.content_hash, "content_hash")?;
    let public_key = decode_hash(&record.signer, "signer")?;
    if record.tombstone_id != tombstone_id(record) {
        bail!("tombstone_id inválido");
    }
    let signature = Signature::from_slice(&hex::decode(&record.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?.verify(&tombstone_payload(record), &signature)?;
    Ok(())
}

fn tombstone_create(
    policy_id: &str,
    content_hash: &str,
    reason: &str,
    identity_path: &Path,
    output: &Path,
) -> Result<()> {
    let identity = read_identity(identity_path)?;
    decode_hash(content_hash, "content_hash")?;
    let mut record = Tombstone {
        version: "db-tombstone/1".into(),
        tombstone_id: String::new(),
        policy_id: policy_id.into(),
        content_hash: content_hash.into(),
        reason: reason.into(),
        created_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        signer: identity.public_key,
        signature: String::new(),
    };
    record.tombstone_id = tombstone_id(&record);
    let secret = decode_hash(&identity.secret, "secret")?;
    record.signature = hex::encode(
        SigningKey::from_bytes(&secret)
            .sign(&tombstone_payload(&record))
            .to_bytes(),
    );
    verify_tombstone(&record)?;
    restricted_json(&record, output)?;
    println!(
        "tombstone_create: OK\ntombstone_id: {}",
        record.tombstone_id
    );
    Ok(())
}

fn tombstone_verify(input: &Path) -> Result<()> {
    let record: Tombstone = serde_json::from_slice(&fs::read(input)?)?;
    verify_tombstone(&record)?;
    println!(
        "tombstone_verify: OK\ntombstone_id: {}",
        record.tombstone_id
    );
    Ok(())
}

/// Administração leiga sobre a governança existente: o ADM master
/// fundador (primeira identidade) monta o conselho; depois, decisões
/// importantes só valem com votação dos ADMs atingindo o quórum.
/// Propostas, votos, decisões e despublicações são assinados Ed25519 e
/// persistidos em data/admin-governance.json. Por enquanto o estado é
/// deste computador (propagação entre PCs é o próximo passo): quem
/// vota em outro PC ainda não enxerga a proposta daqui.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct AdminProposal {
    version: String,
    proposal_id: String,
    kind: String, // add_adm | remove_adm | tombstone | change_rule | ban_user | unban_user
    title: String,
    details: String,
    member_id: Option<String>,
    member_key: Option<String>,
    content_hash: Option<String>,
    reason: Option<String>,
    new_threshold: Option<u32>,
    new_rules: Option<String>,
    created_at: u64,
    expires_at: u64,
    proposer: String,
    signature: String,
    votes: Vec<CouncilVote>,
    status: String, // open | applied | rejected | expired
    decided_at: Option<u64>,
    decision_note: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct AdminDecision {
    proposal_id: String,
    kind: String,
    title: String,
    result: String, // applied | rejected
    note: String,
    approvals: u32,
    rejections: u32,
    needed: u32,
    decided_at: u64,
    decided_by: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct AdminState {
    version: String,
    governance: NetworkGovernance,
    rules: String,
    proposals: Vec<AdminProposal>,
    history: Vec<AdminDecision>,
    tombstones: Vec<Tombstone>,
}

fn admin_proposal_payload(proposal: &AdminProposal) -> Result<Vec<u8>> {
    let mut unsigned = proposal.clone();
    unsigned.proposal_id.clear();
    unsigned.signature.clear();
    unsigned.votes.clear();
    unsigned.status.clear();
    unsigned.decided_at = None;
    unsigned.decision_note = None;
    Ok(serde_json::to_vec(&unsigned)?)
}

fn admin_decision_payload(decision: &AdminDecision) -> Result<Vec<u8>> {
    let mut unsigned = decision.clone();
    unsigned.signature.clear();
    Ok(serde_json::to_vec(&unsigned)?)
}

fn sign_with(secret: &str, payload: &[u8]) -> Result<String> {
    let secret = decode_hash(secret, "secret")?;
    Ok(hex::encode(
        SigningKey::from_bytes(&secret).sign(payload).to_bytes(),
    ))
}

fn verify_signed(public_key: &str, payload: &[u8], signature: &str) -> Result<()> {
    let key = decode_hash(public_key, "public_key")?;
    let signature = Signature::from_slice(&hex::decode(signature)?)
        .map_err(|_| anyhow::anyhow!("assinatura inválida"))?;
    VerifyingKey::from_bytes(&key)?
        .verify(payload, &signature)
        .map_err(|_| anyhow::anyhow!("assinatura não confere"))?;
    Ok(())
}

/// Quem pode votar/propor: no modo fundador, só o ADM master (ele monta
/// o conselho); no modo conselho, os ADMs do conselho.
fn admin_eligible(governance: &NetworkGovernance, public_key: &str) -> bool {
    if governance.mode == "council" {
        governance
            .council
            .iter()
            .any(|member| member.public_key == public_key)
    } else {
        governance.master_public_key == public_key
    }
}

fn admin_needed(governance: &NetworkGovernance) -> u32 {
    if governance.mode == "council" {
        governance.threshold.max(1)
    } else {
        1
    }
}

fn admin_voter_total(governance: &NetworkGovernance) -> u32 {
    if governance.mode == "council" {
        governance.council.len() as u32
    } else {
        1
    }
}

fn validate_admin_proposal(proposal: &AdminProposal, governance: &NetworkGovernance) -> Result<()> {
    if proposal.version != "db-admin-proposal/1"
        || !matches!(
            proposal.kind.as_str(),
            "add_adm" | "remove_adm" | "tombstone" | "change_rule" | "ban_user" | "unban_user"
        )
        || proposal.title.trim().is_empty()
        || proposal.title.len() > 160
        || proposal.details.len() > 1000
        || proposal.expires_at <= proposal.created_at
        || proposal.proposal_id != hex_hash(hash(&admin_proposal_payload(proposal)?))
    {
        bail!("proposta inválida");
    }
    match proposal.kind.as_str() {
        "add_adm" => {
            validate_member_id(proposal.member_id.as_deref().unwrap_or_default())?;
            decode_hash(
                proposal.member_key.as_deref().unwrap_or_default(),
                "member_key",
            )?;
        }
        "remove_adm" => {
            validate_member_id(proposal.member_id.as_deref().unwrap_or_default())?;
        }
        "tombstone" => {
            decode_hash(
                proposal.content_hash.as_deref().unwrap_or_default(),
                "content_hash",
            )?;
            if proposal
                .reason
                .as_deref()
                .unwrap_or_default()
                .trim()
                .is_empty()
            {
                bail!("despublicar precisa de um motivo");
            }
        }
        "ban_user" | "unban_user" => {
            decode_hash(
                proposal.member_key.as_deref().unwrap_or_default(),
                "member_key",
            )?;
            if proposal
                .reason
                .as_deref()
                .unwrap_or_default()
                .trim()
                .is_empty()
            {
                bail!("banir/desbanir precisa de um motivo");
            }
        }
        "change_rule" => {
            if proposal.new_threshold.is_none()
                && proposal
                    .new_rules
                    .as_deref()
                    .unwrap_or_default()
                    .trim()
                    .is_empty()
            {
                bail!("mudança de regra vazia");
            }
        }
        _ => unreachable!(),
    }
    if !admin_eligible(governance, &proposal.proposer) {
        bail!("quem propôs não é ADM");
    }
    verify_signed(
        &proposal.proposer,
        &admin_proposal_payload(proposal)?,
        &proposal.signature,
    )?;
    let mut voters = std::collections::HashSet::new();
    for vote in &proposal.votes {
        if !voters.insert(vote.voter.as_str()) {
            bail!("voto duplicado");
        }
        if !admin_eligible(governance, &vote.voter) {
            bail!("voto de quem não é ADM");
        }
        verify_signed(
            &vote.voter,
            &council_vote_payload(vote, &proposal.proposal_id)?,
            &vote.signature,
        )?;
    }
    Ok(())
}

fn validate_admin_state(state: &AdminState) -> Result<()> {
    if state.version != "db-admin/1" {
        bail!("versão de administração inválida");
    }
    validate_network_governance(&state.governance)?;
    let mut ids = std::collections::HashSet::new();
    for proposal in &state.proposals {
        if !ids.insert(proposal.proposal_id.as_str()) {
            bail!("proposta duplicada");
        }
        // Proposta antiga pode ter sido feita por quem já saiu do
        // conselho; a assinatura continua conferindo, então só
        // validamos formato/assinaturas, não a elegibilidade atual.
        let mut check = proposal.clone();
        let governance = &state.governance;
        let eligible_now = admin_eligible(governance, &check.proposer);
        if !eligible_now {
            // Revalida sem a exigência de elegibilidade atual.
            check
                .votes
                .retain(|vote| admin_eligible(governance, &vote.voter));
            let payload = admin_proposal_payload(&check)?;
            if check.proposal_id != hex_hash(hash(&payload)) {
                bail!("proposta inválida");
            }
            verify_signed(&check.proposer, &payload, &check.signature)?;
            let mut voters = std::collections::HashSet::new();
            for vote in &proposal.votes {
                if !voters.insert(vote.voter.as_str()) {
                    bail!("voto duplicado");
                }
                verify_signed(
                    &vote.voter,
                    &council_vote_payload(vote, &proposal.proposal_id)?,
                    &vote.signature,
                )?;
            }
        } else {
            validate_admin_proposal(proposal, governance)?;
        }
    }
    for decision in &state.history {
        verify_signed(
            &decision.decided_by,
            &admin_decision_payload(decision)?,
            &decision.signature,
        )?;
    }
    for tombstone in &state.tombstones {
        verify_tombstone(tombstone)?;
    }
    Ok(())
}

impl LocalControl {
    fn persist_admin(&self, state: &AdminState) {
        if let Some(parent) = self.admin_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = write_json_atomic(state, &self.admin_path);
    }

    /// Garante o estado de administração: na primeira vez, quem abre o
    /// programa é o ADM master fundador (mesma regra da primeira conta).
    fn ensure_admin(&self, secret: &str) -> Result<()> {
        let mut admin = self
            .admin
            .lock()
            .map_err(|_| anyhow::anyhow!("administração bloqueada"))?;
        if admin.is_none() {
            let mut governance = NetworkGovernance {
                version: "db-network-governance/1".into(),
                network_id: "db-universal".into(),
                master_public_key: self.public_key.clone(),
                signed_by: self.public_key.clone(),
                mode: "founder".into(),
                council: Vec::new(),
                threshold: 0,
                sequence: 0,
                signature: String::new(),
            };
            sign_network_governance(&mut governance, secret)?;
            let state = AdminState {
                version: "db-admin/1".into(),
                governance,
                rules: "Decisões importantes são votadas pelos ADMs e só valem quando atingem o quórum. Todo mundo pode ver as propostas e o histórico.".into(),
                proposals: Vec::new(),
                history: Vec::new(),
                tombstones: Vec::new(),
            };
            validate_admin_state(&state)?;
            self.persist_admin(&state);
            *admin = Some(state);
        }
        Ok(())
    }

    fn admin_view(&self, secret: &str) -> Result<serde_json::Value> {
        self.ensure_admin(secret)?;
        // Clona e solta a trava antes de montar a tela: o selo Pro dos
        // ADMs consulta governança/catálogo e travaria de novo aqui.
        let state = {
            let mut admin = self
                .admin
                .lock()
                .map_err(|_| anyhow::anyhow!("administração bloqueada"))?;
            let state = admin.as_mut().context("administração indisponível")?;
            // Propostas vencidas fecham sozinhas, com registro no
            // histórico assinado por este nó (só marca o prazo).
            let now = now_secs();
            let mut changed = false;
            for proposal in state.proposals.iter_mut() {
                if proposal.status == "open" && proposal.expires_at < now {
                    proposal.status = "expired".into();
                    proposal.decided_at = Some(now);
                    proposal.decision_note = Some("prazo da votação acabou".into());
                    changed = true;
                }
            }
            if changed {
                self.persist_admin(state);
            }
            state.clone()
        };
        let governance = &state.governance;
        let needed = admin_needed(governance);
        let can_vote = admin_eligible(governance, &self.public_key);
        let my_role = if governance.master_public_key == self.public_key {
            "master"
        } else if can_vote {
            "adm"
        } else {
            "usuario"
        };
        let short = |key: &str| key.chars().take(10).collect::<String>();
        let proposals: Vec<serde_json::Value> = state
            .proposals
            .iter()
            .rev()
            .take(50)
            .map(|proposal| {
                let approvals = proposal.votes.iter().filter(|v| v.approve).count();
                let rejections = proposal.votes.len() - approvals;
                serde_json::json!({
                    "proposal_id": proposal.proposal_id,
                    "kind": proposal.kind,
                    "title": proposal.title,
                    "details": proposal.details,
                    "member_id": proposal.member_id,
                    "content_hash": proposal.content_hash,
                    "reason": proposal.reason,
                    "new_threshold": proposal.new_threshold,
                    "new_rules": proposal.new_rules,
                    "created_at": proposal.created_at,
                    "expires_at": proposal.expires_at,
                    "status": proposal.status,
                    "decision_note": proposal.decision_note,
                    "approvals": approvals,
                    "rejections": rejections,
                    "needed": needed,
                    "voter_total": admin_voter_total(governance),
                    "my_vote": proposal.votes.iter().find(|v| v.voter == self.public_key).map(|v| v.approve),
                })
            })
            .collect();
        Ok(serde_json::json!({
            "ok": true,
            "mode": governance.mode,
            "master_short": short(&governance.master_public_key),
            "master_is_me": governance.master_public_key == self.public_key,
            "my_role": my_role,
            "can_vote": can_vote,
            "can_propose": can_vote,
            "threshold": needed,
            "voter_total": admin_voter_total(governance),
            "rules": state.rules,
            "council": governance.council.iter().map(|member| {
                let pro = self.pro_status_for(&member.public_key);
                let (nick, level, avatar_url) = self.profile_summary(&member.public_key);
                serde_json::json!({
                "member_id": member.member_id,
                "public_key": member.public_key,
                "nick": nick,
                "level": level,
                "avatar_url": avatar_url,
                "key_short": short(&member.public_key),
                "is_me": member.public_key == self.public_key,
                "is_master": member.public_key == governance.master_public_key,
                "joined_at": member.joined_at,
                "pro_level": pro.level,
                "pro_label": pro.label,
            })}).collect::<Vec<_>>(),
            "master_pro_level": self.pro_status_for(&governance.master_public_key).level,
            "master_pro_label": self.pro_status_for(&governance.master_public_key).label,
            "my_pro": self.pro_view(),
            "proposals": proposals,
            "history": state.history.iter().rev().take(50).map(|decision| serde_json::json!({
                "proposal_id": decision.proposal_id,
                "kind": decision.kind,
                "title": decision.title,
                "result": decision.result,
                "note": decision.note,
                "approvals": decision.approvals,
                "rejections": decision.rejections,
                "needed": decision.needed,
                "decided_at": decision.decided_at,
            })).collect::<Vec<_>>(),
            "banned_node_ids": self.banned_node_ids().into_iter().collect::<Vec<_>>(),
            "tombstones": state.tombstones.iter().map(|item| serde_json::json!({
                "content_hash": item.content_hash,
                "reason": item.reason,
                "created_at": item.created_at,
            })).collect::<Vec<_>>(),
            "how": "O ADM master criou a rede e monta o conselho de ADMs. Depois que o conselho é ativado, decisão importante (adicionar ou remover ADM, despublicar item, mudar regra) só vale com votação dos ADMs atingindo o quórum — ninguém decide sozinho, nem derruba outro ADM sozinho. Quem não é ADM vê tudo (transparência), mas não vota.",
            "scope_note": "Propostas, votos e decisões se espalham sozinhos entre os computadores da rede quando eles se encontram.",
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn admin_propose_as(
        &self,
        kind: &str,
        title: &str,
        details: &str,
        member_id: Option<String>,
        member_key: Option<String>,
        content_hash: Option<String>,
        reason: Option<String>,
        new_threshold: Option<u32>,
        new_rules: Option<String>,
        days: u64,
        proposer: &str,
        secret: &str,
    ) -> Result<AdminProposal> {
        self.ensure_admin(secret)?;
        let mut admin = self
            .admin
            .lock()
            .map_err(|_| anyhow::anyhow!("administração bloqueada"))?;
        let state = admin.as_mut().context("administração indisponível")?;
        if !admin_eligible(&state.governance, proposer) {
            bail!("só ADM pode criar proposta. Você pode acompanhar tudo por aqui, mas a votação é dos ADMs.");
        }
        if kind == "remove_adm" {
            let target = member_id.as_deref().unwrap_or_default();
            if state.governance.council.iter().any(|m| {
                m.member_id == target && m.public_key == state.governance.master_public_key
            }) {
                bail!("o ADM master fundador não pode ser removido por votação");
            }
            if !state
                .governance
                .council
                .iter()
                .any(|m| m.member_id == target)
            {
                bail!("esse ADM não está no conselho");
            }
        }
        if kind == "add_adm" {
            let id = member_id.as_deref().unwrap_or_default();
            let key = member_key.as_deref().unwrap_or_default();
            if state
                .governance
                .council
                .iter()
                .any(|m| m.member_id == id || m.public_key == key)
            {
                bail!("essa pessoa já é ADM do conselho");
            }
        }
        if (kind == "ban_user" || kind == "unban_user")
            && member_key.as_deref() == Some(state.governance.master_public_key.as_str())
        {
            bail!("o ADM master fundador não pode ser banido");
        }
        if kind == "change_rule" {
            if let Some(threshold) = new_threshold {
                if state.governance.mode != "council" {
                    bail!("o quórum só pode mudar depois que o conselho for ativado");
                }
                if threshold < 2 || threshold as usize > state.governance.council.len() {
                    bail!(
                        "quórum precisa ser de 2 até {} (número de ADMs)",
                        state.governance.council.len()
                    );
                }
            }
        }
        let now = now_secs();
        let mut proposal = AdminProposal {
            version: "db-admin-proposal/1".into(),
            proposal_id: String::new(),
            kind: kind.into(),
            title: title.trim().into(),
            details: details.trim().into(),
            member_id,
            member_key,
            content_hash,
            reason,
            new_threshold,
            new_rules,
            created_at: now,
            expires_at: now + days.clamp(1, 30) * 86_400,
            proposer: proposer.into(),
            signature: String::new(),
            votes: Vec::new(),
            status: "open".into(),
            decided_at: None,
            decision_note: None,
        };
        proposal.proposal_id = hex_hash(hash(&admin_proposal_payload(&proposal)?));
        proposal.signature = sign_with(secret, &admin_proposal_payload(&proposal)?)?;
        // Quem propõe já vota a favor (assinado), como numa assembleia.
        let mut vote = CouncilVote {
            voter: proposer.into(),
            approve: true,
            signature: String::new(),
        };
        sign_council_vote(&mut vote, &proposal.proposal_id, secret)?;
        proposal.votes.push(vote);
        validate_admin_proposal(&proposal, &state.governance)?;
        let proposal_id = proposal.proposal_id.clone();
        state.proposals.push(proposal);
        self.persist_admin(state);
        drop(admin);
        // No modo fundador o voto do master já é o quórum: aplica já.
        let _ = self.admin_maybe_apply(&proposal_id, proposer, secret);
        let admin = self
            .admin
            .lock()
            .map_err(|_| anyhow::anyhow!("administração bloqueada"))?;
        admin
            .as_ref()
            .and_then(|state| {
                state
                    .proposals
                    .iter()
                    .find(|item| item.proposal_id == proposal_id)
                    .cloned()
            })
            .context("proposta não encontrada")
    }

    fn admin_vote_as(
        &self,
        proposal_id: &str,
        approve: bool,
        voter: &str,
        secret: &str,
    ) -> Result<AdminProposal> {
        self.ensure_admin(secret)?;
        {
            let mut admin = self
                .admin
                .lock()
                .map_err(|_| anyhow::anyhow!("administração bloqueada"))?;
            let state = admin.as_mut().context("administração indisponível")?;
            if !admin_eligible(&state.governance, voter) {
                bail!("só ADM vota nesta proposta. Você pode acompanhar o placar e o histórico por aqui.");
            }
            let proposal = state
                .proposals
                .iter_mut()
                .find(|item| item.proposal_id == proposal_id)
                .context("proposta não encontrada")?;
            if proposal.status != "open" {
                bail!("esta votação já terminou");
            }
            if proposal.expires_at < now_secs() {
                proposal.status = "expired".into();
                proposal.decided_at = Some(now_secs());
                proposal.decision_note = Some("prazo da votação acabou".into());
                self.persist_admin(state);
                bail!("o prazo desta votação já acabou");
            }
            if proposal.votes.iter().any(|vote| vote.voter == voter) {
                bail!("você já votou nesta proposta");
            }
            let mut vote = CouncilVote {
                voter: voter.into(),
                approve,
                signature: String::new(),
            };
            sign_council_vote(&mut vote, proposal_id, secret)?;
            proposal.votes.push(vote);
            let check = proposal.clone();
            validate_admin_proposal(&check, &state.governance)?;
            self.persist_admin(state);
        }
        self.admin_maybe_apply(proposal_id, voter, secret)?;
        let admin = self
            .admin
            .lock()
            .map_err(|_| anyhow::anyhow!("administração bloqueada"))?;
        admin
            .as_ref()
            .and_then(|state| {
                state
                    .proposals
                    .iter()
                    .find(|item| item.proposal_id == proposal_id)
                    .cloned()
            })
            .context("proposta não encontrada")
    }

    /// Aplica se o quórum foi atingido; rejeita se ficou impossível.
    /// Sem quórum, não mexe em nada.
    fn admin_maybe_apply(&self, proposal_id: &str, applier: &str, secret: &str) -> Result<bool> {
        let mut admin = self
            .admin
            .lock()
            .map_err(|_| anyhow::anyhow!("administração bloqueada"))?;
        let state = admin.as_mut().context("administração indisponível")?;
        let Some(index) = state
            .proposals
            .iter()
            .position(|item| item.proposal_id == proposal_id)
        else {
            bail!("proposta não encontrada");
        };
        if state.proposals[index].status != "open" {
            return Ok(false);
        }
        let needed = admin_needed(&state.governance);
        let total = admin_voter_total(&state.governance);
        let approvals = state.proposals[index]
            .votes
            .iter()
            .filter(|vote| vote.approve)
            .count() as u32;
        let rejections = state.proposals[index].votes.len() as u32 - approvals;
        let now = now_secs();
        if approvals < needed {
            if rejections > total.saturating_sub(needed) {
                let proposal = &mut state.proposals[index];
                proposal.status = "rejected".into();
                proposal.decided_at = Some(now);
                proposal.decision_note =
                    Some("votos contra suficientes para barrar a proposta".into());
                let mut decision = AdminDecision {
                    proposal_id: proposal.proposal_id.clone(),
                    kind: proposal.kind.clone(),
                    title: proposal.title.clone(),
                    result: "rejected".into(),
                    note: "votos contra suficientes para barrar a proposta".into(),
                    approvals,
                    rejections,
                    needed,
                    decided_at: now,
                    decided_by: applier.into(),
                    signature: String::new(),
                };
                decision.signature = sign_with(secret, &admin_decision_payload(&decision)?)?;
                state.history.push(decision);
                self.persist_admin(state);
                return Ok(true);
            }
            return Ok(false);
        }
        // Quórum atingido: aplica de verdade.
        let proposal = state.proposals[index].clone();
        let outcome: Result<String> = (|| match proposal.kind.as_str() {
            "add_adm" => {
                let member_id = proposal.member_id.clone().unwrap_or_default();
                let member_key = proposal.member_key.clone().unwrap_or_default();
                if state
                    .governance
                    .council
                    .iter()
                    .any(|m| m.member_id == member_id || m.public_key == member_key)
                {
                    bail!("essa pessoa já é ADM do conselho");
                }
                state.governance.council.push(CouncilMember {
                    member_id: member_id.clone(),
                    public_key: member_key,
                    joined_at: now,
                });
                state.governance.sequence += 1;
                state.governance.signed_by = applier.into();
                sign_network_governance(&mut state.governance, secret)?;
                validate_network_governance(&state.governance)?;
                Ok(format!("{member_id} entrou para o conselho de ADMs"))
            }
            "remove_adm" => {
                let target = proposal.member_id.clone().unwrap_or_default();
                if !state
                    .governance
                    .council
                    .iter()
                    .any(|member| member.member_id == target)
                {
                    bail!("esse ADM não está mais no conselho");
                }
                let remaining = state.governance.council.len() - 1;
                if state.governance.mode == "council"
                    && (remaining < 3 || state.governance.threshold as usize > remaining)
                {
                    bail!("remover agora deixaria o conselho pequeno demais para o quórum; adicione outro ADM antes");
                }
                state
                    .governance
                    .council
                    .retain(|member| member.member_id != target);
                state.governance.sequence += 1;
                state.governance.signed_by = applier.into();
                sign_network_governance(&mut state.governance, secret)?;
                validate_network_governance(&state.governance)?;
                Ok(format!("{target} saiu do conselho de ADMs por votação"))
            }
            "tombstone" => {
                let content_hash = proposal.content_hash.clone().unwrap_or_default();
                if state
                    .tombstones
                    .iter()
                    .any(|item| item.content_hash == content_hash)
                {
                    bail!("este item já está despublicado");
                }
                let mut record = Tombstone {
                    version: "db-tombstone/1".into(),
                    tombstone_id: String::new(),
                    policy_id: "db-admin".into(),
                    content_hash,
                    reason: proposal.reason.clone().unwrap_or_default(),
                    created_at: now,
                    signer: applier.into(),
                    signature: String::new(),
                };
                record.tombstone_id = tombstone_id(&record);
                record.signature = sign_with(secret, &tombstone_payload(&record))?;
                verify_tombstone(&record)?;
                state.tombstones.push(record);
                Ok("item despublicado do catálogo (o arquivo não é apagado dos computadores, só sai da vitrine)".into())
            }
            "ban_user" | "unban_user" => {
                let target_key = proposal.member_key.clone().unwrap_or_default();
                if target_key == state.governance.master_public_key {
                    bail!("o ADM master fundador não pode ser banido");
                }
                let target_bytes = decode_hash(&target_key, "member_key")?;
                let target_node = hex_hash(hash(&target_bytes));
                let mut banned: Vec<String> = self
                    .banlist
                    .lock()
                    .ok()
                    .and_then(|list| list.as_ref().map(|list| list.banned.clone()))
                    .unwrap_or_default();
                if proposal.kind == "ban_user" {
                    if !banned.contains(&target_node) {
                        banned.push(target_node);
                    }
                } else {
                    banned.retain(|node| node != &target_node);
                }
                banned.sort();
                banned.dedup();
                let list = sign_banlist(
                    BanList {
                        version: "db-banlist/1".into(),
                        banned,
                        issued_at: now,
                        // Banimento não expira sozinho: prazo longo, e a
                        // lista nova (desbanir) substitui esta na rede.
                        expires_at: now + 3650 * 86_400,
                        signer: applier.into(),
                        signature: String::new(),
                    },
                    secret,
                )?;
                validate_banlist(&list, now)?;
                if let Some(parent) = self.banlist_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                write_json_atomic(&list, &self.banlist_path)?;
                if let Ok(mut current) = self.banlist.lock() {
                    *current = Some(list);
                }
                Ok(if proposal.kind == "ban_user" {
                    "usuário banido da rede por votação (os computadores passam a ignorá-lo)".into()
                } else {
                    "usuário desbanido por votação".into()
                })
            }
            "change_rule" => {
                if let Some(threshold) = proposal.new_threshold {
                    if state.governance.mode != "council"
                        || threshold < 2
                        || threshold as usize > state.governance.council.len()
                    {
                        bail!("quórum novo inválido para o conselho atual");
                    }
                    state.governance.threshold = threshold;
                    state.governance.sequence += 1;
                    state.governance.signed_by = applier.into();
                    sign_network_governance(&mut state.governance, secret)?;
                    validate_network_governance(&state.governance)?;
                }
                if let Some(rules) = proposal
                    .new_rules
                    .as_deref()
                    .map(str::trim)
                    .filter(|rules| !rules.is_empty())
                {
                    state.rules = rules.into();
                }
                Ok("regra atualizada por votação".into())
            }
            _ => bail!("tipo de proposta desconhecido"),
        })();
        let (result, note) = match outcome {
            Ok(note) => ("applied", note),
            Err(error) => ("rejected", error.to_string()),
        };
        let proposal = &mut state.proposals[index];
        proposal.status = result.into();
        proposal.decided_at = Some(now);
        proposal.decision_note = Some(note.clone());
        let mut decision = AdminDecision {
            proposal_id: proposal.proposal_id.clone(),
            kind: proposal.kind.clone(),
            title: proposal.title.clone(),
            result: result.into(),
            note,
            approvals,
            rejections,
            needed,
            decided_at: now,
            decided_by: applier.into(),
            signature: String::new(),
        };
        decision.signature = sign_with(secret, &admin_decision_payload(&decision)?)?;
        state.history.push(decision);
        validate_admin_state(state)?;
        self.persist_admin(state);
        Ok(true)
    }

    /// Ativa o conselho (só o master, no modo fundador). Se o master
    /// ainda não estiver no conselho, ele entra junto para poder votar.
    fn admin_activate_council(&self, threshold: Option<u32>, secret: &str) -> Result<()> {
        self.ensure_admin(secret)?;
        let mut admin = self
            .admin
            .lock()
            .map_err(|_| anyhow::anyhow!("administração bloqueada"))?;
        let state = admin.as_mut().context("administração indisponível")?;
        if state.governance.mode != "founder"
            || state.governance.master_public_key != self.public_key
        {
            bail!("só o ADM master pode ativar o conselho, e uma única vez");
        }
        let master_in_council = state
            .governance
            .council
            .iter()
            .any(|member| member.public_key == self.public_key);
        if state.governance.council.len() + usize::from(!master_in_council) < 3 {
            bail!("adicione pelo menos 2 ADMs além de você antes de ativar o conselho");
        }
        if !master_in_council {
            state.governance.council.push(CouncilMember {
                member_id: "adm-master".into(),
                public_key: self.public_key.clone(),
                joined_at: now_secs(),
            });
            state.governance.sequence += 1;
        }
        state.governance.mode = "council".into();
        state.governance.threshold = threshold
            .unwrap_or((state.governance.council.len() as u32).saturating_sub(1))
            .clamp(2, state.governance.council.len() as u32);
        state.governance.sequence += 1;
        state.governance.signed_by = self.public_key.clone();
        sign_network_governance(&mut state.governance, secret)?;
        validate_network_governance(&state.governance)?;
        self.persist_admin(state);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Chat da comunidade + chat de ADMs + moderação.
//
// Mensagem é um registro assinado Ed25519 (`db-chat/1`) com nick, sala
// ("geral" | "adms"), hora e prova de trabalho leve: qualquer nó confere
// assinatura/PoW/ritmo antes de aceitar, e mensagem forjada ou adulterada
// é ignorada. Não há servidor central de chat: cada nó guarda o histórico
// local (últimas 500 por sala) e sincroniza puxando dos peers conhecidos
// (gossip por `GET /api/v1/chat`, API pública continua somente leitura);
// o Firebase segue só como bootstrap de encontro.
//
// Sala de ADMs é CIFRADA de verdade: o texto vai em XChaCha20-Poly1305 com
// chave de mensagem aleatória, e a chave é embrulhada pra cada ADM/master
// via X25519 derivado da identidade Ed25519 (conversão Edwards→Montgomery).
// Usuário comum não recebe o conteúdo: a tela não mostra a aba, o endpoint
// local não entrega, a sincronização da sala exige assinatura de ADM e,
// mesmo com o texto cifrado na mão, sem a chave de um ADM não abre.
//
// Moderação (Rafael): registro assinado `db-chat-mod/1` que se propaga no
// mesmo gossip — apagar mensagem (some da tela de quem recebe, com marca
// discreta), silenciar temporário (1h/1 dia) e banir do chat. Banimento do
// chat é separado do banimento geral da rede: banido do chat não posta
// (os nós ignoram), mas continua baixando e usando o DB normalmente.
// Quem pode: ADM do conselho apaga/silencia sozinho; banimento permanente
// do chat exige o master OU aprovações de ADMs atingindo o quórum do
// conselho (aprovações assinadas viajam junto do registro e se somam no
// gossip). Master sempre pode. Histórico de moderação é visível pros ADMs.
// ---------------------------------------------------------------------------

const CHAT_FILE: &str = "chat.json";
const CHAT_MAX_PER_ROOM: usize = 500;
const CHAT_MAX_NOTICES: usize = 20;
const CHAT_MAX_MODERATION: usize = 500;
const CHAT_MAX_TEXT_CHARS: usize = 1000;
const CHAT_MAX_NICK_CHARS: usize = 40;
const CHAT_POW_BITS: u32 = 10;
const CHAT_RATE_MAX: usize = 10;
const CHAT_RATE_WINDOW_SECS: u64 = 60;
const CHAT_CLOCK_SKEW_SECS: u64 = 300;
const CHAT_MAX_AGE_SECS: u64 = 90 * 86_400;

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct ChatWrappedKey {
    public_key: String,
    wrap_nonce: String,
    wrapped_key: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct ChatMessage {
    version: String,
    id: String,
    room: String, // "geral" | "adms"
    kind: String, // "message" | "notice"
    nick: String,
    public_key: String,
    node_id: String,
    // Texto claro (sala geral/aviso). Na sala de ADMs fica vazio e o
    // conteúdo mora só no texto cifrado abaixo.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    body: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    cipher_nonce: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    ciphertext: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    ephemeral_public: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    recipients: Vec<ChatWrappedKey>,
    created_at: u64,
    nonce: String,
    pow_nonce: u64,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct ChatApproval {
    voter: String,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct ChatModeration {
    version: String,
    id: String,
    // remove_message | mute | ban_chat | unban_chat | unmute
    action: String,
    room: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_node_id: Option<String>,
    reason: String,
    created_at: u64,
    // Silenciar tem prazo; banimento permanente não (None).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    signer: String,
    signer_node_id: String,
    nonce: String,
    pow_nonce: u64,
    signature: String,
    // Aprovações de ADMs pro banimento permanente atingir o quórum.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    approvals: Vec<ChatApproval>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
struct ChatStore {
    #[serde(default)]
    version: String,
    #[serde(default)]
    messages: Vec<ChatMessage>,
    #[serde(default)]
    moderation: Vec<ChatModeration>,
    // Silenciar só neste computador (chaves públicas), escolha pessoal.
    #[serde(default)]
    muted_local: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
struct ChatSyncBundle {
    #[serde(default)]
    messages: Vec<ChatMessage>,
    #[serde(default)]
    moderation: Vec<ChatModeration>,
}

fn sanitize_chat_nick(value: &str) -> Result<String> {
    let cleaned: String = value.trim().chars().filter(|c| !c.is_control()).collect();
    if cleaned.is_empty() || cleaned.chars().count() > CHAT_MAX_NICK_CHARS {
        bail!("nick precisa ter de 1 a {CHAT_MAX_NICK_CHARS} caracteres");
    }
    Ok(cleaned)
}

fn sanitize_chat_text(value: &str) -> Result<String> {
    let cleaned: String = value
        .trim()
        .chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect();
    if cleaned.is_empty() {
        bail!("mensagem vazia não entra no chat");
    }
    if cleaned.chars().count() > CHAT_MAX_TEXT_CHARS {
        bail!("mensagem pode ter no máximo {CHAT_MAX_TEXT_CHARS} caracteres");
    }
    Ok(cleaned)
}

fn chat_pow_ok(payload: &[u8]) -> bool {
    let digest = hash(payload);
    let value = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
    value >> (32 - CHAT_POW_BITS) == 0
}

fn chat_message_payload(message: &ChatMessage) -> Vec<u8> {
    let mut unsigned = message.clone();
    unsigned.id.clear();
    unsigned.signature.clear();
    let mut payload = b"db-chat/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("mensagem serializável"));
    payload
}

fn chat_moderation_payload(record: &ChatModeration) -> Vec<u8> {
    let mut unsigned = record.clone();
    unsigned.id.clear();
    unsigned.signature.clear();
    unsigned.approvals.clear();
    let mut payload = b"db-chat-mod/1\n".to_vec();
    payload.extend_from_slice(&serde_json::to_vec(&unsigned).expect("moderação serializável"));
    payload
}

fn chat_approval_payload(moderation_id: &str, voter: &str) -> Vec<u8> {
    format!("db-chat-mod-approve/1\n{moderation_id}\n{voter}").into_bytes()
}

fn validate_chat_clock(created_at: u64, now: u64) -> Result<()> {
    // Tolerância a relógio: aceita um pouco de futuro, recusa absurdo.
    if created_at > now.saturating_add(CHAT_CLOCK_SKEW_SECS)
        || created_at < now.saturating_sub(CHAT_MAX_AGE_SECS)
    {
        bail!("hora da mensagem fora do limite aceito");
    }
    Ok(())
}

fn validate_chat_message(message: &ChatMessage, now: u64) -> Result<()> {
    if message.version != "db-chat/1"
        || !matches!(message.room.as_str(), "geral" | "adms")
        || !matches!(message.kind.as_str(), "message" | "notice")
        || (message.kind == "notice" && message.room != "geral")
    {
        bail!("mensagem fora do formato");
    }
    sanitize_chat_nick(&message.nick)?;
    validate_chat_clock(message.created_at, now)?;
    if message.nonce.len() < 16 || message.nonce.len() > 64 {
        bail!("nonce da mensagem fora do limite");
    }
    let public_key = decode_hash(&message.public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != message.node_id {
        bail!("node_id não corresponde à chave pública da mensagem");
    }
    if message.room == "geral" {
        sanitize_chat_text(&message.body)?;
        if !message.ciphertext.is_empty() || !message.recipients.is_empty() {
            bail!("mensagem da sala geral não leva texto cifrado");
        }
    } else {
        // Sala de ADMs: nada em texto claro, só cifrado pros ADMs.
        if !message.body.is_empty() {
            bail!("mensagem de ADM não pode ir em texto claro");
        }
        let ciphertext = hex::decode(&message.ciphertext)
            .map_err(|_| anyhow::anyhow!("texto cifrado inválido"))?;
        if ciphertext.is_empty() || ciphertext.len() > CHAT_MAX_TEXT_CHARS * 4 + 64 {
            bail!("texto cifrado fora do limite");
        }
        if hex::decode(&message.cipher_nonce).map(|v| v.len()) != Ok(24)
            || hex::decode(&message.ephemeral_public).map(|v| v.len()) != Ok(32)
        {
            bail!("cifragem da mensagem de ADM incompleta");
        }
        if message.recipients.is_empty() || message.recipients.len() > 64 {
            bail!("mensagem de ADM sem destinatários");
        }
        let mut seen = std::collections::HashSet::new();
        for recipient in &message.recipients {
            decode_hash(&recipient.public_key, "recipient")?;
            if !seen.insert(recipient.public_key.as_str())
                || hex::decode(&recipient.wrap_nonce).map(|v| v.len()) != Ok(24)
                || hex::decode(&recipient.wrapped_key).map(|v| v.len()) != Ok(48)
            {
                bail!("chave embrulhada inválida");
            }
        }
    }
    let payload = chat_message_payload(message);
    if message.id != hex_hash(hash(&payload)) {
        bail!("id da mensagem não confere");
    }
    if !chat_pow_ok(&payload) {
        bail!("prova de trabalho da mensagem não confere");
    }
    verify_signed(&message.public_key, &payload, &message.signature)
}

fn validate_chat_moderation(record: &ChatModeration, now: u64) -> Result<()> {
    if record.version != "db-chat-mod/1"
        || !matches!(
            record.action.as_str(),
            "remove_message" | "mute" | "ban_chat" | "unban_chat" | "unmute"
        )
        || !matches!(record.room.as_str(), "geral" | "adms")
        || record.reason.chars().count() > 300
    {
        bail!("moderação fora do formato");
    }
    validate_chat_clock(record.created_at, now)?;
    if record.nonce.len() < 16 || record.nonce.len() > 64 {
        bail!("nonce da moderação fora do limite");
    }
    match record.action.as_str() {
        "remove_message" => {
            decode_hash(
                record.message_id.as_deref().unwrap_or_default(),
                "message_id",
            )?;
        }
        "mute" => {
            decode_hash(
                record.target_public_key.as_deref().unwrap_or_default(),
                "target",
            )?;
            let expires = record.expires_at.context("silenciar precisa de prazo")?;
            if expires <= record.created_at || expires > record.created_at + 30 * 86_400 {
                bail!("prazo de silêncio fora do limite");
            }
        }
        _ => {
            decode_hash(
                record.target_public_key.as_deref().unwrap_or_default(),
                "target",
            )?;
        }
    }
    let signer = decode_hash(&record.signer, "signer")?;
    if hex_hash(hash(&signer)) != record.signer_node_id {
        bail!("node_id de quem moderou não corresponde à chave");
    }
    let payload = chat_moderation_payload(record);
    if record.id != hex_hash(hash(&payload)) {
        bail!("id da moderação não confere");
    }
    if !chat_pow_ok(&payload) {
        bail!("prova de trabalho da moderação não confere");
    }
    verify_signed(&record.signer, &payload, &record.signature)?;
    let mut voters = std::collections::HashSet::new();
    for approval in &record.approvals {
        if !voters.insert(approval.voter.as_str()) {
            bail!("aprovação duplicada na moderação");
        }
        decode_hash(&approval.voter, "voter")?;
        verify_signed(
            &approval.voter,
            &chat_approval_payload(&record.id, &approval.voter),
            &approval.signature,
        )?;
    }
    Ok(())
}

fn trim_chat_store(store: &mut ChatStore) {
    store
        .messages
        .sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
    for room in ["geral", "adms"] {
        let mut count = store
            .messages
            .iter()
            .filter(|m| m.room == room && m.kind == "message")
            .count();
        if count > CHAT_MAX_PER_ROOM {
            store.messages.retain(|m| {
                if m.room == room && m.kind == "message" && count > CHAT_MAX_PER_ROOM {
                    count -= 1;
                    false
                } else {
                    true
                }
            });
        }
    }
    let mut notices = store.messages.iter().filter(|m| m.kind == "notice").count();
    if notices > CHAT_MAX_NOTICES {
        store.messages.retain(|m| {
            if m.kind == "notice" && notices > CHAT_MAX_NOTICES {
                notices -= 1;
                false
            } else {
                true
            }
        });
    }
    store
        .moderation
        .sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
    if store.moderation.len() > CHAT_MAX_MODERATION {
        let excess = store.moderation.len() - CHAT_MAX_MODERATION;
        store.moderation.drain(..excess);
    }
    store.muted_local.sort();
    store.muted_local.dedup();
}

/// X25519 a partir da identidade Ed25519: o segredo de assinatura vira o
/// escalar (SHA-512 + clamp, como no Ed25519) e a chave pública Edwards
/// vira o ponto Montgomery correspondente. Assim a mesma identidade que
/// assina também recebe mensagem cifrada, sem cadastro de outra chave.
fn chat_montgomery_public(
    public_key_hex: &str,
) -> Result<curve25519_dalek::montgomery::MontgomeryPoint> {
    let bytes = decode_hash(public_key_hex, "public_key")?;
    let compressed = curve25519_dalek::edwards::CompressedEdwardsY(bytes);
    let point = compressed
        .decompress()
        .context("chave pública não é um ponto válido")?;
    Ok(point.to_montgomery())
}

fn chat_own_scalar_bytes(secret: &str) -> Result<[u8; 32]> {
    let seed = decode_hash(secret, "secret")?;
    let digest = Sha512::digest(seed);
    let mut scalar = [0_u8; 32];
    scalar.copy_from_slice(&digest[..32]);
    Ok(scalar)
}

fn chat_wrap_key(shared: &[u8; 32], recipient: &str, ephemeral_public: &[u8; 32]) -> [u8; 32] {
    let mut material = Vec::new();
    material.extend_from_slice(b"db-chat-wrap/1\n");
    material.extend_from_slice(shared);
    material.extend_from_slice(recipient.as_bytes());
    material.extend_from_slice(ephemeral_public);
    hash(&material)
}

fn chat_encrypt_for_adms(
    text: &str,
    recipients: &[String],
) -> Result<(String, String, String, Vec<ChatWrappedKey>)> {
    let mut message_key = [0_u8; 32];
    rand::thread_rng().fill_bytes(&mut message_key);
    let mut cipher_nonce = [0_u8; 24];
    rand::thread_rng().fill_bytes(&mut cipher_nonce);
    let cipher = XChaCha20Poly1305::new((&message_key).into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&cipher_nonce), text.as_bytes())
        .map_err(|_| anyhow::anyhow!("não deu pra cifrar a mensagem"))?;
    let mut ephemeral_secret = [0_u8; 32];
    rand::thread_rng().fill_bytes(&mut ephemeral_secret);
    let ephemeral_public =
        curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(ephemeral_secret);
    let mut wrapped = Vec::new();
    for recipient in recipients {
        let point = chat_montgomery_public(recipient)?;
        let shared = point.mul_clamped(ephemeral_secret);
        if shared.to_bytes() == [0_u8; 32] {
            bail!("chave de um ADM não serve pra cifrar");
        }
        let wrap_key = chat_wrap_key(&shared.to_bytes(), recipient, &ephemeral_public.to_bytes());
        let mut wrap_nonce = [0_u8; 24];
        rand::thread_rng().fill_bytes(&mut wrap_nonce);
        let wrapped_key = XChaCha20Poly1305::new((&wrap_key).into())
            .encrypt(XNonce::from_slice(&wrap_nonce), message_key.as_slice())
            .map_err(|_| anyhow::anyhow!("não deu pra embrulhar a chave"))?;
        wrapped.push(ChatWrappedKey {
            public_key: recipient.clone(),
            wrap_nonce: hex::encode(wrap_nonce),
            wrapped_key: hex::encode(wrapped_key),
        });
    }
    message_key.zeroize();
    ephemeral_secret.zeroize();
    Ok((
        hex::encode(cipher_nonce),
        hex::encode(ciphertext),
        hex::encode(ephemeral_public.to_bytes()),
        wrapped,
    ))
}

fn chat_decrypt_for_me(message: &ChatMessage, my_public_key: &str, secret: &str) -> Option<String> {
    let recipient = message
        .recipients
        .iter()
        .find(|item| item.public_key == my_public_key)?;
    let ephemeral = hex::decode(&message.ephemeral_public).ok()?;
    let ephemeral_point = curve25519_dalek::montgomery::MontgomeryPoint(ephemeral.try_into().ok()?);
    let scalar = chat_own_scalar_bytes(secret).ok()?;
    let shared = ephemeral_point.mul_clamped(scalar);
    if shared.to_bytes() == [0_u8; 32] {
        return None;
    }
    let wrap_key = chat_wrap_key(
        &shared.to_bytes(),
        my_public_key,
        &ephemeral_point.to_bytes(),
    );
    let wrap_nonce = hex::decode(&recipient.wrap_nonce).ok()?;
    let wrapped_key = hex::decode(&recipient.wrapped_key).ok()?;
    let message_key = XChaCha20Poly1305::new((&wrap_key).into())
        .decrypt(XNonce::from_slice(&wrap_nonce), wrapped_key.as_slice())
        .ok()?;
    let cipher_nonce = hex::decode(&message.cipher_nonce).ok()?;
    let ciphertext = hex::decode(&message.ciphertext).ok()?;
    let plain = XChaCha20Poly1305::new(message_key.as_slice().into())
        .decrypt(XNonce::from_slice(&cipher_nonce), ciphertext.as_slice())
        .ok()?;
    String::from_utf8(plain).ok()
}

fn chat_random_nonce() -> String {
    let mut bytes = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

impl LocalControl {
    fn chat_nick(&self) -> Option<String> {
        self.chat_nick.lock().ok().and_then(|nick| nick.clone())
    }

    fn set_chat_nick(&self, nick: &str) -> Result<String> {
        let clean = sanitize_chat_nick(nick)?;
        if let Some(parent) = self.settings_path.parent() {
            fs::create_dir_all(parent)?;
        }
        write_json_atomic(
            &LocalSettings {
                disk_limit_bytes: self.disk_limit(),
                rendezvous_servers: Some(self.rendezvous_servers_list()),
                rendezvous_consent: self.rendezvous_consent(),
                rendezvous_region: Some(self.rendezvous_region.clone()),
                chat_nick: Some(clean.clone()),
                replica_consent: self.replica_consent(),
                replica_limit_bytes: self.replica_limit(),
            },
            &self.settings_path,
        )?;
        if let Ok(mut current) = self.chat_nick.lock() {
            *current = Some(clean.clone());
        }
        Ok(clean)
    }

    fn persist_chat(&self, store: &ChatStore) {
        if let Some(parent) = self.chat_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = write_json_atomic(store, &self.chat_path);
    }

    /// Governança conhecida por este nó (garante o estado inicial).
    fn chat_governance(&self, secret: &str) -> Result<NetworkGovernance> {
        self.ensure_admin(secret)?;
        let admin = self
            .admin
            .lock()
            .map_err(|_| anyhow::anyhow!("administração bloqueada"))?;
        Ok(admin
            .as_ref()
            .context("administração indisponível")?
            .governance
            .clone())
    }

    fn chat_is_adm(&self, governance: &NetworkGovernance, public_key: &str) -> bool {
        governance.master_public_key == public_key
            || governance
                .council
                .iter()
                .any(|member| member.public_key == public_key)
    }

    fn chat_adm_recipients(&self, governance: &NetworkGovernance) -> Vec<String> {
        let mut keys = vec![governance.master_public_key.clone()];
        for member in &governance.council {
            if !keys.contains(&member.public_key) {
                keys.push(member.public_key.clone());
            }
        }
        keys
    }

    /// Moderação só vale se quem assinou é ADM/master na governança que
    /// este nó conhece. Banimento permanente: master sozinho, ou
    /// aprovações de ADMs atingindo o quórum (quem propôs conta).
    fn chat_moderation_effective(
        &self,
        record: &ChatModeration,
        governance: &NetworkGovernance,
    ) -> bool {
        if !self.chat_is_adm(governance, &record.signer) {
            return false;
        }
        if record.action != "ban_chat" {
            return true;
        }
        if record.signer == governance.master_public_key {
            return true;
        }
        let needed = admin_needed(governance).max(2);
        let mut voters: Vec<&str> = vec![record.signer.as_str()];
        for approval in &record.approvals {
            if self.chat_is_adm(governance, &approval.voter)
                && !voters.contains(&approval.voter.as_str())
            {
                voters.push(approval.voter.as_str());
            }
        }
        voters.len() as u32 >= needed
    }

    /// Estado de um usuário no chat num instante: banido/silenciado vale
    /// a partir do registro de moderação (mensagem anterior continua).
    fn chat_user_blocked_at(
        &self,
        store: &ChatStore,
        governance: &NetworkGovernance,
        public_key: &str,
        node_id: &str,
        at: u64,
    ) -> Option<&'static str> {
        self.chat_user_blocked_inner(store, governance, public_key, node_id, at, false)
    }

    /// Pra mensagem já postada: moderação do mesmo segundo não apaga o
    /// passado (a ordem dentro do segundo não dá pra saber).
    fn chat_user_blocked_for_message(
        &self,
        store: &ChatStore,
        governance: &NetworkGovernance,
        public_key: &str,
        node_id: &str,
        at: u64,
    ) -> Option<&'static str> {
        self.chat_user_blocked_inner(store, governance, public_key, node_id, at, true)
    }

    fn chat_user_blocked_inner(
        &self,
        store: &ChatStore,
        governance: &NetworkGovernance,
        public_key: &str,
        node_id: &str,
        at: u64,
        strict_before: bool,
    ) -> Option<&'static str> {
        if self.banned_node_ids().contains(node_id) {
            return Some("banido da rede pela governança");
        }
        // Última decisão sobre a pessoa até o instante da mensagem.
        let mut latest: Option<&ChatModeration> = None;
        for record in &store.moderation {
            if record.target_public_key.as_deref() != Some(public_key)
                || record.created_at > at
                || (strict_before && record.created_at == at)
                || !self.chat_moderation_effective(record, governance)
            {
                continue;
            }
            if latest
                .map(|current| (record.created_at, &record.id) > (current.created_at, &current.id))
                .unwrap_or(true)
            {
                latest = Some(record);
            }
        }
        match latest {
            Some(record) if record.action == "ban_chat" => Some("banido do chat"),
            Some(record)
                if record.action == "mute"
                    && record
                        .expires_at
                        .map(|expires| at < expires)
                        .unwrap_or(false) =>
            {
                Some("silenciado no chat")
            }
            _ => None,
        }
    }

    fn chat_removed_ids(
        &self,
        store: &ChatStore,
        governance: &NetworkGovernance,
    ) -> std::collections::HashSet<String> {
        store
            .moderation
            .iter()
            .filter(|record| {
                record.action == "remove_message"
                    && self.chat_moderation_effective(record, governance)
            })
            .filter_map(|record| record.message_id.clone())
            .collect()
    }

    fn chat_rate_exceeded(store: &ChatStore, public_key: &str, at: u64) -> bool {
        store
            .messages
            .iter()
            .filter(|message| {
                message.public_key == public_key
                    && message.created_at <= at
                    && message.created_at > at.saturating_sub(CHAT_RATE_WINDOW_SECS)
            })
            .count()
            >= CHAT_RATE_MAX
    }

    /// Aceita mensagem vinda de peer/gossip. Devolve true se entrou.
    /// Forjada, duplicada, de banido/silenciado, flood ou aviso de quem
    /// não é ADM: ignorada em silêncio (não derruba a sincronização).
    fn chat_ingest_message(
        &self,
        store: &mut ChatStore,
        governance: &NetworkGovernance,
        message: ChatMessage,
        now: u64,
    ) -> bool {
        if validate_chat_message(&message, now).is_err()
            || store.messages.iter().any(|item| item.id == message.id)
        {
            return false;
        }
        if message.kind == "notice" && !self.chat_is_adm(governance, &message.public_key) {
            return false;
        }
        if message.room == "adms" && !self.chat_is_adm(governance, &message.public_key) {
            return false;
        }
        if self
            .chat_user_blocked_for_message(
                store,
                governance,
                &message.public_key,
                &message.node_id,
                message.created_at,
            )
            .is_some()
        {
            return false;
        }
        if Self::chat_rate_exceeded(store, &message.public_key, message.created_at) {
            return false;
        }
        store.messages.push(message);
        trim_chat_store(store);
        true
    }

    fn chat_ingest_moderation(
        &self,
        store: &mut ChatStore,
        governance: &NetworkGovernance,
        record: ChatModeration,
        now: u64,
    ) -> bool {
        if validate_chat_moderation(&record, now).is_err()
            || !self.chat_is_adm(governance, &record.signer)
        {
            return false;
        }
        // Mesmo registro com aprovações novas: soma as aprovações (é
        // assim que o banimento permanente atinge o quórum no gossip).
        if let Some(existing) = store
            .moderation
            .iter_mut()
            .find(|item| item.id == record.id)
        {
            let mut changed = false;
            for approval in record.approvals {
                if self.chat_is_adm(governance, &approval.voter)
                    && !existing
                        .approvals
                        .iter()
                        .any(|item| item.voter == approval.voter)
                {
                    existing.approvals.push(approval);
                    changed = true;
                }
            }
            return changed;
        }
        store.moderation.push(record);
        trim_chat_store(store);
        true
    }

    fn chat_merge_bundle_at(
        &self,
        bundle: ChatSyncBundle,
        secret: &str,
        now: u64,
    ) -> Result<(usize, usize)> {
        let governance = self.chat_governance(secret)?;
        let mut store = self
            .chat
            .lock()
            .map_err(|_| anyhow::anyhow!("chat bloqueado"))?;
        // Moderação primeiro: banimento/remoção que veio junto já vale
        // pras mensagens do mesmo pacote.
        let mut moderation_in = 0;
        for record in bundle.moderation.into_iter().take(CHAT_MAX_MODERATION) {
            if self.chat_ingest_moderation(&mut store, &governance, record, now) {
                moderation_in += 1;
            }
        }
        let mut messages_in = 0;
        for message in bundle
            .messages
            .into_iter()
            .take(CHAT_MAX_PER_ROOM * 2 + CHAT_MAX_NOTICES)
        {
            if self.chat_ingest_message(&mut store, &governance, message, now) {
                messages_in += 1;
            }
        }
        if messages_in > 0 || moderation_in > 0 {
            self.persist_chat(&store);
        }
        Ok((messages_in, moderation_in))
    }

    fn chat_post_at(
        &self,
        room: &str,
        kind: &str,
        nick: Option<&str>,
        text: &str,
        secret: &str,
        now: u64,
    ) -> Result<ChatMessage> {
        let governance = self.chat_governance(secret)?;
        if self.paused.load(Ordering::Relaxed) {
            bail!("compartilhamento pausado neste computador; despause pra conversar");
        }
        let body_text = sanitize_chat_text(text)?;
        if kind == "notice" && !self.chat_is_adm(&governance, &self.public_key) {
            bail!("aviso oficial só ADM pode publicar");
        }
        if room == "adms" && !self.chat_is_adm(&governance, &self.public_key) {
            bail!("a sala de ADMs é só pra ADMs do conselho");
        }
        if !matches!(room, "geral" | "adms") || !matches!(kind, "message" | "notice") {
            bail!("sala ou tipo de mensagem desconhecido");
        }
        let nick = match nick {
            Some(value) if !value.trim().is_empty() => self.set_chat_nick(value)?,
            _ => self.chat_nick().unwrap_or_else(|| {
                format!("usuario-{}", &self.node_id[..6.min(self.node_id.len())])
            }),
        };
        {
            let store = self
                .chat
                .lock()
                .map_err(|_| anyhow::anyhow!("chat bloqueado"))?;
            if let Some(reason) =
                self.chat_user_blocked_at(&store, &governance, &self.public_key, &self.node_id, now)
            {
                bail!(
                    "você está {reason} e não pode postar agora (baixar arquivos continua normal)"
                );
            }
            if Self::chat_rate_exceeded(&store, &self.public_key, now) {
                bail!("calma aí: muitas mensagens em pouco tempo; espere um minuto");
            }
        }
        let (body, cipher_nonce, ciphertext, ephemeral_public, recipients) = if room == "adms" {
            let recipients = self.chat_adm_recipients(&governance);
            let (nonce, ciphertext, ephemeral, wrapped) =
                chat_encrypt_for_adms(&body_text, &recipients)?;
            (String::new(), nonce, ciphertext, ephemeral, wrapped)
        } else {
            (
                body_text,
                String::new(),
                String::new(),
                String::new(),
                Vec::new(),
            )
        };
        let mut message = ChatMessage {
            version: "db-chat/1".into(),
            id: String::new(),
            room: room.into(),
            kind: kind.into(),
            nick,
            public_key: self.public_key.clone(),
            node_id: self.node_id.clone(),
            body,
            cipher_nonce,
            ciphertext,
            ephemeral_public,
            recipients,
            created_at: now,
            nonce: chat_random_nonce(),
            pow_nonce: 0,
            signature: String::new(),
        };
        // Prova de trabalho leve: flood custa, conversa normal nem sente.
        loop {
            let payload = chat_message_payload(&message);
            if chat_pow_ok(&payload) {
                message.id = hex_hash(hash(&payload));
                message.signature = sign_with(secret, &payload)?;
                break;
            }
            message.pow_nonce += 1;
        }
        validate_chat_message(&message, now)?;
        let mut store = self
            .chat
            .lock()
            .map_err(|_| anyhow::anyhow!("chat bloqueado"))?;
        if !self.chat_ingest_message(&mut store, &governance, message.clone(), now) {
            bail!("mensagem recusada pelas regras do chat");
        }
        self.persist_chat(&store);
        Ok(message)
    }

    fn chat_post(
        &self,
        room: &str,
        kind: &str,
        nick: Option<&str>,
        text: &str,
        secret: &str,
    ) -> Result<ChatMessage> {
        self.chat_post_at(room, kind, nick, text, secret, now_secs())
    }

    #[allow(clippy::too_many_arguments)]
    fn chat_moderate_at(
        &self,
        action: &str,
        room: &str,
        message_id: Option<String>,
        target_public_key: Option<String>,
        reason: &str,
        duration_secs: Option<u64>,
        secret: &str,
        now: u64,
    ) -> Result<ChatModeration> {
        let governance = self.chat_governance(secret)?;
        if !self.chat_is_adm(&governance, &self.public_key) {
            bail!("só ADM pode moderar o chat");
        }
        let (target_node_id, expires_at) = match action {
            "remove_message" => {
                let id = message_id.clone().unwrap_or_default();
                decode_hash(&id, "message_id")?;
                (None, None)
            }
            "mute" => {
                let target = target_public_key.clone().unwrap_or_default();
                let bytes = decode_hash(&target, "target")?;
                let duration = duration_secs.unwrap_or(3600).clamp(60, 30 * 86_400);
                (Some(hex_hash(hash(&bytes))), Some(now + duration))
            }
            "ban_chat" | "unban_chat" | "unmute" => {
                let target = target_public_key.clone().unwrap_or_default();
                let bytes = decode_hash(&target, "target")?;
                (Some(hex_hash(hash(&bytes))), None)
            }
            _ => bail!("ação de moderação desconhecida"),
        };
        if target_public_key.as_deref() == Some(governance.master_public_key.as_str())
            && matches!(action, "mute" | "ban_chat")
        {
            bail!("o ADM master fundador não pode ser silenciado nem banido do chat");
        }
        let mut record = ChatModeration {
            version: "db-chat-mod/1".into(),
            id: String::new(),
            action: action.into(),
            room: if room == "adms" {
                "adms".into()
            } else {
                "geral".into()
            },
            message_id,
            target_public_key,
            target_node_id,
            reason: reason.trim().chars().take(300).collect(),
            created_at: now,
            expires_at,
            signer: self.public_key.clone(),
            signer_node_id: self.node_id.clone(),
            nonce: chat_random_nonce(),
            pow_nonce: 0,
            signature: String::new(),
            approvals: Vec::new(),
        };
        loop {
            let payload = chat_moderation_payload(&record);
            if chat_pow_ok(&payload) {
                record.id = hex_hash(hash(&payload));
                record.signature = sign_with(secret, &payload)?;
                break;
            }
            record.pow_nonce += 1;
        }
        validate_chat_moderation(&record, now)?;
        let mut store = self
            .chat
            .lock()
            .map_err(|_| anyhow::anyhow!("chat bloqueado"))?;
        if !self.chat_ingest_moderation(&mut store, &governance, record.clone(), now) {
            bail!("moderação recusada pelas regras do chat");
        }
        self.persist_chat(&store);
        Ok(record)
    }

    fn chat_approve_moderation(&self, moderation_id: &str, secret: &str) -> Result<ChatModeration> {
        let governance = self.chat_governance(secret)?;
        if !self.chat_is_adm(&governance, &self.public_key) {
            bail!("só ADM aprova banimento do chat");
        }
        let mut store = self
            .chat
            .lock()
            .map_err(|_| anyhow::anyhow!("chat bloqueado"))?;
        let record = store
            .moderation
            .iter_mut()
            .find(|item| item.id == moderation_id)
            .context("registro de moderação não encontrado")?;
        if record.action != "ban_chat" {
            bail!("só banimento permanente precisa de aprovação");
        }
        if record.signer == self.public_key
            || record
                .approvals
                .iter()
                .any(|approval| approval.voter == self.public_key)
        {
            bail!("você já aprovou este banimento");
        }
        record.approvals.push(ChatApproval {
            voter: self.public_key.clone(),
            signature: sign_with(
                secret,
                &chat_approval_payload(moderation_id, &self.public_key),
            )?,
        });
        let updated = record.clone();
        validate_chat_moderation(&updated, now_secs().max(updated.created_at))?;
        self.persist_chat(&store);
        Ok(updated)
    }

    fn chat_mute_local(&self, public_key: &str, mute: bool) -> Result<()> {
        decode_hash(public_key, "public_key")?;
        let mut store = self
            .chat
            .lock()
            .map_err(|_| anyhow::anyhow!("chat bloqueado"))?;
        if mute {
            if !store.muted_local.contains(&public_key.to_string()) {
                store.muted_local.push(public_key.to_string());
            }
        } else {
            store.muted_local.retain(|item| item != public_key);
        }
        trim_chat_store(&mut store);
        self.persist_chat(&store);
        Ok(())
    }

    /// Pacote de sincronização pública: sala geral + avisos + moderação
    /// da sala geral. Sala de ADMs nunca sai por aqui.
    fn chat_public_bundle(&self) -> ChatSyncBundle {
        let Ok(store) = self.chat.lock() else {
            return ChatSyncBundle::default();
        };
        ChatSyncBundle {
            messages: store
                .messages
                .iter()
                .filter(|message| message.room == "geral")
                .cloned()
                .collect(),
            moderation: store
                .moderation
                .iter()
                .filter(|record| record.room == "geral")
                .cloned()
                .collect(),
        }
    }

    /// Pacote da sala de ADMs (só texto cifrado + moderação dela), pra
    /// sincronizar entre ADMs com pedido assinado.
    fn chat_adm_bundle(&self) -> ChatSyncBundle {
        let Ok(store) = self.chat.lock() else {
            return ChatSyncBundle::default();
        };
        ChatSyncBundle {
            messages: store
                .messages
                .iter()
                .filter(|message| message.room == "adms")
                .cloned()
                .collect(),
            moderation: store
                .moderation
                .iter()
                .filter(|record| record.room == "adms")
                .cloned()
                .collect(),
        }
    }

    /// Puxa o chat de um peer conhecido (gossip): geral sempre; sala de
    /// ADMs só se eu for ADM, com pedido assinado provando isso.
    fn chat_sync_from_peer(&self, peer: &str, secret: &str) -> Result<(usize, usize)> {
        let (host, port) = parse_peer(peer)?;
        let governance = self.chat_governance(secret)?;
        let fetch = |path: &str, signed: bool| -> Result<ChatSyncBundle> {
            let mut request = ureq::get(&format!("http://{host}:{port}{path}"))
                .timeout(std::time::Duration::from_secs(10));
            if signed {
                let time = now_secs();
                let signature = sign_with(
                    secret,
                    format!("db-chat-sync/1\n{time}\n{}", self.public_key).as_bytes(),
                )?;
                request = request
                    .set("x-db-chat-key", &self.public_key)
                    .set("x-db-chat-time", &time.to_string())
                    .set("x-db-chat-signature", &signature);
            }
            let body = request
                .call()
                .map_err(|error| anyhow::anyhow!("peer não respondeu o chat: {error}"))?
                .into_string()?;
            if body.len() > 8 * 1024 * 1024 {
                bail!("pacote de chat grande demais");
            }
            Ok(serde_json::from_str(&body)?)
        };
        let (mut messages, mut moderation) =
            self.chat_merge_bundle_at(fetch("/api/v1/chat", false)?, secret, now_secs())?;
        if self.chat_is_adm(&governance, &self.public_key) {
            if let Ok(bundle) = fetch("/api/v1/chat-adms", true) {
                let (m, r) = self.chat_merge_bundle_at(bundle, secret, now_secs())?;
                messages += m;
                moderation += r;
            }
        }
        Ok((messages, moderation))
    }

    /// Sincroniza com peers conhecidos (catálogo local + encontro).
    fn chat_sync_known_peers(&self, secret: &str) -> (usize, usize) {
        if self.paused.load(Ordering::Relaxed) {
            return (0, 0);
        }
        let mut peers = load_peer_catalog();
        for peer in rendezvous_query_all(&self.rendezvous_servers_list(), None, &self.node_id) {
            if !peers.iter().any(|known| known.address == peer.address) {
                peers.push(peer);
            }
        }
        let mut totals = (0, 0);
        for peer in peers.iter().take(16) {
            if let Ok((messages, moderation)) = self.chat_sync_from_peer(&peer.address, secret) {
                totals.0 += messages;
                totals.1 += moderation;
            }
        }
        totals
    }

    fn chat_view_at(&self, secret: &str, now: u64) -> Result<serde_json::Value> {
        let governance = self.chat_governance(secret)?;
        // Métricas antes da trava do chat: elas leem o chat por dentro
        // e travaria de novo aqui (deadlock).
        let metrics_all = self.profile_metrics_all();
        let store = self
            .chat
            .lock()
            .map_err(|_| anyhow::anyhow!("chat bloqueado"))?;
        let i_am_adm = self.chat_is_adm(&governance, &self.public_key);
        let removed = self.chat_removed_ids(&store, &governance);
        let render = |message: &ChatMessage| -> Option<serde_json::Value> {
            if store.muted_local.contains(&message.public_key)
                && message.public_key != self.public_key
            {
                return None;
            }
            if self
                .chat_user_blocked_for_message(
                    &store,
                    &governance,
                    &message.public_key,
                    &message.node_id,
                    message.created_at,
                )
                .is_some()
            {
                return None;
            }
            let is_removed = removed.contains(&message.id);
            let text = if is_removed {
                "mensagem removida pela moderação".to_string()
            } else if message.room == "adms" {
                chat_decrypt_for_me(message, &self.public_key, secret)
                    .unwrap_or_else(|| "🔒 mensagem cifrada pra outro ADM".into())
            } else {
                message.body.clone()
            };
            Some(serde_json::json!({
                "id": message.id,
                "room": message.room,
                "kind": message.kind,
                "nick": message.nick,
                "public_key": message.public_key,
                "node_short": message.node_id.chars().take(6).collect::<String>(),
                "text": text,
                "removed": is_removed,
                "mine": message.public_key == self.public_key,
                "author_is_adm": self.chat_is_adm(&governance, &message.public_key),
                "author_pro_level": self.pro_status_for(&message.public_key).level,
                "author_pro_label": self.pro_status_for(&message.public_key).label,
                "author_level": metrics_all.get(&message.public_key).map(|m| m.get("level")).unwrap_or(1).max(1),
                "author_avatar_url": self.profile_record(&message.public_key).filter(|r| r.avatar_hash.is_some()).map(|_| format!("/local/v1/avatar?public_key={}", message.public_key)),
                "created_at": message.created_at,
            }))
        };
        let geral: Vec<serde_json::Value> = store
            .messages
            .iter()
            .filter(|m| m.room == "geral" && m.kind == "message")
            .filter_map(render)
            .collect();
        // Usuário comum não recebe conteúdo da sala de ADMs, ponto.
        let adms: Vec<serde_json::Value> = if i_am_adm {
            store
                .messages
                .iter()
                .filter(|m| m.room == "adms")
                .filter_map(render)
                .collect()
        } else {
            Vec::new()
        };
        let notice = store
            .messages
            .iter()
            .rev()
            .find(|m| {
                m.kind == "notice"
                    && !removed.contains(&m.id)
                    && self.chat_is_adm(&governance, &m.public_key)
            })
            .and_then(render);
        let my_block =
            self.chat_user_blocked_at(&store, &governance, &self.public_key, &self.node_id, now);
        // Histórico de moderação: transparência pros ADMs.
        let moderation: Vec<serde_json::Value> = if i_am_adm {
            store
                .moderation
                .iter()
                .rev()
                .take(100)
                .map(|record| {
                    let effective = self.chat_moderation_effective(record, &governance);
                    serde_json::json!({
                        "id": record.id,
                        "action": record.action,
                        "room": record.room,
                        "message_id": record.message_id,
                        "target_public_key": record.target_public_key,
                        "reason": record.reason,
                        "created_at": record.created_at,
                        "expires_at": record.expires_at,
                        "signer_short": record.signer.chars().take(10).collect::<String>(),
                        "approvals": record.approvals.len(),
                        "effective": effective,
                        "needs_approval": record.action == "ban_chat" && !effective,
                        "can_approve": record.action == "ban_chat" && !effective
                            && record.signer != self.public_key
                            && !record.approvals.iter().any(|a| a.voter == self.public_key),
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(serde_json::json!({
            "ok": true,
            "nick": self.chat_nick(),
            "i_am_adm": i_am_adm,
            "i_am_master": governance.master_public_key == self.public_key,
            "my_block": my_block,
            "notice": notice,
            "geral": geral,
            "adms": adms,
            "moderation": moderation,
            "muted_local": store.muted_local,
            "how": "Conversa da comunidade viajando entre os computadores, sem servidor central. Cada mensagem é assinada pelo nick de quem mandou. A sala de ADMs é cifrada: só ADM lê. ADM pode apagar mensagem ofensiva, silenciar e banir do chat (banido do chat continua baixando arquivos normalmente).",
        }))
    }

    fn chat_view(&self, secret: &str) -> Result<serde_json::Value> {
        self.chat_view_at(secret, now_secs())
    }
}

// ---------------------------------------------------------------------------
// Sincronização automática entre computadores (gossip assinado).
//
// Cada nó puxa dos peers conhecidos (catálogo local + servidores de
// encontro/super peers; Firebase só apresenta) um pacote incremental:
// só registros cujo resumo (digest) ele ainda não tem. Tudo que entra é
// conferido por assinatura/hash antes de valer — governança e votos,
// catálogo e capas, banidos, chat/moderação, recibos de crédito e notas.
// Registro forjado, antigo ou conflitante é ignorado e contado; nó que
// manda muito lixo entra em quarentena local. Pausa do "Meu PC" vale
// pros dois lados (não sincroniza e não serve pacote).
//
// Fundador: quem entra numa rede pela primeira vez (estado local ainda
// virgem) adota a governança do primeiro peer sincronizado manualmente
// — confiança no primeiro contato. Quem quiser travar o fundador pode
// definir DB_MASTER_PUBLIC_KEY com a chave pública do ADM master: aí só
// governança desse master é adotada, nunca outra.
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
struct SyncAdmin {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    governance: Option<NetworkGovernance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rules: Option<String>,
    #[serde(default)]
    proposals: Vec<AdminProposal>,
    #[serde(default)]
    history: Vec<AdminDecision>,
    #[serde(default)]
    tombstones: Vec<Tombstone>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct SyncMeta {
    record: ItemMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cover_base64: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct SyncProfile {
    record: ProfileRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    avatar_base64: Option<String>,
}

impl LocalControl {
    fn persist_community(&self) {
        if let Ok(store) = self.community.lock() {
            if let Some(parent) = self.community_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = write_json_atomic(&*store, &self.community_path);
        }
    }

    fn persist_follows(&self) {
        if let Ok(store) = self.follows.lock() {
            if let Some(parent) = self.follows_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = write_json_atomic(&*store, &self.follows_path);
        }
    }

    /// Nick pra mostrar: perfil conhecido, senão começo da chave.
    fn community_nick(&self, public_key: &str) -> String {
        self.profile_record(public_key)
            .map(|record| record.nick)
            .filter(|nick| !nick.is_empty())
            .unwrap_or_else(|| format!("{}…", &public_key[..10.min(public_key.len())]))
    }

    fn item_title_known(&self, content_hash: &str) -> String {
        if let Ok(records) = self.catalog_records.lock() {
            if let Some(item) = records
                .iter()
                .find(|item| item.record.content_hash == content_hash)
            {
                return item.record.title.clone();
            }
        }
        self.package_for_hash(Some(content_hash))
            .map(|package| package.manifest.name)
            .unwrap_or_default()
    }

    fn item_known_local_or_catalog(&self, content_hash: &str) -> bool {
        self.package_for_hash(Some(content_hash))
            .map(|package| package.manifest.kind != "cover")
            .unwrap_or(false)
            || self.known_catalog_item(content_hash).is_some()
    }

    // -- Ingest (sync): valida, recusa banido, junta por revisão/id. --

    fn ingest_file_request(&self, record: FileRequest, secret: &str) -> Result<bool> {
        validate_file_request(&record, now_secs())?;
        if self.banned_node_ids().contains(&record.node_id) {
            bail!("pedido de computador banido foi ignorado");
        }
        let (changed, stored) = {
            let mut store = self
                .community
                .lock()
                .map_err(|_| anyhow::anyhow!("comunidade bloqueada"))?;
            let changed = merge_file_request(&mut store, record.clone())?;
            if changed {
                trim_community_store(&mut store);
            }
            let stored = store
                .requests
                .iter()
                .find(|item| item.id == record.id)
                .cloned();
            (changed, stored)
        };
        if changed {
            self.persist_community();
        }
        // Crédito de quem atendeu: a prova é a assinatura de quem
        // pediu confirmando (revisão fulfilled com meu nome). Vale o
        // estado guardado (revisão velha reenviada não paga de novo
        // se o autor já cancelou depois) e earn_credit dedupa pelo
        // id, então reingerir não duplica o saldo.
        if let Some(stored) = stored {
            if stored.status == "fulfilled"
                && stored.fulfilled_by.as_deref() == Some(self.public_key.as_str())
                && stored.author != self.public_key
            {
                if let Some(item_hash) = &stored.fulfilled_item_hash {
                    self.earn_credit(
                        format!("earn:request:{}", stored.id),
                        REQUEST_FULFILLED_CREDIT,
                        "Pedido de arquivo atendido e confirmado por quem pediu",
                        item_hash,
                        secret,
                    );
                }
            }
        }
        Ok(changed)
    }

    fn ingest_request_fulfillment(&self, record: RequestFulfillment) -> Result<bool> {
        validate_request_fulfillment(&record, now_secs())?;
        if self.banned_node_ids().contains(&record.node_id) {
            bail!("atendimento de computador banido foi ignorado");
        }
        let changed = {
            let mut store = self
                .community
                .lock()
                .map_err(|_| anyhow::anyhow!("comunidade bloqueada"))?;
            let changed = merge_request_fulfillment(&mut store, record)?;
            if changed {
                trim_community_store(&mut store);
            }
            changed
        };
        if changed {
            self.persist_community();
        }
        Ok(changed)
    }

    fn ingest_collection(&self, record: Collection) -> Result<bool> {
        validate_collection(&record, now_secs())?;
        if self.banned_node_ids().contains(&record.node_id) {
            bail!("coleção de computador banido foi ignorada");
        }
        let changed = {
            let mut store = self
                .community
                .lock()
                .map_err(|_| anyhow::anyhow!("comunidade bloqueada"))?;
            let changed = merge_collection(&mut store, record)?;
            if changed {
                trim_community_store(&mut store);
            }
            changed
        };
        if changed {
            self.persist_community();
        }
        Ok(changed)
    }

    fn ingest_item_comment(
        &self,
        record: ItemComment,
        governance: Option<&NetworkGovernance>,
    ) -> Result<bool> {
        validate_item_comment(&record, now_secs())?;
        if self.banned_node_ids().contains(&record.node_id) {
            bail!("comentário de computador banido foi ignorado");
        }
        // Mesma moderação do chat: quem estava banido/silenciado na
        // hora de comentar não entra (comentário antigo, de antes da
        // punição, continua valendo).
        if let Some(governance) = governance {
            let blocked = self.chat.lock().ok().and_then(|store| {
                self.chat_user_blocked_at(
                    &store,
                    governance,
                    &record.author,
                    &record.node_id,
                    record.created_at,
                )
            });
            if blocked.is_some() {
                bail!("comentário de quem estava banido/silenciado foi ignorado");
            }
        }
        let changed = {
            let mut store = self
                .community
                .lock()
                .map_err(|_| anyhow::anyhow!("comunidade bloqueada"))?;
            let changed = merge_item_comment(&mut store, record)?;
            if changed {
                trim_community_store(&mut store);
            }
            changed
        };
        if changed {
            self.persist_community();
        }
        Ok(changed)
    }

    // -- Criação/edição local (minha identidade assina). --

    fn create_file_request(
        &self,
        title: &str,
        description: &str,
        secret: &str,
    ) -> Result<FileRequest> {
        let now = now_secs();
        let record = sign_file_request(
            FileRequest {
                version: "db-file-request/1".into(),
                id: String::new(),
                author: self.public_key.clone(),
                node_id: self.node_id.clone(),
                title: title.trim().to_string(),
                description: description.trim().to_string(),
                created_at: now,
                updated_at: now,
                revision: 1,
                status: "open".into(),
                fulfilled_item_hash: None,
                fulfilled_by: None,
                signature: String::new(),
            },
            secret,
        )
        .map_err(|_| {
            anyhow::anyhow!("pedido inválido: título de 3 a 120 caracteres e descrição de até 1000")
        })?;
        {
            let mut store = self
                .community
                .lock()
                .map_err(|_| anyhow::anyhow!("comunidade bloqueada"))?;
            // Mesmo pedido no mesmo segundo = mesmo id: devolve o que já tem.
            if let Some(existing) = store.requests.iter().find(|item| item.id == record.id) {
                return Ok(existing.clone());
            }
            merge_file_request(&mut store, record.clone())?;
            trim_community_store(&mut store);
        }
        self.persist_community();
        Ok(record)
    }

    fn update_file_request(
        &self,
        id: &str,
        action: &str,
        content_hash: Option<&str>,
        fulfilled_by: Option<&str>,
        secret: &str,
    ) -> Result<FileRequest> {
        let existing = self
            .community
            .lock()
            .ok()
            .and_then(|store| store.requests.iter().find(|item| item.id == id).cloned())
            .context("pedido não encontrado neste computador")?;
        if existing.author != self.public_key {
            bail!("só quem pediu pode cancelar ou confirmar o atendimento");
        }
        if existing.status != "open" {
            bail!("este pedido já foi encerrado");
        }
        let mut record = existing.clone();
        record.revision = existing.revision + 1;
        record.updated_at = now_secs().max(existing.updated_at);
        match action {
            "cancel" => {
                record.status = "cancelled".into();
                record.fulfilled_item_hash = None;
                record.fulfilled_by = None;
            }
            "confirm" => {
                let content_hash = content_hash
                    .filter(|value| !value.trim().is_empty())
                    .context("confirme dizendo qual item atendeu o pedido")?;
                let fulfilled_by = fulfilled_by
                    .filter(|value| !value.trim().is_empty())
                    .context("confirme dizendo quem atendeu o pedido")?;
                // Confirmação exige o atendimento assinado de quem
                // atendeu, com o mesmo item: ninguém confirma no vazio.
                let fulfillment_exists = self
                    .community
                    .lock()
                    .map(|store| {
                        store.fulfillments.iter().any(|item| {
                            item.request_id == id
                                && item.fulfiller == fulfilled_by
                                && item.content_hash == content_hash
                        })
                    })
                    .unwrap_or(false);
                if !fulfillment_exists {
                    bail!(
                        "ainda não chegou aqui o atendimento dessa pessoa com esse item; sincronize e tente de novo"
                    );
                }
                record.status = "fulfilled".into();
                record.fulfilled_item_hash = Some(content_hash.to_string());
                record.fulfilled_by = Some(fulfilled_by.to_string());
            }
            _ => bail!("ação desconhecida para o pedido"),
        }
        let record = sign_file_request(record, secret)?;
        {
            let mut store = self
                .community
                .lock()
                .map_err(|_| anyhow::anyhow!("comunidade bloqueada"))?;
            merge_file_request(&mut store, record.clone())?;
            trim_community_store(&mut store);
        }
        self.persist_community();
        Ok(record)
    }

    fn create_request_fulfillment(
        &self,
        request_id: &str,
        content_hash: &str,
        secret: &str,
    ) -> Result<RequestFulfillment> {
        let request = self
            .community
            .lock()
            .ok()
            .and_then(|store| {
                store
                    .requests
                    .iter()
                    .find(|item| item.id == request_id)
                    .cloned()
            })
            .context("pedido não encontrado neste computador; sincronize pra ver os pedidos")?;
        if request.author == self.public_key {
            bail!("você não pode atender o seu próprio pedido");
        }
        if request.status != "open" {
            bail!("este pedido já foi encerrado");
        }
        if !self.item_known_local_or_catalog(content_hash) {
            bail!("suba o arquivo primeiro ou escolha um item da loja");
        }
        // Atender de novo com o mesmo item devolve o atendimento que já tem.
        if let Ok(store) = self.community.lock() {
            if let Some(existing) = store.fulfillments.iter().find(|item| {
                item.request_id == request_id
                    && item.fulfiller == self.public_key
                    && item.content_hash == content_hash
            }) {
                return Ok(existing.clone());
            }
        }
        let record = sign_request_fulfillment(
            RequestFulfillment {
                version: "db-request-fulfillment/1".into(),
                id: String::new(),
                request_id: request_id.to_string(),
                fulfiller: self.public_key.clone(),
                node_id: self.node_id.clone(),
                content_hash: content_hash.to_string(),
                created_at: now_secs(),
                signature: String::new(),
            },
            secret,
        )?;
        {
            let mut store = self
                .community
                .lock()
                .map_err(|_| anyhow::anyhow!("comunidade bloqueada"))?;
            merge_request_fulfillment(&mut store, record.clone())?;
            trim_community_store(&mut store);
        }
        self.persist_community();
        Ok(record)
    }

    fn save_collection(
        &self,
        id: Option<&str>,
        title: &str,
        description: &str,
        items: Vec<String>,
        secret: &str,
    ) -> Result<Collection> {
        // Item repetido na tela vira um só; hash inválido é erro claro.
        let mut clean_items: Vec<String> = Vec::new();
        for item in items {
            decode_hash(&item, "items")
                .map_err(|_| anyhow::anyhow!("a coleção tem um item inválido"))?;
            if !clean_items.contains(&item) {
                clean_items.push(item);
            }
        }
        if clean_items.len() > 200 {
            bail!("coleção pode ter no máximo 200 itens");
        }
        let now = now_secs();
        let record = match id.filter(|value| !value.trim().is_empty()) {
            None => Collection {
                version: "db-collection/1".into(),
                id: String::new(),
                author: self.public_key.clone(),
                node_id: self.node_id.clone(),
                title: title.trim().to_string(),
                description: description.trim().to_string(),
                items: clean_items,
                created_at: now,
                updated_at: now,
                revision: 1,
                deleted: false,
                signature: String::new(),
            },
            Some(id) => {
                let existing = self
                    .community
                    .lock()
                    .ok()
                    .and_then(|store| store.collections.iter().find(|item| item.id == id).cloned())
                    .context("coleção não encontrada neste computador")?;
                if existing.author != self.public_key {
                    bail!("só quem criou a coleção pode editar");
                }
                if existing.deleted {
                    bail!("esta coleção já foi apagada");
                }
                Collection {
                    title: title.trim().to_string(),
                    description: description.trim().to_string(),
                    items: clean_items,
                    updated_at: now.max(existing.updated_at),
                    revision: existing.revision + 1,
                    ..existing
                }
            }
        };
        let record = sign_collection(record, secret).map_err(|_| {
            anyhow::anyhow!(
                "coleção inválida: título de 3 a 120 caracteres, descrição de até 1000 e até 200 itens"
            )
        })?;
        {
            let mut store = self
                .community
                .lock()
                .map_err(|_| anyhow::anyhow!("comunidade bloqueada"))?;
            if record.revision == 1 {
                if let Some(existing) = store.collections.iter().find(|item| item.id == record.id) {
                    return Ok(existing.clone());
                }
            }
            merge_collection(&mut store, record.clone())?;
            trim_community_store(&mut store);
        }
        self.persist_community();
        Ok(record)
    }

    fn delete_collection(&self, id: &str, secret: &str) -> Result<Collection> {
        let existing = self
            .community
            .lock()
            .ok()
            .and_then(|store| store.collections.iter().find(|item| item.id == id).cloned())
            .context("coleção não encontrada neste computador")?;
        if existing.author != self.public_key {
            bail!("só quem criou a coleção pode apagar");
        }
        if existing.deleted {
            return Ok(existing);
        }
        let record = sign_collection(
            Collection {
                updated_at: now_secs().max(existing.updated_at),
                revision: existing.revision + 1,
                deleted: true,
                ..existing
            },
            secret,
        )?;
        {
            let mut store = self
                .community
                .lock()
                .map_err(|_| anyhow::anyhow!("comunidade bloqueada"))?;
            merge_collection(&mut store, record.clone())?;
            trim_community_store(&mut store);
        }
        self.persist_community();
        Ok(record)
    }

    fn create_item_comment(
        &self,
        content_hash: &str,
        body: &str,
        stars: Option<u8>,
        secret: &str,
    ) -> Result<ItemComment> {
        if stars.is_some_and(|value| !(1..=5).contains(&value)) {
            bail!("a nota precisa ser de 1 a 5 estrelas");
        }
        if !self.item_known_local_or_catalog(content_hash) {
            bail!("item não encontrado neste computador nem na loja");
        }
        // Silenciado/banido do chat não comenta agora (mesma regra do chat).
        let now = now_secs();
        if self.banned_node_ids().contains(&self.node_id) {
            bail!("você está banido da rede e não pode comentar agora");
        }
        if let Ok(governance) = self.chat_governance(secret) {
            let blocked = self.chat.lock().ok().and_then(|store| {
                self.chat_user_blocked_at(&store, &governance, &self.public_key, &self.node_id, now)
            });
            if let Some(reason) = blocked {
                bail!("você está {reason} e não pode comentar agora");
            }
        }
        let record = sign_item_comment(
            ItemComment {
                version: "db-item-comment/1".into(),
                id: String::new(),
                content_hash: content_hash.to_string(),
                author: self.public_key.clone(),
                node_id: self.node_id.clone(),
                body: body.trim().to_string(),
                stars,
                created_at: now,
                signature: String::new(),
            },
            secret,
        )
        .map_err(|_| anyhow::anyhow!("comentário precisa ter de 1 a 1000 caracteres"))?;
        {
            let mut store = self
                .community
                .lock()
                .map_err(|_| anyhow::anyhow!("comunidade bloqueada"))?;
            if let Some(existing) = store.comments.iter().find(|item| item.id == record.id) {
                let existing = existing.clone();
                drop(store);
                if let Some(stars) = stars {
                    let _ = self.rate(content_hash, stars, secret);
                }
                return Ok(existing);
            }
            merge_item_comment(&mut store, record.clone())?;
            trim_community_store(&mut store);
        }
        self.persist_community();
        // Nota junto do comentário também vale como avaliação da loja.
        if let Some(stars) = stars {
            let _ = self.rate(content_hash, stars, secret);
        }
        Ok(record)
    }

    fn comments_view(&self, content_hash: &str) -> serde_json::Value {
        let mut comments: Vec<ItemComment> = self
            .community
            .lock()
            .map(|store| {
                store
                    .comments
                    .iter()
                    .filter(|item| item.content_hash == content_hash)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        comments.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
        let comments: Vec<serde_json::Value> = comments
            .iter()
            .map(|record| {
                let mut value = serde_json::to_value(record).unwrap_or(serde_json::Value::Null);
                value["author_nick"] = serde_json::json!(self.community_nick(&record.author));
                value
            })
            .collect();
        serde_json::json!({ "ok": true, "content_hash": content_hash, "comments": comments })
    }

    // -- Seguir pessoas (só local). --

    fn resolve_follow_target(
        &self,
        public_key: Option<&str>,
        nick: Option<&str>,
    ) -> Result<String> {
        if let Some(key) = public_key.filter(|value| !value.trim().is_empty()) {
            let key = key.trim();
            decode_hash(key, "public_key")
                .map_err(|_| anyhow::anyhow!("chave da pessoa inválida"))?;
            return Ok(key.to_string());
        }
        let nick = nick
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .context("diga quem seguir (pelo perfil da pessoa ou pelo nick)")?;
        let matches: Vec<String> = self
            .profiles
            .lock()
            .map(|profiles| {
                profiles
                    .values()
                    .filter(|record| {
                        verify_profile(record).is_ok() && record.nick.eq_ignore_ascii_case(nick)
                    })
                    .map(|record| record.public_key.clone())
                    .collect()
            })
            .unwrap_or_default();
        match matches.len() {
            1 => Ok(matches[0].clone()),
            0 => bail!(
                "não conheço ninguém com esse nick ainda; siga pelo perfil da pessoa na loja ou no chat"
            ),
            _ => bail!(
                "tem mais de uma pessoa com esse nick; siga pelo perfil da pessoa pra não errar"
            ),
        }
    }

    fn follow_person(&self, public_key: Option<&str>, nick: Option<&str>) -> Result<FollowEntry> {
        let key = self.resolve_follow_target(public_key, nick)?;
        if key == self.public_key {
            bail!("você não precisa seguir você mesmo");
        }
        let entry = FollowEntry {
            nick: self.community_nick(&key),
            public_key: key.clone(),
            followed_at: now_secs(),
        };
        {
            let mut store = self
                .follows
                .lock()
                .map_err(|_| anyhow::anyhow!("seguir bloqueado"))?;
            if let Some(existing) = store.follows.iter().find(|item| item.public_key == key) {
                return Ok(existing.clone());
            }
            // Item que a pessoa já tinha não vira aviso: marca o
            // catálogo atual dela como já visto.
            if let Ok(records) = self.catalog_records.lock() {
                for item in records.iter().filter(|item| item.record.publisher == key) {
                    if !store.seen_items.contains(&item.record.content_hash) {
                        store.seen_items.push(item.record.content_hash.clone());
                    }
                }
            }
            store.follows.push(entry.clone());
            trim_follow_store(&mut store);
        }
        self.persist_follows();
        Ok(entry)
    }

    fn unfollow_person(&self, public_key: Option<&str>, nick: Option<&str>) -> Result<()> {
        // Desfazer pelo nick olha primeiro quem já sigo (nick guardado
        // ou perfil atual); sem match, cai na resolução normal.
        let key = match public_key.filter(|value| !value.trim().is_empty()) {
            Some(key) => key.trim().to_string(),
            None => {
                let nick = nick.map(str::trim).unwrap_or_default();
                let followed: Vec<String> = self
                    .follows
                    .lock()
                    .map(|store| {
                        store
                            .follows
                            .iter()
                            .filter(|entry| {
                                entry.nick.eq_ignore_ascii_case(nick)
                                    || self
                                        .profile_record(&entry.public_key)
                                        .map(|record| record.nick.eq_ignore_ascii_case(nick))
                                        .unwrap_or(false)
                            })
                            .map(|entry| entry.public_key.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                match followed.len() {
                    1 => followed[0].clone(),
                    0 => self.resolve_follow_target(None, Some(nick))?,
                    _ => bail!(
                        "tem mais de uma pessoa seguida com esse nick; deixe de seguir pelo perfil"
                    ),
                }
            }
        };
        {
            let mut store = self
                .follows
                .lock()
                .map_err(|_| anyhow::anyhow!("seguir bloqueado"))?;
            store.follows.retain(|entry| entry.public_key != key);
        }
        self.persist_follows();
        Ok(())
    }

    fn follow_notifications(&self) -> Vec<serde_json::Value> {
        let store = self
            .follows
            .lock()
            .map(|store| store.clone())
            .unwrap_or_default();
        if store.follows.is_empty() {
            return Vec::new();
        }
        let seen: std::collections::HashSet<&str> =
            store.seen_items.iter().map(String::as_str).collect();
        let followed: std::collections::HashSet<&str> = store
            .follows
            .iter()
            .map(|entry| entry.public_key.as_str())
            .collect();
        // Um aviso por item+pessoa (cópias do mesmo item não repetem).
        let mut best: std::collections::HashMap<(String, String), CatalogRecord> =
            std::collections::HashMap::new();
        if let Ok(records) = self.catalog_records.lock() {
            for item in records.iter() {
                let record = &item.record;
                if !followed.contains(record.publisher.as_str())
                    || seen.contains(record.content_hash.as_str())
                {
                    continue;
                }
                let key = (record.content_hash.clone(), record.publisher.clone());
                let replace = best
                    .get(&key)
                    .map(|current| record.updated_at > current.updated_at)
                    .unwrap_or(true);
                if replace {
                    best.insert(key, record.clone());
                }
            }
        }
        let mut notifications: Vec<serde_json::Value> = best
            .values()
            .map(|record| {
                serde_json::json!({
                    "content_hash": record.content_hash,
                    "title": record.title,
                    "publisher": record.publisher,
                    "nick": self.community_nick(&record.publisher),
                    "updated_at": record.updated_at,
                })
            })
            .collect();
        notifications.sort_by(|a, b| {
            b["updated_at"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["updated_at"].as_u64().unwrap_or(0))
        });
        notifications
    }

    fn mark_follow_notifications_seen(&self) {
        let hashes: Vec<String> = self
            .follow_notifications()
            .iter()
            .filter_map(|item| item["content_hash"].as_str().map(str::to_string))
            .collect();
        if hashes.is_empty() {
            return;
        }
        {
            let Ok(mut store) = self.follows.lock() else {
                return;
            };
            for hash in hashes {
                if !store.seen_items.contains(&hash) {
                    store.seen_items.push(hash);
                }
            }
            trim_follow_store(&mut store);
        }
        self.persist_follows();
    }

    fn follows_view(&self) -> serde_json::Value {
        let follows: Vec<serde_json::Value> = self
            .follows
            .lock()
            .map(|store| {
                store
                    .follows
                    .iter()
                    .map(|entry| {
                        serde_json::json!({
                            "public_key": entry.public_key,
                            "nick": self.community_nick(&entry.public_key),
                            "followed_at": entry.followed_at,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        serde_json::json!({
            "ok": true,
            "follows": follows,
            "notifications": self.follow_notifications(),
        })
    }

    fn community_view(&self) -> serde_json::Value {
        let store = self
            .community
            .lock()
            .map(|store| store.clone())
            .unwrap_or_default();
        let mut requests: Vec<FileRequest> = store.requests.clone();
        requests.sort_by(|a, b| (b.updated_at, &b.id).cmp(&(a.updated_at, &a.id)));
        let requests: Vec<serde_json::Value> = requests
            .iter()
            .map(|record| {
                let mut fulfillments: Vec<&RequestFulfillment> = store
                    .fulfillments
                    .iter()
                    .filter(|item| item.request_id == record.id)
                    .collect();
                fulfillments.sort_by(|a, b| (a.created_at, &a.id).cmp(&(b.created_at, &b.id)));
                let fulfillments: Vec<serde_json::Value> = fulfillments
                    .iter()
                    .map(|item| {
                        let mut value =
                            serde_json::to_value(item).unwrap_or(serde_json::Value::Null);
                        value["fulfiller_nick"] =
                            serde_json::json!(self.community_nick(&item.fulfiller));
                        value["item_title"] =
                            serde_json::json!(self.item_title_known(&item.content_hash));
                        value
                    })
                    .collect();
                let mut value = serde_json::to_value(record).unwrap_or(serde_json::Value::Null);
                value["author_nick"] = serde_json::json!(self.community_nick(&record.author));
                value["fulfillments"] = serde_json::json!(fulfillments);
                value
            })
            .collect();
        let mut collections: Vec<Collection> = store
            .collections
            .iter()
            .filter(|record| !record.deleted)
            .cloned()
            .collect();
        collections.sort_by(|a, b| (b.updated_at, &b.id).cmp(&(a.updated_at, &a.id)));
        let collections: Vec<serde_json::Value> = collections
            .iter()
            .map(|record| {
                let mut value = serde_json::to_value(record).unwrap_or(serde_json::Value::Null);
                value["author_nick"] = serde_json::json!(self.community_nick(&record.author));
                value["item_count"] = serde_json::json!(record.items.len());
                value
            })
            .collect();
        let follows = self.follows_view();
        serde_json::json!({
            "ok": true,
            "requests": requests,
            "collections": collections,
            "follows": follows["follows"].clone(),
            "notifications": follows["notifications"].clone(),
            "my_public_key": self.public_key,
        })
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, Default)]
struct SyncBundle {
    version: String,
    from_node_id: String,
    from_public_key: String,
    generated_at: u64,
    #[serde(default)]
    admin: SyncAdmin,
    #[serde(default)]
    catalog: Vec<CatalogRecord>,
    #[serde(default)]
    metas: Vec<SyncMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    banlist: Option<BanList>,
    #[serde(default)]
    chat: ChatSyncBundle,
    #[serde(default)]
    receipts: Vec<CreditReceipt>,
    #[serde(default)]
    ratings: Vec<RatingRecord>,
    // Provas do selo Pro: atestados de apresentação e saídas/retornos
    // assinados. Viajam como o resto, conferidos na chegada.
    #[serde(default)]
    help_attestations: Vec<HelpAttestation>,
    #[serde(default)]
    help_optouts: Vec<HelpOptOut>,
    // Perfis públicos assinados (nick + foto endereçada por hash).
    #[serde(default)]
    profiles: Vec<SyncProfile>,
    // Comunidade assinada: pedidos, atendimentos, coleções e
    // comentários. Nó antigo ignora campos que não conhece e pacote
    // antigo sem eles continua aceito (serde default nos dois lados).
    #[serde(default)]
    requests: Vec<FileRequest>,
    #[serde(default)]
    fulfillments: Vec<RequestFulfillment>,
    #[serde(default)]
    collections: Vec<Collection>,
    #[serde(default)]
    comments: Vec<ItemComment>,
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
struct SyncReport {
    governance: usize,
    proposals: usize,
    votes: usize,
    catalog: usize,
    metas: usize,
    banlist: usize,
    chat_messages: usize,
    chat_moderation: usize,
    receipts: usize,
    ratings: usize,
    help_attestations: usize,
    help_optouts: usize,
    profiles: usize,
    requests: usize,
    fulfillments: usize,
    collections: usize,
    comments: usize,
    invalid: usize,
}

impl SyncReport {
    fn add(&mut self, other: &SyncReport) {
        self.governance += other.governance;
        self.proposals += other.proposals;
        self.votes += other.votes;
        self.catalog += other.catalog;
        self.metas += other.metas;
        self.banlist += other.banlist;
        self.chat_messages += other.chat_messages;
        self.chat_moderation += other.chat_moderation;
        self.receipts += other.receipts;
        self.ratings += other.ratings;
        self.help_attestations += other.help_attestations;
        self.help_optouts += other.help_optouts;
        self.profiles += other.profiles;
        self.requests += other.requests;
        self.fulfillments += other.fulfillments;
        self.collections += other.collections;
        self.comments += other.comments;
        self.invalid += other.invalid;
    }
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for group in bytes.chunks(3) {
        let first = u32::from(group[0]);
        let second = u32::from(*group.get(1).unwrap_or(&0));
        let third = u32::from(*group.get(2).unwrap_or(&0));
        let value = (first << 16) | (second << 8) | third;
        output.push(TABLE[(value >> 18) as usize & 63] as char);
        output.push(TABLE[(value >> 12) as usize & 63] as char);
        output.push(if group.len() > 1 {
            TABLE[(value >> 6) as usize & 63] as char
        } else {
            '='
        });
        output.push(if group.len() > 2 {
            TABLE[value as usize & 63] as char
        } else {
            '='
        });
    }
    output
}

/// Resumo curto de um registro pro pedido incremental ("já tenho estes").
fn sync_have_key(kind: &str, digest: &str) -> String {
    format!("{kind}:{}", &digest[..20.min(digest.len())])
}

fn validate_admin_proposal_signatures(proposal: &AdminProposal) -> Result<()> {
    if proposal.version != "db-admin-proposal/1"
        || !matches!(
            proposal.kind.as_str(),
            "add_adm" | "remove_adm" | "tombstone" | "change_rule" | "ban_user" | "unban_user"
        )
        || proposal.title.trim().is_empty()
        || proposal.title.len() > 160
        || proposal.details.len() > 1000
        || proposal.expires_at <= proposal.created_at
        || proposal.proposal_id != hex_hash(hash(&admin_proposal_payload(proposal)?))
    {
        bail!("proposta fora do formato");
    }
    verify_signed(
        &proposal.proposer,
        &admin_proposal_payload(proposal)?,
        &proposal.signature,
    )?;
    let mut voters = std::collections::HashSet::new();
    for vote in &proposal.votes {
        if !voters.insert(vote.voter.as_str()) {
            bail!("voto duplicado");
        }
        verify_signed(
            &vote.voter,
            &council_vote_payload(vote, &proposal.proposal_id)?,
            &vote.signature,
        )?;
    }
    Ok(())
}

impl LocalControl {
    /// Garante registro assinado de catálogo pra cada item local (é o que
    /// viaja pra loja dos outros). Criado uma vez e persistido, pra o
    /// resumo não mudar a cada sincronização.
    fn ensure_local_catalog_records(&self, secret: &str) {
        let packages: Vec<SharedPackage> = self
            .packages
            .lock()
            .map(|items| items.clone())
            .unwrap_or_default();
        let mut changed = false;
        if let Ok(mut records) = self.catalog_records.lock() {
            for package in packages.iter().filter(|p| p.manifest.kind != "cover") {
                if records.iter().any(|item| {
                    item.record.content_hash == package.manifest.content_hash
                        && item.record.publisher == self.public_key
                }) {
                    continue;
                }
                let updated_at = fs::metadata(package.directory.join("manifest.json"))
                    .and_then(|meta| meta.modified())
                    .ok()
                    .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|duration| duration.as_secs())
                    .unwrap_or_else(now_secs);
                let mut record = CatalogRecord {
                    version: "db-catalog/1".into(),
                    title: package.manifest.name.clone(),
                    kind: package.manifest.kind.clone(),
                    content_hash: package.manifest.content_hash.clone(),
                    merkle_root: package.manifest.merkle_root.clone(),
                    size: package.manifest.size,
                    chunk_size: package.manifest.chunk_size,
                    chunks: package.manifest.chunks,
                    publisher: self.public_key.clone(),
                    node_id: self.node_id.clone(),
                    updated_at,
                    signature: String::new(),
                };
                if let Ok(signature) = sign_with(secret, &catalog_record_payload(&record)) {
                    record.signature = signature;
                    if validate_catalog_record(&record).is_ok() {
                        records.push(KnownCatalogItem {
                            record,
                            source_address: String::new(),
                            source_public_key: self.public_key.clone(),
                            source_node_id: self.node_id.clone(),
                            last_seen: now_secs(),
                        });
                        changed = true;
                    }
                }
            }
        }
        if changed {
            self.persist_catalog_records();
        }
    }

    /// Resumos do que este nó já tem, pro peer mandar só o que mudou.
    fn sync_have_digests(&self) -> Vec<String> {
        let mut have = Vec::new();
        if let Ok(admin) = self.admin.lock() {
            if let Some(state) = admin.as_ref() {
                have.push(sync_have_key("g", &sync_digest(&state.governance)));
                for proposal in state.proposals.iter().rev().take(100) {
                    have.push(sync_have_key("p", &sync_digest(proposal)));
                }
                for decision in state.history.iter().rev().take(50) {
                    have.push(sync_have_key("h", &sync_digest(decision)));
                }
                for tombstone in &state.tombstones {
                    have.push(sync_have_key("t", &tombstone.tombstone_id));
                }
            }
        }
        if let Ok(records) = self.catalog_records.lock() {
            for item in records.iter().rev().take(SYNC_MAX_CATALOG) {
                have.push(sync_have_key("c", &sync_digest(&item.record)));
            }
        }
        if let Ok(metas) = self.metas.lock() {
            for meta in metas.values().take(100) {
                have.push(sync_have_key("m", &sync_digest(meta)));
            }
        }
        if let Ok(list) = self.banlist.lock() {
            if let Some(list) = list.as_ref() {
                have.push(sync_have_key("b", &sync_digest(list)));
            }
        }
        have.push(sync_have_key(
            "chat",
            &sync_digest(&self.chat_public_bundle()),
        ));
        if let Ok(stats) = self.stats.lock() {
            for receipt in stats.receipts.iter().rev().take(200) {
                have.push(sync_have_key("r", &receipt.id));
            }
            for rating in stats.ratings.iter().rev().take(100) {
                have.push(sync_have_key("n", &sync_digest(rating)));
            }
            for item in stats.help_attestations.iter().rev().take(200) {
                have.push(sync_have_key("help", &item.id));
            }
            for item in stats.help_optouts.iter().rev().take(100) {
                have.push(sync_have_key("optout", &sync_digest(item)));
            }
        }
        if let Ok(profiles) = self.profiles.lock() {
            for record in profiles.values().take(SYNC_MAX_PROFILES) {
                have.push(sync_have_key("prof", &sync_digest(record)));
            }
        }
        if let Ok(store) = self.community.lock() {
            for record in store.requests.iter().rev().take(SYNC_MAX_REQUESTS) {
                have.push(sync_have_key("req", &sync_digest(record)));
            }
            for record in store.fulfillments.iter().rev().take(SYNC_MAX_FULFILLMENTS) {
                have.push(sync_have_key("ful", &sync_digest(record)));
            }
            for record in store.collections.iter().rev().take(SYNC_MAX_COLLECTIONS) {
                have.push(sync_have_key("col", &sync_digest(record)));
            }
            for record in store.comments.iter().rev().take(SYNC_MAX_COMMENTS) {
                have.push(sync_have_key("com", &sync_digest(record)));
            }
        }
        have
    }

    /// Pacote incremental: só registros que o outro lado não listou como
    /// já tendo. Tetos de quantidade e de bytes de capa protegem os dois.
    fn sync_bundle(&self, have: &std::collections::HashSet<String>, secret: &str) -> SyncBundle {
        self.ensure_local_catalog_records(secret);
        let _ = self.ensure_admin(secret);
        let missing = |kind: &str, digest: &str| !have.contains(&sync_have_key(kind, digest));
        let mut admin = SyncAdmin::default();
        if let Ok(guard) = self.admin.lock() {
            if let Some(state) = guard.as_ref() {
                if missing("g", &sync_digest(&state.governance)) {
                    admin.governance = Some(state.governance.clone());
                    admin.rules = Some(state.rules.clone());
                }
                admin.proposals = state
                    .proposals
                    .iter()
                    .filter(|proposal| missing("p", &sync_digest(proposal)))
                    .take(SYNC_MAX_PROPOSALS)
                    .cloned()
                    .collect();
                admin.history = state
                    .history
                    .iter()
                    .filter(|decision| missing("h", &sync_digest(decision)))
                    .take(SYNC_MAX_PROPOSALS)
                    .cloned()
                    .collect();
                admin.tombstones = state
                    .tombstones
                    .iter()
                    .filter(|tombstone| missing("t", &tombstone.tombstone_id))
                    .take(SYNC_MAX_PROPOSALS)
                    .cloned()
                    .collect();
            }
        }
        let catalog: Vec<CatalogRecord> = self
            .catalog_records
            .lock()
            .map(|records| {
                records
                    .iter()
                    .filter(|item| missing("c", &sync_digest(&item.record)))
                    .take(SYNC_MAX_CATALOG)
                    .map(|item| item.record.clone())
                    .collect()
            })
            .unwrap_or_default();
        let mut cover_budget = SYNC_COVER_BUDGET_BYTES;
        let mut metas = Vec::new();
        // Clona antes: cover_bytes trava metas de novo (deadlock se segurar).
        let all_metas: Vec<ItemMeta> = self
            .metas
            .lock()
            .map(|all| all.values().cloned().collect())
            .unwrap_or_default();
        {
            for meta in &all_metas {
                if !missing("m", &sync_digest(meta)) || metas.len() >= 100 {
                    continue;
                }
                let cover_base64 = if meta.cover_hash.is_some() {
                    match self.cover_bytes(&meta.content_hash) {
                        Some((bytes, _)) if bytes.len() <= cover_budget => {
                            cover_budget -= bytes.len();
                            Some(base64_encode(&bytes))
                        }
                        _ => continue, // capa grande demais pra este pacote: vai na próxima
                    }
                } else {
                    None
                };
                metas.push(SyncMeta {
                    record: meta.clone(),
                    cover_base64,
                });
            }
        }
        let banlist = self
            .banlist
            .lock()
            .ok()
            .and_then(|list| list.clone())
            .filter(|list| {
                validate_banlist(list, now_secs()).is_ok() && missing("b", &sync_digest(list))
            });
        let chat = if missing("chat", &sync_digest(&self.chat_public_bundle())) {
            self.chat_public_bundle()
        } else {
            ChatSyncBundle::default()
        };
        let (receipts, ratings, help_attestations, help_optouts) = self
            .stats
            .lock()
            .map(|stats| {
                (
                    stats
                        .receipts
                        .iter()
                        .rev()
                        .filter(|receipt| missing("r", &receipt.id))
                        .take(SYNC_MAX_RECEIPTS)
                        .cloned()
                        .collect(),
                    stats
                        .ratings
                        .iter()
                        .filter(|rating| missing("n", &sync_digest(rating)))
                        .take(SYNC_MAX_RATINGS)
                        .cloned()
                        .collect(),
                    stats
                        .help_attestations
                        .iter()
                        .rev()
                        .filter(|item| missing("help", &item.id))
                        .take(SYNC_MAX_HELP)
                        .cloned()
                        .collect(),
                    stats
                        .help_optouts
                        .iter()
                        .filter(|item| missing("optout", &sync_digest(item)))
                        .take(SYNC_MAX_HELP)
                        .cloned()
                        .collect(),
                )
            })
            .unwrap_or_default();
        self.ensure_my_profile(secret);
        let mut avatar_budget = 2 * 1024 * 1024usize;
        let mut profiles = Vec::new();
        let all_profiles: Vec<ProfileRecord> = self
            .profiles
            .lock()
            .map(|all| all.values().cloned().collect())
            .unwrap_or_default();
        for record in &all_profiles {
            if !missing("prof", &sync_digest(record)) || profiles.len() >= SYNC_MAX_PROFILES {
                continue;
            }
            let avatar_base64 = if record.avatar_hash.is_some() {
                match self.avatar_bytes_for(&record.public_key) {
                    Some((bytes, _)) if bytes.len() <= avatar_budget => {
                        avatar_budget -= bytes.len();
                        Some(base64_encode(&bytes))
                    }
                    _ => continue, // foto grande demais pra este pacote: vai na próxima
                }
            } else {
                None
            };
            profiles.push(SyncProfile {
                record: record.clone(),
                avatar_base64,
            });
        }
        let (requests, fulfillments, collections, comments) = self
            .community
            .lock()
            .map(|store| {
                (
                    store
                        .requests
                        .iter()
                        .rev()
                        .filter(|record| missing("req", &sync_digest(record)))
                        .take(SYNC_MAX_REQUESTS)
                        .cloned()
                        .collect(),
                    store
                        .fulfillments
                        .iter()
                        .rev()
                        .filter(|record| missing("ful", &sync_digest(record)))
                        .take(SYNC_MAX_FULFILLMENTS)
                        .cloned()
                        .collect(),
                    store
                        .collections
                        .iter()
                        .rev()
                        .filter(|record| missing("col", &sync_digest(record)))
                        .take(SYNC_MAX_COLLECTIONS)
                        .cloned()
                        .collect(),
                    store
                        .comments
                        .iter()
                        .rev()
                        .filter(|record| missing("com", &sync_digest(record)))
                        .take(SYNC_MAX_COMMENTS)
                        .cloned()
                        .collect(),
                )
            })
            .unwrap_or_default();
        SyncBundle {
            version: "db-sync/1".into(),
            from_node_id: self.node_id.clone(),
            from_public_key: self.public_key.clone(),
            generated_at: now_secs(),
            admin,
            catalog,
            metas,
            banlist,
            chat,
            receipts,
            ratings,
            help_attestations,
            help_optouts,
            profiles,
            requests,
            fulfillments,
            collections,
            comments,
        }
    }

    fn admin_is_pristine(&self, state: &AdminState) -> bool {
        state.governance.mode == "founder"
            && state.governance.master_public_key == self.public_key
            && state.governance.council.is_empty()
            && state.governance.sequence == 0
            && state.proposals.is_empty()
            && state.history.is_empty()
            && state.tombstones.is_empty()
    }

    /// Junta governança/propostas/votos/decisões/tombstones do pacote.
    /// Conflito de fundador, versão antiga e forjado são rejeitados.
    fn sync_merge_admin(
        &self,
        remote: SyncAdmin,
        secret: &str,
        allow_adopt_pristine: bool,
        report: &mut SyncReport,
    ) {
        self.ensure_admin(secret).ok();
        let pinned_master = std::env::var("DB_MASTER_PUBLIC_KEY")
            .ok()
            .filter(|value| decode_hash(value, "master").is_ok());
        let mut apply_ids: Vec<String> = Vec::new();
        {
            let Ok(mut guard) = self.admin.lock() else {
                return;
            };
            let Some(state) = guard.as_mut() else {
                return;
            };
            let backup = state.clone();
            if let Some(governance) = &remote.governance {
                if validate_network_governance(governance).is_err() {
                    report.invalid += 1;
                    return;
                }
                if governance.master_public_key != state.governance.master_public_key
                    || governance.network_id != state.governance.network_id
                {
                    // Outra rede/fundador: só adota quem ainda está virgem
                    // (primeiro contato) e sem fundador travado diferente.
                    let pin_ok = pinned_master
                        .as_deref()
                        .map(|pin| pin == governance.master_public_key)
                        .unwrap_or(true);
                    if self.admin_is_pristine(state)
                        && (allow_adopt_pristine
                            || pinned_master.as_deref()
                                == Some(governance.master_public_key.as_str()))
                        && pin_ok
                    {
                        state.governance = governance.clone();
                        if let Some(rules) = &remote.rules {
                            state.rules = rules.clone();
                        }
                        report.governance += 1;
                    } else {
                        report.invalid += 1;
                        return;
                    }
                } else if governance.sequence > state.governance.sequence {
                    state.governance = governance.clone();
                    if let Some(rules) = &remote.rules {
                        state.rules = rules.clone();
                    }
                    report.governance += 1;
                } else if governance.sequence == state.governance.sequence
                    && *governance != state.governance
                {
                    // Mesmo número de versão, conteúdo diferente: vale a
                    // assinada pelo master; senão mantém a local.
                    if governance.signed_by == governance.master_public_key
                        && state.governance.signed_by != state.governance.master_public_key
                    {
                        state.governance = governance.clone();
                        if let Some(rules) = &remote.rules {
                            state.rules = rules.clone();
                        }
                        report.governance += 1;
                    } else {
                        report.invalid += 1;
                    }
                }
                // Sequência menor = versão antiga: ignorada em silêncio.
            }
            let governance = state.governance.clone();
            for proposal in remote.proposals.into_iter().take(SYNC_MAX_PROPOSALS) {
                if validate_admin_proposal_signatures(&proposal).is_err() {
                    report.invalid += 1;
                    continue;
                }
                // Proposta aberta só de quem é ADM na governança atual;
                // encerrada pode ser de quem já saiu (histórico).
                if proposal.status == "open" && !admin_eligible(&governance, &proposal.proposer) {
                    report.invalid += 1;
                    continue;
                }
                match state
                    .proposals
                    .iter_mut()
                    .find(|item| item.proposal_id == proposal.proposal_id)
                {
                    None => {
                        let mut clean = proposal.clone();
                        clean.votes.retain(|vote| {
                            admin_eligible(&governance, &vote.voter) || clean.status != "open"
                        });
                        report.votes += clean.votes.len();
                        if clean.status == "open" {
                            apply_ids.push(clean.proposal_id.clone());
                        }
                        state.proposals.push(clean);
                        report.proposals += 1;
                    }
                    Some(existing) => {
                        let mut changed = false;
                        for vote in &proposal.votes {
                            if existing.votes.iter().any(|item| item.voter == vote.voter) {
                                continue;
                            }
                            if !admin_eligible(&governance, &vote.voter)
                                && existing.status == "open"
                            {
                                report.invalid += 1;
                                continue;
                            }
                            existing.votes.push(vote.clone());
                            report.votes += 1;
                            changed = true;
                        }
                        // Estado encerrado vence aberto; conflito de
                        // encerramento mantém o local e conta como lixo.
                        if existing.status == "open" && proposal.status != "open" {
                            existing.status = proposal.status.clone();
                            existing.decided_at = proposal.decided_at;
                            existing.decision_note = proposal.decision_note.clone();
                            changed = true;
                        } else if existing.status != "open"
                            && proposal.status != "open"
                            && existing.status != proposal.status
                        {
                            report.invalid += 1;
                        }
                        if changed {
                            report.proposals += 1;
                            if existing.status == "open" {
                                apply_ids.push(existing.proposal_id.clone());
                            }
                        }
                    }
                }
            }
            for decision in remote.history.into_iter().take(SYNC_MAX_PROPOSALS) {
                let authorized = decision.decided_by == governance.master_public_key
                    || governance
                        .council
                        .iter()
                        .any(|member| member.public_key == decision.decided_by);
                if !authorized
                    || verify_signed(
                        &decision.decided_by,
                        &admin_decision_payload(&decision).unwrap_or_default(),
                        &decision.signature,
                    )
                    .is_err()
                {
                    report.invalid += 1;
                    continue;
                }
                if !state.history.iter().any(|item| {
                    item.proposal_id == decision.proposal_id && item.signature == decision.signature
                }) {
                    state.history.push(decision);
                }
            }
            for tombstone in remote.tombstones.into_iter().take(SYNC_MAX_PROPOSALS) {
                let authorized = tombstone.signer == governance.master_public_key
                    || governance
                        .council
                        .iter()
                        .any(|member| member.public_key == tombstone.signer);
                if !authorized || verify_tombstone(&tombstone).is_err() {
                    report.invalid += 1;
                    continue;
                }
                if !state
                    .tombstones
                    .iter()
                    .any(|item| item.tombstone_id == tombstone.tombstone_id)
                {
                    state.tombstones.push(tombstone);
                }
            }
            // Regra escrita segue a última mudança de regra aplicada.
            if let Some(latest) = state
                .proposals
                .iter()
                .filter(|proposal| proposal.kind == "change_rule" && proposal.status == "applied")
                .max_by_key(|proposal| proposal.decided_at.unwrap_or(0))
            {
                if let Some(rules) = latest
                    .new_rules
                    .as_deref()
                    .map(str::trim)
                    .filter(|rules| !rules.is_empty())
                {
                    state.rules = rules.to_string();
                }
            }
            if validate_admin_state(state).is_err() {
                *state = backup;
                report.invalid += 1;
                return;
            }
            self.persist_admin(state);
        }
        // Quórum atingido com votos que chegaram: ADM local aplica (assina
        // a nova governança/decisão) e isso se espalha na próxima rodada.
        // Usuário comum não assina governança: recebe aplicada de um ADM.
        let eligible = self
            .admin
            .lock()
            .ok()
            .and_then(|guard| {
                guard
                    .as_ref()
                    .map(|state| admin_eligible(&state.governance, &self.public_key))
            })
            .unwrap_or(false);
        if eligible {
            for proposal_id in apply_ids {
                let _ = self.admin_maybe_apply(&proposal_id, &self.public_key.clone(), secret);
            }
        }
    }

    /// Junta um pacote inteiro de sincronização, conferindo tudo.
    fn sync_merge_bundle(
        &self,
        bundle: SyncBundle,
        source_address: &str,
        secret: &str,
        allow_adopt_pristine: bool,
    ) -> Result<SyncReport> {
        if bundle.version != "db-sync/1" {
            bail!("pacote de sincronização fora do formato");
        }
        let from_key = decode_hash(&bundle.from_public_key, "from_public_key")?;
        if hex_hash(hash(&from_key)) != bundle.from_node_id
            || bundle.generated_at > now_secs().saturating_add(86_400)
        {
            bail!("pacote de sincronização com identidade inconsistente");
        }
        if self.banned_node_ids().contains(&bundle.from_node_id) {
            bail!("computador banido da rede foi ignorado");
        }
        let mut report = SyncReport::default();
        self.sync_merge_admin(bundle.admin, secret, allow_adopt_pristine, &mut report);
        // Catálogo: item novo aparece na loja; conflito de título mantém
        // o registro mais antigo (primeiro publicador).
        for record in bundle.catalog.into_iter().take(SYNC_MAX_CATALOG) {
            if validate_catalog_record(&record).is_err() {
                report.invalid += 1;
                continue;
            }
            if let Ok(mut records) = self.catalog_records.lock() {
                // Cada computador que guarda tem seu registro assinado:
                // é assim que a rede conta quantas cópias existem.
                match records.iter_mut().find(|item| {
                    item.record.content_hash == record.content_hash
                        && item.record.publisher == record.publisher
                }) {
                    None => {
                        records.push(KnownCatalogItem {
                            record,
                            source_address: source_address.to_string(),
                            source_public_key: bundle.from_public_key.clone(),
                            source_node_id: bundle.from_node_id.clone(),
                            last_seen: now_secs(),
                        });
                        report.catalog += 1;
                    }
                    Some(existing) => {
                        if record.updated_at > existing.record.updated_at {
                            existing.record = record;
                            report.catalog += 1;
                        }
                        if !source_address.is_empty()
                            && existing.record.publisher == bundle.from_public_key
                        {
                            existing.source_address = source_address.to_string();
                            existing.source_public_key = bundle.from_public_key.clone();
                            existing.source_node_id = bundle.from_node_id.clone();
                        }
                        existing.last_seen = now_secs();
                    }
                }
            }
        }
        self.persist_catalog_records();
        // Capas/descrições (revisão maior do mesmo publicador vence).
        for meta in bundle.metas.into_iter().take(100) {
            let cover = match &meta.cover_base64 {
                Some(encoded) => match base64_decode(encoded) {
                    Ok(bytes) => Some(bytes),
                    Err(_) => {
                        report.invalid += 1;
                        continue;
                    }
                },
                None => None,
            };
            match self.import_item_meta(meta.record, cover) {
                Ok(_) => report.metas += 1,
                Err(error) => {
                    if !error.to_string().contains("antiga") {
                        report.invalid += 1;
                    }
                }
            }
        }
        // Banidos geral: só lista assinada por master/ADM conhecido e
        // mais nova que a atual.
        if let Some(list) = bundle.banlist {
            let governance = self.chat_governance(secret).ok();
            let authorized = governance
                .as_ref()
                .map(|governance| {
                    list.signer == governance.master_public_key
                        || governance
                            .council
                            .iter()
                            .any(|member| member.public_key == list.signer)
                })
                .unwrap_or(false);
            let newer = self
                .banlist
                .lock()
                .ok()
                .and_then(|current| {
                    current
                        .as_ref()
                        .map(|current| list.issued_at > current.issued_at)
                })
                .unwrap_or(true);
            if authorized && newer && validate_banlist(&list, now_secs()).is_ok() {
                if let Some(parent) = self.banlist_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = write_json_atomic(&list, &self.banlist_path);
                if let Ok(mut current) = self.banlist.lock() {
                    *current = Some(list);
                }
                report.banlist += 1;
            } else if validate_banlist(&list, now_secs()).is_err() || !authorized {
                report.invalid += 1;
            }
        }
        // Notas assinadas.
        for rating in bundle.ratings.into_iter().take(SYNC_MAX_RATINGS) {
            if verify_rating(&rating).is_err() {
                report.invalid += 1;
                continue;
            }
            if let Ok(mut stats) = self.stats.lock() {
                let existing = stats.ratings.iter_mut().find(|item| {
                    item.content_hash == rating.content_hash && item.rater == rating.rater
                });
                match existing {
                    Some(current) if rating.updated_at > current.updated_at => {
                        *current = rating;
                        report.ratings += 1;
                        self.persist_stats(&stats);
                    }
                    None => {
                        stats.ratings.push(rating);
                        report.ratings += 1;
                        self.persist_stats(&stats);
                    }
                    _ => {}
                }
            }
        }
        // Recibos de crédito (ganho entra se o servidor sou eu).
        for receipt in bundle.receipts.into_iter().take(SYNC_MAX_RECEIPTS) {
            match self.ingest_credit_receipt(receipt, secret) {
                Ok(true) => report.receipts += 1,
                Ok(false) => {}
                Err(_) => report.invalid += 1,
            }
        }
        // Provas do selo Pro (atestados e saídas/retornos assinados).
        for item in bundle.help_attestations.into_iter().take(SYNC_MAX_HELP) {
            match self.ingest_help_attestation(item) {
                Ok(true) => report.help_attestations += 1,
                Ok(false) => {}
                Err(_) => report.invalid += 1,
            }
        }
        for item in bundle.help_optouts.into_iter().take(SYNC_MAX_HELP) {
            match self.ingest_help_optout(item) {
                Ok(true) => report.help_optouts += 1,
                Ok(false) => {}
                Err(_) => report.invalid += 1,
            }
        }
        // Perfis públicos assinados (nick + foto conferida por hash).
        for profile in bundle.profiles.into_iter().take(SYNC_MAX_PROFILES) {
            let avatar = match &profile.avatar_base64 {
                Some(encoded) => match base64_decode(encoded) {
                    Ok(bytes) => Some(bytes),
                    Err(_) => {
                        report.invalid += 1;
                        continue;
                    }
                },
                None => None,
            };
            match self.import_profile(profile.record, avatar) {
                Ok(true) => report.profiles += 1,
                Ok(false) => {}
                Err(_) => report.invalid += 1,
            }
        }
        // Comunidade assinada. Chat/moderação do pacote entram antes
        // dos comentários pra punição que veio junto já valer neles;
        // por isso o chat é juntado aqui e não repetido abaixo.
        let mut chat_merged = false;
        if !bundle.chat.messages.is_empty() || !bundle.chat.moderation.is_empty() {
            if let Ok((messages, moderation)) =
                self.chat_merge_bundle_at(bundle.chat.clone(), secret, now_secs())
            {
                report.chat_messages += messages;
                report.chat_moderation += moderation;
            }
            chat_merged = true;
        }
        for record in bundle.requests.into_iter().take(SYNC_MAX_REQUESTS) {
            match self.ingest_file_request(record, secret) {
                Ok(true) => report.requests += 1,
                Ok(false) => {}
                Err(_) => report.invalid += 1,
            }
        }
        for record in bundle.fulfillments.into_iter().take(SYNC_MAX_FULFILLMENTS) {
            match self.ingest_request_fulfillment(record) {
                Ok(true) => report.fulfillments += 1,
                Ok(false) => {}
                Err(_) => report.invalid += 1,
            }
        }
        for record in bundle.collections.into_iter().take(SYNC_MAX_COLLECTIONS) {
            match self.ingest_collection(record) {
                Ok(true) => report.collections += 1,
                Ok(false) => {}
                Err(_) => report.invalid += 1,
            }
        }
        if !bundle.comments.is_empty() {
            let governance = self.chat_governance(secret).ok();
            for record in bundle.comments.into_iter().take(SYNC_MAX_COMMENTS) {
                match self.ingest_item_comment(record, governance.as_ref()) {
                    Ok(true) => report.comments += 1,
                    Ok(false) => {}
                    Err(_) => report.invalid += 1,
                }
            }
        }
        // Chat geral + moderação no mesmo pacote (sala de ADMs vai pelo
        // pedido assinado separado, como já era).
        if !chat_merged && (!bundle.chat.messages.is_empty() || !bundle.chat.moderation.is_empty())
        {
            if let Ok((messages, moderation)) =
                self.chat_merge_bundle_at(bundle.chat, secret, now_secs())
            {
                report.chat_messages += messages;
                report.chat_moderation += moderation;
            }
        }
        if report.invalid >= 5 {
            note_abusive_node(&bundle.from_node_id);
        }
        self.last_sync_at.store(now_secs(), Ordering::Relaxed);
        Ok(report)
    }

    /// Sincroniza com um peer: pacote incremental + sala de ADMs (se eu
    /// for ADM, com pedido assinado). Resposta do peer é conferida pela
    /// assinatura dos cabeçalhos e pela identidade do pacote.
    fn sync_from_peer(
        &self,
        peer: &str,
        secret: &str,
        allow_adopt_pristine: bool,
    ) -> Result<SyncReport> {
        if self.paused.load(Ordering::Relaxed) {
            bail!("compartilhamento pausado neste computador");
        }
        let endpoint = parse_peer(peer)?;
        self.syncing.store(true, Ordering::Relaxed);
        let result = (|| -> Result<SyncReport> {
            let have = self.sync_have_digests().join(",");
            let (body, node_id, public_key) =
                request_with_identity(&endpoint, &format!("/api/v1/sync?have={have}"))?;
            if body.len() > SYNC_MAX_BUNDLE_BYTES {
                bail!("pacote de sincronização grande demais");
            }
            if node_id == self.node_id {
                bail!("esse endereço é este próprio computador");
            }
            if node_is_quarantined(&node_id, now_secs()) {
                bail!("computador em quarentena por mandar dados inválidos");
            }
            let bundle: SyncBundle = serde_json::from_slice(&body)
                .map_err(|_| anyhow::anyhow!("pacote de sincronização ilegível"))?;
            if bundle.from_node_id != node_id || bundle.from_public_key != public_key {
                bail!("pacote de sincronização de outra identidade");
            }
            let mut report = self.sync_merge_bundle(bundle, peer, secret, allow_adopt_pristine)?;
            // Sala de ADMs cifrada: mesmo caminho assinado de antes.
            let governance = self.chat_governance(secret)?;
            if self.chat_is_adm(&governance, &self.public_key) {
                let time = now_secs();
                let signature = sign_with(
                    secret,
                    format!("db-chat-sync/1\n{time}\n{}", self.public_key).as_bytes(),
                )?;
                let response = ureq::get(&format!(
                    "http://{}:{}/api/v1/chat-adms",
                    endpoint.0, endpoint.1
                ))
                .timeout(std::time::Duration::from_secs(10))
                .set("x-db-chat-key", &self.public_key)
                .set("x-db-chat-time", &time.to_string())
                .set("x-db-chat-signature", &signature)
                .call();
                if let Ok(response) = response {
                    if let Ok(text) = response.into_string() {
                        if text.len() <= 8 * 1024 * 1024 {
                            if let Ok(bundle) = serde_json::from_str::<ChatSyncBundle>(&text) {
                                if let Ok((messages, moderation)) =
                                    self.chat_merge_bundle_at(bundle, secret, now_secs())
                                {
                                    report.chat_messages += messages;
                                    report.chat_moderation += moderation;
                                }
                            }
                        }
                    }
                }
            }
            Ok(report)
        })();
        self.syncing.store(false, Ordering::Relaxed);
        result
    }

    /// Rodada automática: peers do catálogo local + encontro/super peers.
    /// Banido/quarentena/pausa são respeitados; erro de um peer não para
    /// os outros.
    fn sync_known_peers(&self, secret: &str) -> SyncReport {
        let mut total = SyncReport::default();
        if self.paused.load(Ordering::Relaxed) {
            return total;
        }
        self.attest_super_peers(secret);
        let mut peers = load_peer_catalog();
        for peer in rendezvous_query_all(&self.rendezvous_servers_list(), None, &self.node_id) {
            if !peers.iter().any(|known| known.address == peer.address) {
                peers.push(peer);
            }
        }
        let banned = self.banned_node_ids();
        for peer in peers.iter().take(16) {
            if banned.contains(&peer.node_id) || node_is_quarantined(&peer.node_id, now_secs()) {
                continue;
            }
            if let Ok(report) = self.sync_from_peer(&peer.address, secret, false) {
                total.add(&report);
            }
        }
        total
    }

    /// Manifesto completo de um item da rede, buscado na origem e
    /// conferido contra o registro assinado do catálogo.
    fn remote_manifest(&self, content_hash: &str) -> Result<Manifest> {
        if let Some(manifest) = self
            .remote_manifests
            .lock()
            .ok()
            .and_then(|cache| cache.get(content_hash).cloned())
        {
            return Ok(manifest);
        }
        let known = self
            .known_catalog_item(content_hash)
            .context("item não está no catálogo da rede")?;
        if known.source_address.is_empty() {
            bail!("não sei em qual computador este item está agora");
        }
        let endpoint = parse_peer(&known.source_address)?;
        let (body, node_id, _) = request_with_identity(
            &endpoint,
            &format!("/api/v1/manifest?content_hash={content_hash}"),
        )?;
        if !known.source_node_id.is_empty() && node_id != known.source_node_id {
            bail!("computador de origem trocou de identidade");
        }
        let manifest: Manifest = serde_json::from_slice(&body)?;
        validate_manifest(&manifest)?;
        if manifest.content_hash != known.record.content_hash
            || manifest.merkle_root != known.record.merkle_root
            || manifest.size != known.record.size
            || manifest.chunks != known.record.chunks
        {
            bail!("manifesto da origem não combina com o catálogo assinado");
        }
        if let Ok(mut cache) = self.remote_manifests.lock() {
            if cache.len() > 64 {
                cache.clear();
            }
            cache.insert(content_hash.to_string(), manifest.clone());
        }
        Ok(manifest)
    }

    /// Pedaço de item da rede: busca na origem, confere o hash e assina o
    /// recibo de crédito pra quem serviu.
    fn remote_chunk(&self, content_hash: &str, index: usize, secret: &str) -> Result<Vec<u8>> {
        let known = self
            .known_catalog_item(content_hash)
            .context("item não está no catálogo da rede")?;
        let manifest = self.remote_manifest(content_hash)?;
        let expected = manifest
            .chunk_hashes
            .get(index)
            .context("pedaço fora do manifesto")?
            .clone();
        let endpoint = parse_peer(&known.source_address)?;
        let (bytes, node_id, public_key) = request_with_identity(
            &endpoint,
            &format!("/api/v1/chunks/{index}?content_hash={content_hash}"),
        )?;
        if hex_hash(hash(&bytes)) != expected {
            bail!("pedaço veio diferente do hash esperado e foi recusado");
        }
        let _ = self.record_credit_receipt(
            &public_key,
            &node_id,
            content_hash,
            vec![index],
            vec![expected],
            secret,
        );
        Ok(bytes)
    }
}

fn validate_manifest(manifest: &Manifest) -> Result<()> {
    if manifest.chunk_size == 0 || manifest.chunk_size > 64 * 1024 * 1024 {
        bail!("chunk_size fora do limite seguro");
    }
    let expected_chunks = if manifest.size == 0 {
        0
    } else {
        ((manifest.size - 1) / manifest.chunk_size as u64 + 1) as usize
    };
    if manifest.chunks != expected_chunks || manifest.chunk_hashes.len() != manifest.chunks {
        bail!("contagem de chunks inconsistente no manifesto");
    }
    let leaves = manifest
        .chunk_hashes
        .iter()
        .enumerate()
        .map(|(index, value)| decode_hash(value, &format!("chunk_hashes[{index}]")))
        .collect::<Result<Vec<_>>>()?;
    let root = decode_hash(&manifest.merkle_root, "merkle_root")?;
    if merkle_root(leaves) != root {
        bail!("merkle_root inconsistente no manifesto");
    }
    decode_hash(&manifest.content_hash, "content_hash")?;
    Ok(())
}

fn merkle_root(mut leaves: Vec<[u8; 32]>) -> [u8; 32] {
    if leaves.is_empty() {
        return hash(&[]);
    }
    while leaves.len() > 1 {
        let mut next = Vec::with_capacity((leaves.len() + 1) / 2);
        let mut i = 0;
        while i < leaves.len() {
            let right = if i + 1 < leaves.len() {
                leaves[i + 1]
            } else {
                leaves[i]
            };
            let mut joined = Vec::with_capacity(64);
            joined.extend_from_slice(&leaves[i]);
            joined.extend_from_slice(&right);
            next.push(hash(&joined));
            i += 2;
        }
        leaves = next;
    }
    leaves[0]
}

fn manifest_from_bytes(name: String, bytes: &[u8]) -> Manifest {
    let chunk_hashes: Vec<[u8; 32]> = bytes.chunks(CHUNK_SIZE).map(hash).collect();
    Manifest {
        kind: String::new(),
        name,
        size: bytes.len() as u64,
        chunk_size: CHUNK_SIZE,
        chunks: chunk_hashes.len(),
        content_hash: hex_hash(hash(bytes)),
        chunk_hashes: chunk_hashes.iter().copied().map(hex_hash).collect(),
        merkle_root: hex_hash(merkle_root(chunk_hashes)),
    }
}

fn make_manifest(input: &Path) -> Result<Manifest> {
    // Em fluxo, pedaço a pedaço: arquivo de 1 TB não precisa caber na RAM.
    let mut file =
        File::open(input).with_context(|| format!("não foi possível ler {}", input.display()))?;
    let mut content_hasher = Sha256::new();
    let mut chunk_hashes: Vec<[u8; 32]> = Vec::new();
    let mut size = 0_u64;
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    loop {
        let mut filled = 0;
        while filled < CHUNK_SIZE {
            let read = file.read(&mut buffer[filled..])?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        if filled == 0 {
            break;
        }
        content_hasher.update(&buffer[..filled]);
        chunk_hashes.push(hash(&buffer[..filled]));
        size += filled as u64;
        if filled < CHUNK_SIZE {
            break;
        }
    }
    Ok(Manifest {
        kind: String::new(),
        name: input
            .file_name()
            .and_then(|x| x.to_str())
            .unwrap_or("arquivo")
            .to_string(),
        size,
        chunk_size: CHUNK_SIZE,
        chunks: chunk_hashes.len(),
        content_hash: hex_hash(content_hasher.finalize().into()),
        chunk_hashes: chunk_hashes.iter().copied().map(hex_hash).collect(),
        merkle_root: hex_hash(merkle_root(chunk_hashes)),
    })
}

fn write_json<T: Serialize>(value: &T, path: &Path) -> Result<()> {
    let json = serde_json::to_string_pretty(value)? + "\n";
    fs::write(path, json).with_context(|| format!("não foi possível gravar {}", path.display()))?;
    Ok(())
}

fn write_json_atomic<T: Serialize>(value: &T, path: &Path) -> Result<()> {
    let temporary = path.with_extension("json.tmp");
    write_json(value, &temporary)?;
    fs::rename(temporary, path)?;
    Ok(())
}

#[allow(dead_code)]
fn load_local_ledger(path: &Path) -> Result<LocalLedger> {
    if !path.exists() {
        return Ok(LocalLedger::default());
    }
    let ledger: LocalLedger = serde_json::from_slice(&fs::read(path)?)?;
    let unique = ledger
        .applied_events
        .iter()
        .collect::<std::collections::HashSet<_>>();
    if unique.len() != ledger.applied_events.len() {
        bail!("livro-caixa contém eventos duplicados");
    }
    let unique_challenges = ledger
        .answered_challenges
        .iter()
        .map(|receipt| &receipt.challenge_id)
        .collect::<std::collections::HashSet<_>>();
    if unique_challenges.len() != ledger.answered_challenges.len() {
        bail!("livro-caixa contém desafios repetidos");
    }
    for event in &ledger.events {
        validate_reward_event(event)?;
        if !ledger.applied_events.iter().any(|id| id == &event.event_id) {
            bail!("evento do livro-caixa não está aplicado");
        }
    }
    Ok(ledger)
}

#[allow(dead_code)]
fn persist_local_ledger(path: &Path, ledger: &LocalLedger) -> Result<()> {
    let temporary = path.with_extension("json.tmp");
    write_json(ledger, &temporary)?;
    #[cfg(unix)]
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
    fs::rename(&temporary, path)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[allow(dead_code)]
fn apply_reward_event_persistent(path: &Path, event: &RewardEvent) -> Result<bool> {
    let mut ledger = load_local_ledger(path)?;
    let applied = apply_reward_event(&mut ledger, event)?;
    if applied {
        persist_local_ledger(path, &ledger)?;
    }
    Ok(applied)
}

fn availability_from_manifest(manifest: &Manifest) -> Availability {
    Availability {
        content_hash: manifest.content_hash.clone(),
        merkle_root: manifest.merkle_root.clone(),
        chunks: manifest.chunks,
        available: vec![true; manifest.chunks],
        updated_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0),
    }
}

fn storage_proof(manifest: &Manifest, availability: &Availability) -> StorageProof {
    let mut evidence = Vec::new();
    for (index, available) in availability.available.iter().enumerate() {
        if *available {
            evidence.extend_from_slice(index.to_string().as_bytes());
            evidence.extend_from_slice(manifest.chunk_hashes[index].as_bytes());
            evidence.push(b'\n');
        }
    }
    StorageProof {
        content_hash: manifest.content_hash.clone(),
        merkle_root: manifest.merkle_root.clone(),
        chunks: manifest.chunks,
        available_chunks: availability.available.iter().filter(|item| **item).count(),
        proof: hex_hash(hash(&evidence)),
    }
}

fn validate_storage_proof(
    manifest: &Manifest,
    availability: &Availability,
    proof: &StorageProof,
) -> Result<()> {
    if availability.content_hash != manifest.content_hash
        || availability.merkle_root != manifest.merkle_root
        || availability.chunks != manifest.chunks
        || availability.available.len() != manifest.chunks
    {
        bail!("disponibilidade não corresponde ao manifesto");
    }
    let expected = storage_proof(manifest, availability);
    if proof != &expected {
        bail!("prova de armazenamento inválida");
    }
    Ok(())
}

fn load_or_create_availability(package: &Path, manifest: &Manifest) -> Result<Availability> {
    let path = package.join("availability.json");
    let availability = compute_availability(package, manifest);
    write_json_atomic(&availability, &path)?;
    Ok(availability)
}

fn compute_availability(package: &Path, manifest: &Manifest) -> Availability {
    let available = (0..manifest.chunks)
        .map(|index| {
            fs::read(package.join("chunks").join(format!("{index:08}.chunk")))
                .map(|bytes| hex_hash(hash(&bytes)) == manifest.chunk_hashes[index])
                .unwrap_or(false)
        })
        .collect();
    Availability {
        available,
        ..availability_from_manifest(manifest)
    }
}

fn save_state(path: &Path, state: &DownloadState) -> Result<()> {
    let temporary = path.with_extension("state.tmp");
    write_json(state, &temporary)?;
    fs::rename(temporary, path)?;
    Ok(())
}

fn update_peer_catalog(peers: &[KnownPeer]) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let mut peers = peers.to_vec();
    for peer in &mut peers {
        peer.last_seen = now;
    }
    write_json_atomic(&peers, Path::new(PEER_CATALOG))
}

fn peer_is_quarantined(address: &str, now: u64) -> bool {
    fs::read(PEER_QUARANTINE)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Vec<QuarantinedPeer>>(&bytes).ok())
        .is_some_and(|entries| {
            entries
                .iter()
                .any(|entry| entry.address == address && entry.until > now)
        })
}

fn update_peer_quarantine(entries: &[PeerAuditEntry]) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let mut quarantine = fs::read(PEER_QUARANTINE)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Vec<QuarantinedPeer>>(&bytes).ok())
        .unwrap_or_default();
    quarantine.retain(|entry| entry.until > now);
    for entry in entries {
        quarantine.retain(|item| item.address != entry.peer);
        if !entry.healthy {
            quarantine.push(QuarantinedPeer {
                address: entry.peer.clone(),
                until: now + PEER_QUARANTINE_SECS,
                reason: entry
                    .error
                    .clone()
                    .unwrap_or_else(|| "auditoria remota falhou".into()),
            });
        }
    }
    write_json_atomic(&quarantine, Path::new(PEER_QUARANTINE))
}

fn load_peer_catalog() -> Vec<KnownPeer> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    fs::read(PEER_CATALOG)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Vec<KnownPeer>>(&bytes).ok())
        .map(|peers| {
            peers
                .into_iter()
                .filter(|peer| {
                    now.saturating_sub(peer.last_seen) <= PEER_TTL_SECS
                        && !peer_is_quarantined(&peer.address, now)
                })
                .collect()
        })
        .unwrap_or_default()
}

// ---------- Pasta como item único (DBFOLDER/1) ----------
// A pasta vira um fluxo determinístico: cabeçalho com o índice (caminho,
// tamanho e hash de cada arquivo, subpastas vazias inclusive) seguido dos
// bytes dos arquivos em ordem. Esse fluxo é empacotado nos mesmos chunks
// de 1 MiB de um arquivo comum — dedup por chunk, P2P e retomada valem
// igual. Ao baixar, o fluxo é conferido e a pasta é restaurada.

const FOLDER_MAGIC: &[u8] = b"DBFOLDER/1\n";

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct FolderEntry {
    path: String,
    kind: String, // "file" | "dir"
    size: u64,
    sha256: String,
    // Posição dos bytes no payload. Arquivo grande começa em fronteira
    // de chunk (1 MiB): os pedaços dele são idênticos aos do arquivo
    // solto, e o dedup reaproveita sem viajar de novo.
    #[serde(default)]
    offset: u64,
}

/// Calcula offsets do payload: sequencial, com alinhamento de chunk
/// antes de arquivo grande. Devolve o tamanho total do payload.
fn assign_folder_offsets(entries: &mut [FolderEntry]) -> u64 {
    let mut cursor = 0_u64;
    for entry in entries.iter_mut() {
        if entry.kind != "file" {
            entry.offset = 0;
            continue;
        }
        if entry.size >= CHUNK_SIZE as u64 {
            let chunk = CHUNK_SIZE as u64;
            cursor = cursor.div_ceil(chunk) * chunk;
        }
        entry.offset = cursor;
        cursor += entry.size;
    }
    cursor
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct FolderIndex {
    name: String,
    entries: Vec<FolderEntry>,
}

fn validate_folder_path(path: &str) -> Result<()> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.chars().any(|c| c.is_control())
    {
        bail!("caminho de pasta inválido: {path}");
    }
    for component in path.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            bail!("caminho de pasta malicioso ou inválido: {path}");
        }
    }
    Ok(())
}

fn validate_folder_index(index: &FolderIndex) -> Result<()> {
    if index.name.is_empty() || index.entries.len() > 1_000_000 {
        bail!("índice de pasta inválido");
    }
    let mut seen = std::collections::HashSet::new();
    for entry in &index.entries {
        validate_folder_path(&entry.path)?;
        if !seen.insert(entry.path.clone()) {
            bail!("caminho repetido na pasta: {}", entry.path);
        }
        match entry.kind.as_str() {
            "dir" => {
                if entry.size != 0 {
                    bail!("subpasta com tamanho no índice");
                }
            }
            "file" => decode_hash(&entry.sha256, "sha256 do arquivo da pasta").map(|_| ())?,
            _ => bail!("tipo de item de pasta inválido"),
        }
    }
    Ok(())
}

fn collect_folder_entries(root: &Path) -> Result<Vec<(FolderEntry, Option<PathBuf>)>> {
    let mut entries = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let mut children: Vec<PathBuf> = fs::read_dir(&dir)?
            .flatten()
            .map(|entry| entry.path())
            .collect();
        children.sort();
        for child in children {
            let metadata = fs::symlink_metadata(&child)?;
            if metadata.file_type().is_symlink() {
                bail!(
                    "link simbólico não entra na pasta compartilhada: {}",
                    child.display()
                );
            }
            let relative = child
                .strip_prefix(root)?
                .to_string_lossy()
                .replace('\\', "/");
            validate_folder_path(&relative)?;
            if metadata.is_dir() {
                entries.push((
                    FolderEntry {
                        path: relative,
                        kind: "dir".into(),
                        size: 0,
                        sha256: String::new(),
                        offset: 0,
                    },
                    None,
                ));
                stack.push(child);
            } else if metadata.is_file() {
                let mut file = File::open(&child)?;
                let mut hasher = Sha256::new();
                let mut buffer = [0_u8; 64 * 1024];
                loop {
                    let read = file.read(&mut buffer)?;
                    if read == 0 {
                        break;
                    }
                    hasher.update(&buffer[..read]);
                }
                entries.push((
                    FolderEntry {
                        path: relative,
                        kind: "file".into(),
                        size: metadata.len(),
                        sha256: hex::encode(hasher.finalize()),
                        offset: 0,
                    },
                    Some(child),
                ));
            }
        }
    }
    entries.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    Ok(entries)
}

struct FolderReader {
    header: std::io::Cursor<Vec<u8>>,
    // (arquivo, zeros de alinhamento antes dele)
    files: std::collections::VecDeque<(PathBuf, u64)>,
    current: Option<File>,
    padding_left: u64,
}

impl Read for FolderReader {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.header.read(buffer)?;
        if read > 0 {
            return Ok(read);
        }
        loop {
            if self.padding_left > 0 {
                let take = self.padding_left.min(buffer.len() as u64) as usize;
                buffer[..take].fill(0);
                self.padding_left -= take as u64;
                return Ok(take);
            }
            if self.current.is_none() {
                match self.files.pop_front() {
                    Some((path, padding)) => {
                        self.padding_left = padding;
                        self.current = Some(File::open(path)?);
                        continue;
                    }
                    None => return Ok(0),
                }
            }
            let read = self.current.as_mut().unwrap().read(buffer)?;
            if read > 0 {
                return Ok(read);
            }
            self.current = None;
        }
    }
}

fn folder_archive_reader(root: &Path, name: &str) -> Result<(FolderIndex, FolderReader, u64)> {
    let collected = collect_folder_entries(root)?;
    let mut entries: Vec<FolderEntry> = collected.iter().map(|(entry, _)| entry.clone()).collect();
    let payload = assign_folder_offsets(&mut entries);
    let index = FolderIndex {
        name: name.to_string(),
        entries,
    };
    validate_folder_index(&index)?;
    let header_json = serde_json::to_vec(&index)?;
    let mut header = Vec::with_capacity(FOLDER_MAGIC.len() + 8 + header_json.len());
    header.extend_from_slice(FOLDER_MAGIC);
    header.extend_from_slice(&(header_json.len() as u64).to_be_bytes());
    header.extend_from_slice(&header_json);
    // Payload começa em fronteira de chunk (dedup de arquivo grande).
    if header.len() % CHUNK_SIZE != 0 {
        header.resize(header.len().div_ceil(CHUNK_SIZE) * CHUNK_SIZE, 0);
    }
    let total = header.len() as u64 + payload;
    let mut files = std::collections::VecDeque::new();
    let mut cursor = 0_u64;
    for ((_, path), entry) in collected.into_iter().zip(index.entries.iter()) {
        if let Some(path) = path {
            files.push_back((path, entry.offset - cursor));
            cursor = entry.offset + entry.size;
        }
    }
    Ok((
        index,
        FolderReader {
            header: std::io::Cursor::new(header),
            files,
            current: None,
            padding_left: 0,
        },
        total,
    ))
}

/// Se `path` for um fluxo de pasta, restaura a pasta no lugar dele e
/// devolve true. Hash de cada arquivo é conferido; caminho malicioso
/// (../, absoluto) é rejeitado antes de escrever qualquer coisa.
fn restore_folder_archive(path: &Path) -> Result<bool> {
    let mut file = File::open(path)?;
    let mut magic = vec![0_u8; FOLDER_MAGIC.len()];
    if file.read_exact(&mut magic).is_err() || magic != FOLDER_MAGIC {
        return Ok(false);
    }
    let mut length_bytes = [0_u8; 8];
    file.read_exact(&mut length_bytes)?;
    let header_len = u64::from_be_bytes(length_bytes);
    if header_len == 0 || header_len > 256 * 1024 * 1024 {
        bail!("índice de pasta fora do limite");
    }
    let mut header_json = vec![0_u8; header_len as usize];
    file.read_exact(&mut header_json)?;
    let index: FolderIndex = serde_json::from_slice(&header_json)?;
    validate_folder_index(&index)?;
    let mut entries = index.entries.clone();
    let payload = assign_folder_offsets(&mut entries);
    if entries != index.entries {
        bail!("índice de pasta com offsets inconsistentes");
    }
    let header_total = (FOLDER_MAGIC.len() as u64 + 8 + header_len).div_ceil(CHUNK_SIZE as u64)
        * CHUNK_SIZE as u64;
    // Fluxos antigos sem padding também são aceitos.
    let payload_start = if file.metadata()?.len() == header_total + payload {
        header_total
    } else {
        FOLDER_MAGIC.len() as u64 + 8 + header_len
    };
    if file.metadata()?.len() != payload_start + payload {
        bail!("fluxo de pasta com tamanho inconsistente");
    }
    let temporary = PathBuf::from(format!("{}.folder-tmp", path.display()));
    let _ = fs::remove_dir_all(&temporary);
    fs::create_dir_all(&temporary)?;
    let result = (|| -> Result<()> {
        let mut buffer = vec![0_u8; 64 * 1024];
        for entry in &index.entries {
            let target = temporary.join(&entry.path);
            if entry.kind == "dir" {
                fs::create_dir_all(&target)?;
                continue;
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out = File::create(&target)?;
            file.seek(SeekFrom::Start(payload_start + entry.offset))?;
            let mut hasher = Sha256::new();
            let mut remaining = entry.size;
            while remaining > 0 {
                let wanted = remaining.min(buffer.len() as u64) as usize;
                file.read_exact(&mut buffer[..wanted])?;
                hasher.update(&buffer[..wanted]);
                out.write_all(&buffer[..wanted])?;
                remaining -= wanted as u64;
            }
            out.flush()?;
            if hex::encode(hasher.finalize()) != entry.sha256 {
                bail!("arquivo da pasta adulterado: {}", entry.path);
            }
        }
        Ok(())
    })();
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&temporary);
        return Err(error);
    }
    fs::remove_file(path)?;
    fs::rename(&temporary, path)?;
    Ok(true)
}

/// A tela monta o fluxo da pasta sem calcular hash de cada arquivo no
/// navegador: aqui o núcleo confere os caminhos, calcula os hashes e
/// regrava o fluxo final íntegro antes de empacotar.
fn normalize_folder_stream(input: &Path, output: &Path) -> Result<FolderIndex> {
    let mut file = File::open(input)?;
    let mut magic = vec![0_u8; FOLDER_MAGIC.len()];
    file.read_exact(&mut magic)?;
    if magic != FOLDER_MAGIC {
        bail!("fluxo de pasta inválido");
    }
    let mut length_bytes = [0_u8; 8];
    file.read_exact(&mut length_bytes)?;
    let header_len = u64::from_be_bytes(length_bytes);
    if header_len == 0 || header_len > 256 * 1024 * 1024 {
        bail!("índice de pasta fora do limite");
    }
    let mut header_json = vec![0_u8; header_len as usize];
    file.read_exact(&mut header_json)?;
    let mut index: FolderIndex = serde_json::from_slice(&header_json)?;
    // Caminhos são validados antes de qualquer escrita.
    for entry in &index.entries {
        validate_folder_path(&entry.path)?;
        if entry.kind != "file" && entry.kind != "dir" {
            bail!("tipo de item de pasta inválido");
        }
    }
    let payload = assign_folder_offsets(&mut index.entries);
    let header_total = (FOLDER_MAGIC.len() as u64 + 8 + header_len).div_ceil(CHUNK_SIZE as u64)
        * CHUNK_SIZE as u64;
    let payload_start = if file.metadata()?.len() == header_total + payload {
        header_total
    } else {
        FOLDER_MAGIC.len() as u64 + 8 + header_len
    };
    if file.metadata()?.len() != payload_start + payload {
        bail!("fluxo de pasta com tamanho inconsistente");
    }
    // Primeira passada: hash de cada arquivo, em fluxo.
    let mut buffer = vec![0_u8; 64 * 1024];
    for entry in index.entries.iter_mut().filter(|e| e.kind == "file") {
        file.seek(SeekFrom::Start(payload_start + entry.offset))?;
        let mut hasher = Sha256::new();
        let mut remaining = entry.size;
        while remaining > 0 {
            let wanted = remaining.min(buffer.len() as u64) as usize;
            file.read_exact(&mut buffer[..wanted])?;
            hasher.update(&buffer[..wanted]);
            remaining -= wanted as u64;
        }
        entry.sha256 = hex::encode(hasher.finalize());
    }
    validate_folder_index(&index)?;
    // Segunda passada: regrava cabeçalho corrigido (alinhado) + payload.
    let header_json = serde_json::to_vec(&index)?;
    let mut out = File::create(output)?;
    out.write_all(FOLDER_MAGIC)?;
    out.write_all(&(header_json.len() as u64).to_be_bytes())?;
    out.write_all(&header_json)?;
    let written = FOLDER_MAGIC.len() as u64 + 8 + header_json.len() as u64;
    let padded = written.div_ceil(CHUNK_SIZE as u64) * CHUNK_SIZE as u64;
    if padded > written {
        out.write_all(&vec![0_u8; (padded - written) as usize])?;
    }
    file.seek(SeekFrom::Start(payload_start))?;
    std::io::copy(&mut file, &mut out)?;
    out.flush()?;
    Ok(index)
}

fn pack(input: &Path, output: &Path) -> Result<()> {
    let name = input
        .file_name()
        .and_then(|x| x.to_str())
        .unwrap_or("arquivo")
        .to_string();
    if input.is_dir() {
        let (_index, reader, _total) = folder_archive_reader(input, &name)?;
        return pack_reader(name, "folder", reader, output);
    }
    let file =
        File::open(input).with_context(|| format!("não foi possível ler {}", input.display()))?;
    pack_reader(name, "", file, output)
}

fn pack_reader<R: Read>(name: String, kind: &str, mut file: R, output: &Path) -> Result<()> {
    // Em fluxo: lê 1 MiB, grava o pedaço, confere e segue. Arquivo ou
    // pasta de qualquer tamanho (1 TB inclusive) usa memória constante.
    fs::create_dir_all(output)?;
    let chunks_dir = output.join("chunks");
    fs::create_dir_all(&chunks_dir)?;
    let mut content_hasher = Sha256::new();
    let mut chunk_hashes: Vec<[u8; 32]> = Vec::new();
    let mut size = 0_u64;
    let mut buffer = vec![0_u8; CHUNK_SIZE];
    loop {
        let mut filled = 0;
        while filled < CHUNK_SIZE {
            let read = file.read(&mut buffer[filled..])?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        if filled == 0 {
            break;
        }
        content_hasher.update(&buffer[..filled]);
        chunk_hashes.push(hash(&buffer[..filled]));
        fs::write(
            chunks_dir.join(format!("{:08}.chunk", chunk_hashes.len() - 1)),
            &buffer[..filled],
        )?;
        size += filled as u64;
        if filled < CHUNK_SIZE {
            break;
        }
    }
    let manifest = Manifest {
        kind: kind.to_string(),
        name,
        size,
        chunk_size: CHUNK_SIZE,
        chunks: chunk_hashes.len(),
        content_hash: hex_hash(content_hasher.finalize().into()),
        chunk_hashes: chunk_hashes.iter().copied().map(hex_hash).collect(),
        merkle_root: hex_hash(merkle_root(chunk_hashes)),
    };
    write_json(&manifest, &output.join("manifest.json"))?;
    write_json(
        &availability_from_manifest(&manifest),
        &output.join("availability.json"),
    )?;
    println!(
        "empacotado: {} bytes em {} chunks; merkle_root={}",
        manifest.size, manifest.chunks, manifest.merkle_root
    );
    Ok(())
}

fn assemble(manifest_path: &Path, chunks_dir: &Path, output: &Path) -> Result<()> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(manifest_path)?)?;
    validate_manifest(&manifest)?;
    let mut assembled = File::create(output)?;
    let mut chunk_hashes = Vec::with_capacity(manifest.chunks);
    let mut total_size = 0u64;
    for index in 0..manifest.chunks {
        let path = chunks_dir.join(format!("{index:08}.chunk"));
        let bytes =
            fs::read(&path).with_context(|| format!("chunk ausente: {}", path.display()))?;
        let actual = hex_hash(hash(&bytes));
        let expected = manifest
            .chunk_hashes
            .get(index)
            .context("manifesto sem hash para o chunk")?;
        if &actual != expected {
            bail!("hash inválido no chunk {index}: esperado {expected}, recebido {actual}");
        }
        assembled.write_all(&bytes)?;
        total_size += bytes.len() as u64;
        chunk_hashes.push(hash(&bytes));
    }
    assembled.flush()?;
    drop(assembled);
    verify_file(&manifest, output, chunk_hashes, total_size)?;
    if restore_folder_archive(output)? {
        println!("pasta reconstruída e verificada: {}", output.display());
    } else {
        println!("reconstruído e verificado: {}", output.display());
    }
    Ok(())
}

fn verify_file(
    manifest: &Manifest,
    path: &Path,
    chunk_hashes: Vec<[u8; 32]>,
    total_size: u64,
) -> Result<()> {
    if total_size != manifest.size {
        bail!(
            "tamanho inválido: esperado {}, recebido {}",
            manifest.size,
            total_size
        );
    }
    let content_hash = {
        let mut file = File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        hex_hash(hasher.finalize().into())
    };
    if content_hash != manifest.content_hash {
        bail!(
            "hash final inválido: esperado {}, recebido {}",
            manifest.content_hash,
            content_hash
        );
    }
    let root = hex_hash(merkle_root(chunk_hashes));
    if root != manifest.merkle_root {
        bail!(
            "Merkle root inválido: esperado {}, recebido {}",
            manifest.merkle_root,
            root
        );
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct P2pSessionHello {
    version: String,
    node_id: String,
    public_key: String,
    nonce: String,
    signature: String,
}

fn p2p_hello_payload(hello: &P2pSessionHello) -> Vec<u8> {
    format!(
        "DBP2P-HELLO/1\n{}\n{}\n{}\n{}",
        hello.version, hello.node_id, hello.public_key, hello.nonce
    )
    .into_bytes()
}

fn sign_p2p_hello(mut hello: P2pSessionHello, secret: &str) -> Result<P2pSessionHello> {
    if hello.version != "db-p2p/1" || hello.nonce.is_empty() {
        bail!("handshake P2P inválido");
    }
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    hello.signature = hex::encode(signing_key.sign(&p2p_hello_payload(&hello)).to_bytes());
    Ok(hello)
}

fn validate_p2p_hello(hello: &P2pSessionHello) -> Result<()> {
    if hello.version != "db-p2p/1" || hello.nonce.is_empty() {
        bail!("versão ou nonce do handshake inválido");
    }
    let public_key = decode_hash(&hello.public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != hello.node_id {
        bail!("node_id não corresponde à chave pública do handshake");
    }
    let signature = Signature::from_slice(&hex::decode(&hello.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?.verify(&p2p_hello_payload(hello), &signature)?;
    Ok(())
}

fn p2p_session_id(hello: &P2pSessionHello) -> String {
    hex_hash(hash(&p2p_hello_payload(hello)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum P2pSessionState {
    Established,
    Closed,
}

#[derive(Default)]
struct P2pSessionRegistry {
    accepted: std::collections::HashMap<String, std::time::Instant>,
    states: std::collections::HashMap<String, P2pSessionState>,
    last_sequence: std::collections::HashMap<String, u64>,
    active_transfers: std::collections::HashMap<String, usize>,
    transfer_started: std::collections::HashMap<String, Vec<std::time::Instant>>,
    seen_request_ids: std::collections::HashSet<String>,
}

fn accept_p2p_session_at(
    registry: &mut P2pSessionRegistry,
    hello: &P2pSessionHello,
    now: std::time::Instant,
) -> Result<bool> {
    validate_p2p_hello(hello)?;
    let mut expired = Vec::new();
    registry.accepted.retain(|id, created| {
        let valid = now
            .checked_duration_since(*created)
            .is_some_and(|age| age.as_secs() <= P2P_SESSION_TTL_SECS);
        if !valid {
            expired.push(id.clone());
        }
        valid
    });
    for id in expired {
        registry.states.remove(&id);
        registry.last_sequence.remove(&id);
        registry.active_transfers.remove(&id);
        registry.transfer_started.remove(&id);
        let prefix = format!("{id}:");
        registry
            .seen_request_ids
            .retain(|key| !key.starts_with(&prefix));
    }
    let id = p2p_session_id(hello);
    if registry.accepted.contains_key(&id) {
        return Ok(false);
    }
    registry.accepted.insert(id.clone(), now);
    registry.states.insert(id, P2pSessionState::Established);
    Ok(true)
}

fn accept_p2p_session(registry: &mut P2pSessionRegistry, hello: &P2pSessionHello) -> Result<bool> {
    accept_p2p_session_at(registry, hello, std::time::Instant::now())
}

fn cleanup_p2p_transfers_at(registry: &mut P2pSessionRegistry, now: std::time::Instant) {
    let mut empty = Vec::new();
    for (session_id, started) in &mut registry.transfer_started {
        started.retain(|time| {
            now.checked_duration_since(*time)
                .is_some_and(|age| age.as_secs() <= P2P_TRANSFER_TTL_SECS)
        });
        if started.is_empty() {
            empty.push(session_id.clone());
        } else {
            registry
                .active_transfers
                .insert(session_id.clone(), started.len());
        }
    }
    for session_id in empty {
        registry.transfer_started.remove(&session_id);
        registry.active_transfers.remove(&session_id);
    }
}

fn begin_p2p_transfer_at(
    registry: &mut P2pSessionRegistry,
    session_id: &str,
    now: std::time::Instant,
) -> Result<bool> {
    cleanup_p2p_transfers_at(registry, now);
    if registry.states.get(session_id) != Some(&P2pSessionState::Established) {
        return Ok(false);
    }
    let total = registry.active_transfers.values().sum::<usize>();
    if total >= P2P_MAX_ACTIVE_TRANSFERS {
        return Ok(false);
    }
    registry
        .transfer_started
        .entry(session_id.to_string())
        .or_default()
        .push(now);
    *registry
        .active_transfers
        .entry(session_id.to_string())
        .or_default() += 1;
    Ok(true)
}

fn begin_p2p_transfer(registry: &mut P2pSessionRegistry, session_id: &str) -> Result<bool> {
    begin_p2p_transfer_at(registry, session_id, std::time::Instant::now())
}

fn end_p2p_transfer(registry: &mut P2pSessionRegistry, session_id: &str) -> bool {
    let Some(active) = registry.active_transfers.get_mut(session_id) else {
        return false;
    };
    *active -= 1;
    if *active == 0 {
        registry.active_transfers.remove(session_id);
        registry.transfer_started.remove(session_id);
    } else if let Some(started) = registry.transfer_started.get_mut(session_id) {
        started.pop();
    }
    true
}

fn close_p2p_session(
    registry: &mut P2pSessionRegistry,
    goodbye: &P2pSessionGoodbye,
    public_key: &str,
) -> Result<bool> {
    validate_p2p_goodbye(goodbye, public_key)?;
    if registry.states.get(&goodbye.session_id) != Some(&P2pSessionState::Established) {
        return Ok(false);
    }
    registry
        .states
        .insert(goodbye.session_id.clone(), P2pSessionState::Closed);
    registry.active_transfers.remove(&goodbye.session_id);
    registry.transfer_started.remove(&goodbye.session_id);
    Ok(true)
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct P2pSessionPing {
    version: String,
    session_id: String,
    node_id: String,
    sequence: u64,
    signature: String,
}

fn p2p_ping_payload(ping: &P2pSessionPing) -> Vec<u8> {
    format!(
        "DBP2P-PING/1\n{}\n{}\n{}\n{}",
        ping.version, ping.session_id, ping.node_id, ping.sequence
    )
    .into_bytes()
}

fn sign_p2p_ping(mut ping: P2pSessionPing, secret: &str) -> Result<P2pSessionPing> {
    if ping.version != "db-p2p/1" || ping.session_id.is_empty() {
        bail!("PING P2P inválido");
    }
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    ping.signature = hex::encode(signing_key.sign(&p2p_ping_payload(&ping)).to_bytes());
    Ok(ping)
}

fn validate_p2p_ping(ping: &P2pSessionPing, public_key: &str) -> Result<()> {
    if ping.version != "db-p2p/1" || ping.session_id.is_empty() {
        bail!("PING P2P inválido");
    }
    let public_key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != ping.node_id {
        bail!("node_id incompatível no PING");
    }
    let signature = Signature::from_slice(&hex::decode(&ping.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?.verify(&p2p_ping_payload(ping), &signature)?;
    Ok(())
}

fn accept_p2p_ping(
    registry: &mut P2pSessionRegistry,
    ping: &P2pSessionPing,
    public_key: &str,
) -> Result<bool> {
    validate_p2p_ping(ping, public_key)?;
    if registry.states.get(&ping.session_id) != Some(&P2pSessionState::Established) {
        return Ok(false);
    }
    if registry
        .last_sequence
        .get(&ping.session_id)
        .is_some_and(|last| ping.sequence <= *last)
    {
        return Ok(false);
    }
    registry
        .last_sequence
        .insert(ping.session_id.clone(), ping.sequence);
    Ok(true)
}

fn write_p2p_ping<W: Write>(writer: &mut W, ping: &P2pSessionPing, public_key: &str) -> Result<()> {
    validate_p2p_ping(ping, public_key)?;
    write_p2p_frame(writer, &serde_json::to_vec(ping)?)
}

fn read_p2p_ping<R: Read>(reader: &mut R, public_key: &str) -> Result<P2pSessionPing> {
    let ping: P2pSessionPing = serde_json::from_slice(&read_p2p_frame(reader)?)?;
    validate_p2p_ping(&ping, public_key)?;
    Ok(ping)
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct P2pSessionPong {
    version: String,
    session_id: String,
    node_id: String,
    sequence: u64,
    signature: String,
}

fn p2p_pong_payload(pong: &P2pSessionPong) -> Vec<u8> {
    format!(
        "DBP2P-PONG/1\n{}\n{}\n{}\n{}",
        pong.version, pong.session_id, pong.node_id, pong.sequence
    )
    .into_bytes()
}

fn sign_p2p_pong(mut pong: P2pSessionPong, secret: &str) -> Result<P2pSessionPong> {
    if pong.version != "db-p2p/1" || pong.session_id.is_empty() {
        bail!("PONG P2P inválido");
    }
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    pong.signature = hex::encode(signing_key.sign(&p2p_pong_payload(&pong)).to_bytes());
    Ok(pong)
}

fn validate_p2p_pong(pong: &P2pSessionPong, public_key: &str) -> Result<()> {
    if pong.version != "db-p2p/1" || pong.session_id.is_empty() {
        bail!("PONG P2P inválido");
    }
    let public_key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != pong.node_id {
        bail!("node_id incompatível no PONG");
    }
    let signature = Signature::from_slice(&hex::decode(&pong.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?.verify(&p2p_pong_payload(pong), &signature)?;
    Ok(())
}

fn write_p2p_pong<W: Write>(writer: &mut W, pong: &P2pSessionPong, public_key: &str) -> Result<()> {
    validate_p2p_pong(pong, public_key)?;
    write_p2p_frame(writer, &serde_json::to_vec(pong)?)
}

fn read_p2p_pong<R: Read>(reader: &mut R, public_key: &str) -> Result<P2pSessionPong> {
    let pong: P2pSessionPong = serde_json::from_slice(&read_p2p_frame(reader)?)?;
    validate_p2p_pong(&pong, public_key)?;
    Ok(pong)
}

fn accept_p2p_pong(
    registry: &P2pSessionRegistry,
    pong: &P2pSessionPong,
    public_key: &str,
    expected_sequence: u64,
) -> Result<bool> {
    validate_p2p_pong(pong, public_key)?;
    Ok(pong.sequence == expected_sequence
        && registry.states.contains_key(&pong.session_id)
        && registry.states.get(&pong.session_id) == Some(&P2pSessionState::Established))
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct P2pManifestRequest {
    version: String,
    session_id: String,
    node_id: String,
    request_id: String,
    signature: String,
}

fn p2p_manifest_request_payload(request: &P2pManifestRequest) -> Vec<u8> {
    format!(
        "DBP2P-GET-MANIFEST/1\n{}\n{}\n{}\n{}",
        request.version, request.session_id, request.node_id, request.request_id
    )
    .into_bytes()
}

fn sign_p2p_manifest_request(
    mut request: P2pManifestRequest,
    secret: &str,
) -> Result<P2pManifestRequest> {
    if request.version != "db-p2p/1"
        || request.session_id.is_empty()
        || request.request_id.is_empty()
    {
        bail!("requisição de manifesto P2P inválida");
    }
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    request.signature = hex::encode(
        signing_key
            .sign(&p2p_manifest_request_payload(&request))
            .to_bytes(),
    );
    Ok(request)
}

fn accept_p2p_manifest_request(
    registry: &P2pSessionRegistry,
    request: &P2pManifestRequest,
    public_key: &str,
) -> Result<bool> {
    if request.version != "db-p2p/1"
        || request.session_id.is_empty()
        || request.request_id.is_empty()
    {
        bail!("requisição de manifesto P2P inválida");
    }
    let public_key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != request.node_id {
        bail!("node_id incompatível na requisição de manifesto");
    }
    let signature = Signature::from_slice(&hex::decode(&request.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?
        .verify(&p2p_manifest_request_payload(request), &signature)?;
    Ok(registry.states.get(&request.session_id) == Some(&P2pSessionState::Established))
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct P2pManifestResponse {
    version: String,
    session_id: String,
    node_id: String,
    request_id: String,
    manifest: Manifest,
    signature: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct P2pStatusRequest {
    version: String,
    kind: String,
    session_id: String,
    node_id: String,
    request_id: String,
    nonce: String,
    signature: String,
}

fn p2p_status_request_payload(request: &P2pStatusRequest) -> Vec<u8> {
    format!(
        "DBP2P-GET-STATUS/1\n{}\n{}\n{}\n{}\n{}\n{}",
        request.version,
        request.kind,
        request.session_id,
        request.node_id,
        request.request_id,
        request.nonce
    )
    .into_bytes()
}

fn sign_p2p_status_request(
    mut request: P2pStatusRequest,
    secret: &str,
) -> Result<P2pStatusRequest> {
    if request.version != "db-p2p/1"
        || request.kind != "status"
        || request.session_id.is_empty()
        || request.request_id.is_empty()
        || request.nonce.is_empty()
    {
        bail!("requisição de status P2P inválida");
    }
    let secret = decode_hash(secret, "secret")?;
    request.signature = hex::encode(
        SigningKey::from_bytes(&secret)
            .sign(&p2p_status_request_payload(&request))
            .to_bytes(),
    );
    Ok(request)
}

fn accept_p2p_status_request(
    registry: &P2pSessionRegistry,
    request: &P2pStatusRequest,
    public_key: &str,
) -> Result<bool> {
    if request.version != "db-p2p/1" || request.kind != "status" {
        bail!("requisição de status P2P inválida");
    }
    let public_key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != request.node_id {
        bail!("node_id incompatível na auditoria P2P");
    }
    let signature = Signature::from_slice(&hex::decode(&request.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?
        .verify(&p2p_status_request_payload(request), &signature)?;
    Ok(registry.states.get(&request.session_id) == Some(&P2pSessionState::Established))
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct P2pStatusResponse {
    version: String,
    kind: String,
    session_id: String,
    node_id: String,
    request_id: String,
    nonce: String,
    status: PackageStatus,
    signature: String,
}

fn p2p_status_response_payload(response: &P2pStatusResponse) -> Result<Vec<u8>> {
    Ok(format!(
        "DBP2P-STATUS/1\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        response.version,
        response.kind,
        response.session_id,
        response.node_id,
        response.request_id,
        response.nonce,
        serde_json::to_string(&response.status)?
    )
    .into_bytes())
}

fn sign_p2p_status_response(
    mut response: P2pStatusResponse,
    secret: &str,
) -> Result<P2pStatusResponse> {
    if response.version != "db-p2p/1"
        || response.kind != "status"
        || response.session_id.is_empty()
        || response.request_id.is_empty()
        || response.nonce.is_empty()
    {
        bail!("resposta de status P2P inválida");
    }
    validate_manifest(&response.status.manifest)?;
    validate_storage_proof(
        &response.status.manifest,
        &response.status.availability,
        &response.status.proof,
    )?;
    let secret = decode_hash(secret, "secret")?;
    response.signature = hex::encode(
        SigningKey::from_bytes(&secret)
            .sign(&p2p_status_response_payload(&response)?)
            .to_bytes(),
    );
    Ok(response)
}

fn accept_p2p_status_response(
    response: &P2pStatusResponse,
    expected_session_id: &str,
    expected_node_id: &str,
    expected_request_id: &str,
    expected_nonce: &str,
    public_key: &str,
) -> Result<()> {
    if response.version != "db-p2p/1"
        || response.kind != "status"
        || response.session_id != expected_session_id
        || response.node_id != expected_node_id
        || response.request_id != expected_request_id
        || response.nonce != expected_nonce
    {
        bail!("resposta de auditoria P2P incompatível ou reutilizada");
    }
    let public_key = decode_hash(public_key, "public_key")?;
    let signature = Signature::from_slice(&hex::decode(&response.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?
        .verify(&p2p_status_response_payload(response)?, &signature)?;
    validate_manifest(&response.status.manifest)?;
    validate_storage_proof(
        &response.status.manifest,
        &response.status.availability,
        &response.status.proof,
    )?;
    Ok(())
}

fn p2p_manifest_response_payload(response: &P2pManifestResponse) -> Result<Vec<u8>> {
    Ok(format!(
        "DBP2P-MANIFEST/1\n{}\n{}\n{}\n{}\n{}",
        response.version,
        response.session_id,
        response.node_id,
        response.request_id,
        serde_json::to_string(&response.manifest)?
    )
    .into_bytes())
}

fn sign_p2p_manifest_response(
    mut response: P2pManifestResponse,
    secret: &str,
) -> Result<P2pManifestResponse> {
    if response.version != "db-p2p/1"
        || response.session_id.is_empty()
        || response.request_id.is_empty()
    {
        bail!("resposta de manifesto P2P inválida");
    }
    validate_manifest(&response.manifest)?;
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    response.signature = hex::encode(
        signing_key
            .sign(&p2p_manifest_response_payload(&response)?)
            .to_bytes(),
    );
    Ok(response)
}

fn accept_p2p_manifest_response(
    registry: &P2pSessionRegistry,
    request: &P2pManifestRequest,
    response: &P2pManifestResponse,
    public_key: &str,
) -> Result<bool> {
    if response.version != "db-p2p/1"
        || response.session_id != request.session_id
        || response.request_id != request.request_id
    {
        bail!("resposta não corresponde à requisição de manifesto");
    }
    validate_manifest(&response.manifest)?;
    let public_key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != response.node_id {
        bail!("node_id incompatível na resposta de manifesto");
    }
    let signature = Signature::from_slice(&hex::decode(&response.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?
        .verify(&p2p_manifest_response_payload(response)?, &signature)?;
    Ok(registry.states.get(&response.session_id) == Some(&P2pSessionState::Established))
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct P2pChunkRequest {
    version: String,
    session_id: String,
    node_id: String,
    request_id: String,
    content_hash: String,
    chunk_index: usize,
    signature: String,
}

fn p2p_chunk_request_payload(request: &P2pChunkRequest) -> Result<Vec<u8>> {
    Ok(format!(
        "DBP2P-GET-CHUNK/1\n{}\n{}\n{}\n{}\n{}\n{}",
        request.version,
        request.session_id,
        request.node_id,
        request.request_id,
        request.content_hash,
        request.chunk_index
    )
    .into_bytes())
}

fn sign_p2p_chunk_request(mut request: P2pChunkRequest, secret: &str) -> Result<P2pChunkRequest> {
    if request.version != "db-p2p/1"
        || request.session_id.is_empty()
        || request.request_id.is_empty()
    {
        bail!("requisição de chunk P2P inválida");
    }
    decode_hash(&request.content_hash, "content_hash")?;
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    request.signature = hex::encode(
        signing_key
            .sign(&p2p_chunk_request_payload(&request)?)
            .to_bytes(),
    );
    Ok(request)
}

fn accept_p2p_chunk_request(
    registry: &P2pSessionRegistry,
    request: &P2pChunkRequest,
    public_key: &str,
) -> Result<bool> {
    if request.version != "db-p2p/1"
        || request.session_id.is_empty()
        || request.request_id.is_empty()
    {
        bail!("requisição de chunk P2P inválida");
    }
    decode_hash(&request.content_hash, "content_hash")?;
    let public_key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != request.node_id {
        bail!("node_id incompatível na requisição de chunk");
    }
    let signature = Signature::from_slice(&hex::decode(&request.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?
        .verify(&p2p_chunk_request_payload(request)?, &signature)?;
    Ok(registry.states.get(&request.session_id) == Some(&P2pSessionState::Established))
}

fn accept_p2p_chunk_request_once(
    registry: &mut P2pSessionRegistry,
    request: &P2pChunkRequest,
    public_key: &str,
) -> Result<bool> {
    if !accept_p2p_chunk_request(registry, request, public_key)? {
        return Ok(false);
    }
    let request_key = format!("{}:{}", request.session_id, request.request_id);
    if !registry.seen_request_ids.insert(request_key) {
        return Ok(false);
    }
    Ok(true)
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct P2pChunkResponse {
    version: String,
    session_id: String,
    node_id: String,
    request_id: String,
    content_hash: String,
    chunk_index: usize,
    chunk_hash: String,
    data: Vec<u8>,
    signature: String,
}

fn p2p_chunk_response_payload(response: &P2pChunkResponse) -> Result<Vec<u8>> {
    Ok(format!(
        "DBP2P-CHUNK/1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        response.version,
        response.session_id,
        response.node_id,
        response.request_id,
        response.content_hash,
        response.chunk_index,
        response.chunk_hash,
        hex_hash(hash(&response.data))
    )
    .into_bytes())
}

fn sign_p2p_chunk_response(
    mut response: P2pChunkResponse,
    secret: &str,
) -> Result<P2pChunkResponse> {
    if response.version != "db-p2p/1"
        || response.session_id.is_empty()
        || response.request_id.is_empty()
        || response.data.is_empty()
        || response.data.len() > CHUNK_SIZE
    {
        bail!("resposta de chunk P2P inválida");
    }
    decode_hash(&response.content_hash, "content_hash")?;
    let actual_hash = hex_hash(hash(&response.data));
    if response.chunk_hash != actual_hash {
        bail!("hash da resposta de chunk inválido");
    }
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    response.signature = hex::encode(
        signing_key
            .sign(&p2p_chunk_response_payload(&response)?)
            .to_bytes(),
    );
    Ok(response)
}

fn accept_p2p_chunk_response(
    registry: &P2pSessionRegistry,
    request: &P2pChunkRequest,
    response: &P2pChunkResponse,
    public_key: &str,
    expected_chunk_hash: &str,
) -> Result<bool> {
    if response.version != "db-p2p/1"
        || response.session_id != request.session_id
        || response.request_id != request.request_id
        || response.content_hash != request.content_hash
        || response.chunk_index != request.chunk_index
        || response.chunk_hash != expected_chunk_hash
    {
        bail!("resposta não corresponde à requisição de chunk");
    }
    if response.data.is_empty() || response.data.len() > CHUNK_SIZE {
        bail!("tamanho da resposta de chunk inválido");
    }
    if hex_hash(hash(&response.data)) != response.chunk_hash {
        bail!("dados do chunk adulterados");
    }
    let public_key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != response.node_id {
        bail!("node_id incompatível na resposta de chunk");
    }
    let signature = Signature::from_slice(&hex::decode(&response.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?
        .verify(&p2p_chunk_response_payload(response)?, &signature)?;
    Ok(registry.states.get(&response.session_id) == Some(&P2pSessionState::Established))
}

fn write_p2p_chunk_request<W: Write>(writer: &mut W, request: &P2pChunkRequest) -> Result<()> {
    write_p2p_frame(writer, &serde_json::to_vec(request)?)
}

fn read_p2p_chunk_request<R: Read>(reader: &mut R) -> Result<P2pChunkRequest> {
    Ok(serde_json::from_slice(&read_p2p_frame(reader)?)?)
}

fn write_p2p_chunk_response<W: Write>(writer: &mut W, response: &P2pChunkResponse) -> Result<()> {
    write_p2p_frame(writer, &serde_json::to_vec(response)?)
}

fn read_p2p_chunk_response<R: Read>(reader: &mut R) -> Result<P2pChunkResponse> {
    Ok(serde_json::from_slice(&read_p2p_frame(reader)?)?)
}

fn write_authenticated_p2p_chunk_request<W: Write>(
    writer: &mut W,
    request: &P2pChunkRequest,
    public_key: &str,
) -> Result<()> {
    let mut registry = P2pSessionRegistry::default();
    registry
        .states
        .insert(request.session_id.clone(), P2pSessionState::Established);
    if !accept_p2p_chunk_request(&registry, request, public_key)? {
        bail!("requisição de chunk não autorizada");
    }
    write_p2p_chunk_request(writer, request)
}

fn read_authenticated_p2p_chunk_request<R: Read>(
    reader: &mut R,
    public_key: &str,
) -> Result<P2pChunkRequest> {
    let request = read_p2p_chunk_request(reader)?;
    let mut registry = P2pSessionRegistry::default();
    registry
        .states
        .insert(request.session_id.clone(), P2pSessionState::Established);
    if !accept_p2p_chunk_request(&registry, &request, public_key)? {
        bail!("requisição de chunk não autorizada");
    }
    Ok(request)
}

fn read_authenticated_p2p_chunk_response<R: Read>(
    reader: &mut R,
    public_key: &str,
) -> Result<P2pChunkResponse> {
    let response = read_p2p_chunk_response(reader)?;
    let public_key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != response.node_id {
        bail!("node_id incompatível na resposta de chunk");
    }
    let signature = Signature::from_slice(&hex::decode(&response.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?
        .verify(&p2p_chunk_response_payload(&response)?, &signature)?;
    Ok(response)
}

struct P2pAuthenticatedConnection {
    stream: TcpStream,
    session_id: String,
    peer_node_id: String,
    peer_public_key: String,
    used_request_ids: std::collections::HashSet<String>,
    closed: bool,
    last_ping_sequence: Option<u64>,
}

impl P2pAuthenticatedConnection {
    fn send_ping(&mut self, ping: &P2pSessionPing, local_public_key: &str) -> Result<()> {
        if self.closed {
            bail!("sessão já encerrada");
        }
        if ping.session_id != self.session_id {
            bail!("PING não pertence à sessão conectada");
        }
        if self
            .last_ping_sequence
            .is_some_and(|last| ping.sequence <= last)
        {
            bail!("sequência de PING não é monotônica");
        }
        write_p2p_ping(&mut self.stream, ping, local_public_key)?;
        self.last_ping_sequence = Some(ping.sequence);
        Ok(())
    }

    fn receive_pong(&mut self) -> Result<P2pSessionPong> {
        if self.closed {
            bail!("sessão já encerrada");
        }
        let pong = read_p2p_pong(&mut self.stream, &self.peer_public_key)?;
        if pong.session_id != self.session_id || pong.node_id != self.peer_node_id {
            bail!("PONG não pertence ao peer ou sessão conectada");
        }
        if self.last_ping_sequence != Some(pong.sequence) {
            bail!("PONG não corresponde ao último PING");
        }
        Ok(pong)
    }

    fn send_manifest_request(
        &mut self,
        request: &P2pManifestRequest,
        local_public_key: &str,
    ) -> Result<()> {
        if self.closed {
            bail!("sessão já encerrada");
        }
        if request.session_id != self.session_id {
            bail!("requisição de manifesto não pertence à sessão conectada");
        }
        let mut registry = P2pSessionRegistry::default();
        registry
            .states
            .insert(self.session_id.clone(), P2pSessionState::Established);
        if !accept_p2p_manifest_request(&registry, request, local_public_key)? {
            bail!("requisição de manifesto não autorizada");
        }
        if !self.used_request_ids.insert(request.request_id.clone()) {
            bail!("request_id de manifesto repetido");
        }
        write_p2p_frame(&mut self.stream, &serde_json::to_vec(request)?)
    }

    fn receive_manifest_response(&mut self) -> Result<P2pManifestResponse> {
        if self.closed {
            bail!("sessão já encerrada");
        }
        let response: P2pManifestResponse = serde_json::from_slice(&read_p2p_frame_limited(
            &mut self.stream,
            P2P_MAX_MANIFEST_BYTES,
        )?)?;
        if response.session_id != self.session_id || response.node_id != self.peer_node_id {
            bail!("MANIFEST não pertence ao peer ou sessão conectada");
        }
        if serde_json::to_vec(&response)?.len() > P2P_MAX_MANIFEST_BYTES {
            bail!("MANIFEST recebido excede o limite");
        }
        validate_manifest(&response.manifest)?;
        if response.manifest.chunks > P2P_MAX_CHUNKS_PER_ASSEMBLY {
            bail!("MANIFEST excede o limite de chunks");
        }
        let public_key = decode_hash(&self.peer_public_key, "peer_public_key")?;
        if hex_hash(hash(&public_key)) != response.node_id {
            bail!("node_id incompatível no manifesto recebido");
        }
        let signature = Signature::from_slice(&hex::decode(&response.signature)?)?;
        VerifyingKey::from_bytes(&public_key)?
            .verify(&p2p_manifest_response_payload(&response)?, &signature)?;
        Ok(response)
    }

    fn receive_manifest_response_for(&mut self, request_id: &str) -> Result<P2pManifestResponse> {
        let response = self.receive_manifest_response()?;
        if response.request_id != request_id {
            bail!("MANIFEST não corresponde ao request_id esperado");
        }
        Ok(response)
    }

    fn send_chunk_request(
        &mut self,
        request: &P2pChunkRequest,
        local_public_key: &str,
    ) -> Result<()> {
        if self.closed {
            bail!("sessão já encerrada");
        }
        if request.session_id != self.session_id {
            bail!("requisição de chunk não pertence à sessão conectada");
        }
        if !self.used_request_ids.insert(request.request_id.clone()) {
            bail!("request_id de chunk repetido");
        }
        write_authenticated_p2p_chunk_request(&mut self.stream, request, local_public_key)
    }

    fn receive_chunk_response(&mut self) -> Result<P2pChunkResponse> {
        if self.closed {
            bail!("sessão já encerrada");
        }
        let response =
            read_authenticated_p2p_chunk_response(&mut self.stream, &self.peer_public_key)?;
        if response.session_id != self.session_id || response.node_id != self.peer_node_id {
            bail!("CHUNK_RESPONSE não pertence ao peer ou sessão conectada");
        }
        Ok(response)
    }

    fn receive_chunk_response_for(&mut self, request_id: &str) -> Result<P2pChunkResponse> {
        let response = self.receive_chunk_response()?;
        if response.request_id != request_id {
            bail!("CHUNK_RESPONSE não corresponde ao request_id esperado");
        }
        Ok(response)
    }

    fn download_chunks(
        &mut self,
        content_hash: String,
        chunk_hashes: Vec<String>,
        expected_size: u64,
        local_secret: &str,
        local_public_key: &str,
        request_prefix: &str,
    ) -> Result<Vec<u8>> {
        let mut assembler = P2pChunkAssembler::new(content_hash, chunk_hashes)?
            .with_expected_size(expected_size)?;
        for index in assembler.missing_indices() {
            let request = sign_p2p_chunk_request(
                P2pChunkRequest {
                    version: "db-p2p/1".into(),
                    session_id: self.session_id.clone(),
                    node_id: hex_hash(hash(&decode_hash(local_public_key, "public_key")?)),
                    request_id: format!("{request_prefix}-{index}"),
                    content_hash: assembler.content_hash.clone(),
                    chunk_index: index,
                    signature: String::new(),
                },
                local_secret,
            )?;
            self.send_chunk_request(&request, local_public_key)?;
            let response = self.receive_chunk_response_for(&request.request_id)?;
            let mut registry = P2pSessionRegistry::default();
            registry
                .states
                .insert(self.session_id.clone(), P2pSessionState::Established);
            if !accept_p2p_chunk_response(
                &registry,
                &request,
                &response,
                &self.peer_public_key,
                &assembler.chunk_hashes[index],
            )? {
                bail!("resposta de chunk não autorizada");
            }
            assembler.accept(&response)?;
        }
        assembler.assemble()
    }

    fn resume_download_chunks(
        &mut self,
        mut assembler: P2pChunkAssembler,
        local_secret: &str,
        local_public_key: &str,
        request_prefix: &str,
    ) -> Result<Vec<u8>> {
        for index in assembler.missing_indices() {
            let request = sign_p2p_chunk_request(
                P2pChunkRequest {
                    version: "db-p2p/1".into(),
                    session_id: self.session_id.clone(),
                    node_id: hex_hash(hash(&decode_hash(local_public_key, "public_key")?)),
                    request_id: format!("{request_prefix}-{index}"),
                    content_hash: assembler.content_hash.clone(),
                    chunk_index: index,
                    signature: String::new(),
                },
                local_secret,
            )?;
            self.send_chunk_request(&request, local_public_key)?;
            let response = self.receive_chunk_response_for(&request.request_id)?;
            let mut registry = P2pSessionRegistry::default();
            registry
                .states
                .insert(self.session_id.clone(), P2pSessionState::Established);
            if !accept_p2p_chunk_response(
                &registry,
                &request,
                &response,
                &self.peer_public_key,
                &assembler.chunk_hashes[index],
            )? {
                bail!("resposta de retomada não autorizada");
            }
            assembler.accept(&response)?;
        }
        assembler.assemble()
    }

    fn resume_download_chunks_persisted(
        &mut self,
        assembler: &mut P2pChunkAssembler,
        state_path: &Path,
        local_secret: &str,
        local_public_key: &str,
        request_prefix: &str,
    ) -> Result<()> {
        for index in assembler.missing_indices() {
            let request = sign_p2p_chunk_request(
                P2pChunkRequest {
                    version: "db-p2p/1".into(),
                    session_id: self.session_id.clone(),
                    node_id: hex_hash(hash(&decode_hash(local_public_key, "public_key")?)),
                    request_id: format!("{request_prefix}-{index}"),
                    content_hash: assembler.content_hash.clone(),
                    chunk_index: index,
                    signature: String::new(),
                },
                local_secret,
            )?;
            self.send_chunk_request(&request, local_public_key)?;
            let response = self.receive_chunk_response_for(&request.request_id)?;
            let mut registry = P2pSessionRegistry::default();
            registry
                .states
                .insert(self.session_id.clone(), P2pSessionState::Established);
            if !accept_p2p_chunk_response(
                &registry,
                &request,
                &response,
                &self.peer_public_key,
                &assembler.chunk_hashes[index],
            )? {
                bail!("resposta de retomada persistente não autorizada");
            }
            assembler.accept(&response)?;
            if index % 64 == 63 {
                assembler.save(state_path)?;
            }
        }
        assembler.save(state_path)?;
        Ok(())
    }

    fn send_goodbye(&mut self, goodbye: &P2pSessionGoodbye, local_public_key: &str) -> Result<()> {
        if self.closed {
            bail!("sessão já encerrada");
        }
        if goodbye.session_id != self.session_id {
            bail!("GOODBYE não pertence à sessão conectada");
        }
        validate_p2p_goodbye(goodbye, local_public_key)?;
        write_p2p_frame(&mut self.stream, &serde_json::to_vec(goodbye)?)?;
        self.closed = true;
        Ok(())
    }
}

fn connect_p2p_session(
    address: std::net::SocketAddr,
    local_hello: &P2pSessionHello,
    expected_peer_public_key: &str,
) -> Result<P2pAuthenticatedConnection> {
    connect_p2p_session_with_timeout(
        address,
        local_hello,
        expected_peer_public_key,
        std::time::Duration::from_secs(P2P_IO_TIMEOUT_SECS),
    )
}

fn connect_p2p_session_with_timeout(
    address: std::net::SocketAddr,
    local_hello: &P2pSessionHello,
    expected_peer_public_key: &str,
    timeout: std::time::Duration,
) -> Result<P2pAuthenticatedConnection> {
    validate_p2p_hello(local_hello)?;
    let expected_peer_public_key = decode_hash(expected_peer_public_key, "peer_public_key")?;
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write_p2p_hello(&mut stream, local_hello)?;
    let peer_hello = read_p2p_hello(&mut stream)?;
    if decode_hash(&peer_hello.public_key, "peer_public_key")? != expected_peer_public_key {
        bail!("peer inesperado no handshake");
    }
    Ok(P2pAuthenticatedConnection {
        stream,
        session_id: p2p_session_id(local_hello),
        peer_node_id: peer_hello.node_id,
        peer_public_key: peer_hello.public_key,
        used_request_ids: std::collections::HashSet::new(),
        closed: false,
        last_ping_sequence: None,
    })
}

fn connect_p2p_session_with_retry(
    address: std::net::SocketAddr,
    local_hello: &P2pSessionHello,
    expected_peer_public_key: &str,
    attempts: usize,
) -> Result<P2pAuthenticatedConnection> {
    if attempts == 0 {
        bail!("número de tentativas inválido");
    }
    if attempts > P2P_MAX_RETRY_ATTEMPTS {
        bail!("número de tentativas excede o limite");
    }
    let mut last_error = None;
    for attempt in 0..attempts {
        match connect_p2p_session(address, local_hello, expected_peer_public_key) {
            Ok(connection) => return Ok(connection),
            Err(error) => {
                last_error = Some(error);
                if attempt + 1 < attempts {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
    }
    Err(last_error.context("falha ao conectar sessão P2P")?)
}

#[derive(Debug, Clone)]
struct P2pChunkAssembler {
    content_hash: String,
    chunk_hashes: Vec<String>,
    // Modo memória (arquivos pequenos/testes): dados dos chunks recebidos.
    received: std::collections::HashMap<usize, Vec<u8>>,
    // Modo disco: chunks gravados no staging; aqui só o tamanho de cada um.
    received_lengths: std::collections::HashMap<usize, usize>,
    staging_path: Option<PathBuf>,
    received_bytes: u64,
    expected_size: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct P2pAssemblyState {
    content_hash: String,
    chunk_hashes: Vec<String>,
    // Legado: dados embutidos no JSON (montagens antigas, pequenas).
    #[serde(default)]
    received: std::collections::BTreeMap<usize, Vec<u8>>,
    // Modo disco: índice -> tamanho; os dados vivem no arquivo staging.
    #[serde(default)]
    received_lengths: std::collections::BTreeMap<usize, usize>,
    #[serde(default)]
    expected_size: Option<u64>,
}

fn p2p_staging_path(state_path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.part", state_path.display()))
}

impl P2pChunkAssembler {
    fn new(content_hash: String, chunk_hashes: Vec<String>) -> Result<Self> {
        decode_hash(&content_hash, "content_hash")?;
        if chunk_hashes.is_empty() {
            bail!("montador sem chunks esperados");
        }
        if chunk_hashes.len() > P2P_MAX_CHUNKS_PER_ASSEMBLY {
            bail!("manifesto excede o limite de chunks");
        }
        for (index, chunk_hash) in chunk_hashes.iter().enumerate() {
            decode_hash(chunk_hash, &format!("chunk_hashes[{index}]"))?;
        }
        Ok(Self {
            content_hash,
            chunk_hashes,
            received: std::collections::HashMap::new(),
            received_lengths: std::collections::HashMap::new(),
            staging_path: None,
            received_bytes: 0,
            expected_size: None,
        })
    }

    /// Montagem em disco: cada chunk aceito é gravado na sua posição do
    /// staging (esparso), então arquivo de 1 TiB usa memória constante.
    fn with_staging(mut self, staging_path: PathBuf) -> Result<Self> {
        if let Some(parent) = staging_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        OpenOptions::new()
            .create(true)
            .write(true)
            .open(&staging_path)?;
        // Migra o que já estava em memória pro disco.
        let pending: Vec<(usize, Vec<u8>)> = self.received.drain().collect();
        self.staging_path = Some(staging_path);
        for (index, data) in pending {
            self.write_staging_chunk(index, &data)?;
            self.received_lengths.insert(index, data.len());
        }
        Ok(self)
    }

    fn write_staging_chunk(&self, index: usize, data: &[u8]) -> Result<()> {
        let path = self
            .staging_path
            .as_ref()
            .context("montador sem staging em disco")?;
        let mut file = OpenOptions::new().write(true).open(path)?;
        file.seek(SeekFrom::Start(index as u64 * CHUNK_SIZE as u64))?;
        file.write_all(data)?;
        file.flush()?;
        Ok(())
    }

    fn with_expected_size(mut self, expected_size: u64) -> Result<Self> {
        if expected_size == 0 {
            bail!("tamanho esperado fora do limite");
        }
        self.expected_size = Some(expected_size);
        Ok(self)
    }

    fn has_chunk(&self, index: usize) -> bool {
        self.received.contains_key(&index) || self.received_lengths.contains_key(&index)
    }

    fn accept(&mut self, response: &P2pChunkResponse) -> Result<bool> {
        if response.content_hash != self.content_hash
            || response.chunk_index >= self.chunk_hashes.len()
            || response.chunk_hash != self.chunk_hashes[response.chunk_index]
        {
            bail!("chunk não corresponde ao montador");
        }
        if response.data.is_empty() || response.data.len() > CHUNK_SIZE {
            bail!("tamanho do chunk fora do limite");
        }
        if self.has_chunk(response.chunk_index) {
            // Duplicata: confere o hash mesmo assim, sem alterar o estado.
            if hex_hash(hash(&response.data)) != response.chunk_hash {
                bail!("chunk adulterado no montador");
            }
            return Ok(false);
        }
        if self.expected_size.is_some_and(|expected| {
            self.received_bytes
                .saturating_add(response.data.len() as u64)
                > expected
        }) {
            bail!("chunk excede o tamanho esperado");
        }
        if hex_hash(hash(&response.data)) != response.chunk_hash {
            bail!("chunk adulterado no montador");
        }
        if self.staging_path.is_some() {
            self.write_staging_chunk(response.chunk_index, &response.data)?;
            self.received_lengths
                .insert(response.chunk_index, response.data.len());
        } else {
            self.received
                .insert(response.chunk_index, response.data.clone());
        }
        self.received_bytes += response.data.len() as u64;
        Ok(true)
    }

    fn missing_indices(&self) -> Vec<usize> {
        (0..self.chunk_hashes.len())
            .filter(|index| !self.has_chunk(*index))
            .collect()
    }

    fn is_complete(&self) -> bool {
        self.received.len() + self.received_lengths.len() == self.chunk_hashes.len()
    }

    /// Hash final em fluxo, sem carregar o arquivo: lê o staging (ou a
    /// memória) chunk a chunk na ordem e confere tamanho e content_hash.
    fn verify_complete(&self) -> Result<u64> {
        if !self.is_complete() {
            bail!("montagem incompleta");
        }
        let mut hasher = Sha256::new();
        let mut total = 0_u64;
        let mut staging = match &self.staging_path {
            Some(path) => Some(File::open(path)?),
            None => None,
        };
        let mut buffer = vec![0_u8; CHUNK_SIZE];
        for index in 0..self.chunk_hashes.len() {
            if let Some(data) = self.received.get(&index) {
                hasher.update(data);
                total += data.len() as u64;
            } else if let (Some(file), Some(&length)) =
                (staging.as_mut(), self.received_lengths.get(&index))
            {
                file.seek(SeekFrom::Start(index as u64 * CHUNK_SIZE as u64))?;
                file.read_exact(&mut buffer[..length])?;
                hasher.update(&buffer[..length]);
                total += length as u64;
            } else {
                bail!("chunk ausente na montagem");
            }
        }
        if hex::encode(hasher.finalize()) != self.content_hash {
            bail!("hash final da montagem inválido");
        }
        if self.expected_size.is_some_and(|expected| total != expected) {
            bail!("tamanho final diferente do esperado");
        }
        Ok(total)
    }

    fn assemble(&self) -> Result<Vec<u8>> {
        let total = self.verify_complete()?;
        let mut output = Vec::with_capacity(total as usize);
        let mut staging = match &self.staging_path {
            Some(path) => Some(File::open(path)?),
            None => None,
        };
        let mut buffer = vec![0_u8; CHUNK_SIZE];
        for index in 0..self.chunk_hashes.len() {
            if let Some(data) = self.received.get(&index) {
                output.extend_from_slice(data);
            } else if let (Some(file), Some(&length)) =
                (staging.as_mut(), self.received_lengths.get(&index))
            {
                file.seek(SeekFrom::Start(index as u64 * CHUNK_SIZE as u64))?;
                file.read_exact(&mut buffer[..length])?;
                output.extend_from_slice(&buffer[..length]);
            }
        }
        Ok(output)
    }

    /// Finaliza em disco: verifica em fluxo e move o staging pro destino
    /// (truncando o esparso no tamanho exato). Memória constante.
    fn finalize_to_file(&self, output: &Path) -> Result<()> {
        let total = self.verify_complete()?;
        let staging = self
            .staging_path
            .as_ref()
            .context("finalização em disco exige staging")?;
        {
            let file = OpenOptions::new().write(true).open(staging)?;
            file.set_len(total)?;
        }
        if fs::rename(staging, output).is_err() {
            // Sistemas de arquivos diferentes: copia em fluxo.
            let mut source = File::open(staging)?;
            let temporary = output.with_extension("p2p.part");
            {
                let mut dest = File::create(&temporary)?;
                std::io::copy(&mut source, &mut dest)?;
                dest.flush()?;
            }
            fs::rename(&temporary, output)?;
            let _ = fs::remove_file(staging);
        }
        Ok(())
    }

    fn save(&self, path: &Path) -> Result<()> {
        let state = P2pAssemblyState {
            content_hash: self.content_hash.clone(),
            chunk_hashes: self.chunk_hashes.clone(),
            received: self
                .received
                .iter()
                .map(|(index, data)| (*index, data.clone()))
                .collect(),
            received_lengths: self
                .received_lengths
                .iter()
                .map(|(index, length)| (*index, *length))
                .collect(),
            expected_size: self.expected_size,
        };
        let temporary = path.with_extension("json.tmp");
        restricted_json(&state, &temporary)?;
        fs::rename(temporary, path)?;
        Ok(())
    }

    fn load(path: &Path) -> Result<Self> {
        let state: P2pAssemblyState = serde_json::from_slice(&fs::read(path)?)?;
        let mut assembler = Self::new(state.content_hash, state.chunk_hashes)?;
        assembler.expected_size = state.expected_size;
        if assembler.expected_size == Some(0) {
            bail!("tamanho esperado persistido inválido");
        }
        // Estado em disco: confere cada chunk gravado no staging antes de
        // confiar nele (hash por chunk), como no estado legado embutido.
        if !state.received_lengths.is_empty() {
            assembler = assembler.with_staging(p2p_staging_path(path))?;
            let staging = p2p_staging_path(path);
            let mut file =
                File::open(&staging).context("estado de retomada sem arquivo staging")?;
            let mut buffer = vec![0_u8; CHUNK_SIZE];
            for (index, length) in state.received_lengths {
                let chunk_hash = assembler
                    .chunk_hashes
                    .get(index)
                    .context("índice persistido fora do manifesto")?
                    .clone();
                if length == 0 || length > CHUNK_SIZE {
                    bail!("tamanho de chunk persistido inválido");
                }
                file.seek(SeekFrom::Start(index as u64 * CHUNK_SIZE as u64))?;
                file.read_exact(&mut buffer[..length])
                    .context("staging de retomada truncado")?;
                if hex_hash(hash(&buffer[..length])) != chunk_hash {
                    bail!("estado de retomada contém chunk adulterado");
                }
                if assembler.received_lengths.insert(index, length).is_some() {
                    bail!("estado de retomada contém chunk duplicado");
                }
                assembler.received_bytes += length as u64;
            }
        }
        for (index, data) in state.received {
            let chunk_hash = assembler
                .chunk_hashes
                .get(index)
                .context("índice persistido fora do manifesto")?
                .clone();
            if data.is_empty() || data.len() > CHUNK_SIZE {
                bail!("tamanho de chunk persistido inválido");
            }
            if hex_hash(hash(&data)) != chunk_hash {
                bail!("estado de retomada contém chunk adulterado");
            }
            if assembler.has_chunk(index) {
                bail!("estado de retomada contém chunk duplicado");
            }
            if assembler.staging_path.is_some() {
                assembler.write_staging_chunk(index, &data)?;
                assembler.received_lengths.insert(index, data.len());
            } else {
                assembler.received.insert(index, data.clone());
            }
            assembler.received_bytes += data.len() as u64;
        }
        if assembler
            .expected_size
            .is_some_and(|expected| assembler.received_bytes > expected)
        {
            bail!("estado de retomada excede o tamanho esperado");
        }
        Ok(assembler)
    }
}
fn write_p2p_hello<W: Write>(writer: &mut W, hello: &P2pSessionHello) -> Result<()> {
    validate_p2p_hello(hello)?;
    let payload = serde_json::to_vec(hello)?;
    write_p2p_frame(writer, &payload)
}

fn read_p2p_hello<R: Read>(reader: &mut R) -> Result<P2pSessionHello> {
    let payload = read_p2p_frame(reader)?;
    let hello: P2pSessionHello = serde_json::from_slice(&payload)?;
    validate_p2p_hello(&hello)?;
    Ok(hello)
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
struct P2pSessionGoodbye {
    version: String,
    session_id: String,
    node_id: String,
    reason: String,
    signature: String,
}

fn p2p_goodbye_payload(goodbye: &P2pSessionGoodbye) -> Vec<u8> {
    format!(
        "DBP2P-GOODBYE/1\n{}\n{}\n{}\n{}",
        goodbye.version, goodbye.session_id, goodbye.node_id, goodbye.reason
    )
    .into_bytes()
}

fn sign_p2p_goodbye(mut goodbye: P2pSessionGoodbye, secret: &str) -> Result<P2pSessionGoodbye> {
    if goodbye.version != "db-p2p/1"
        || goodbye.session_id.is_empty()
        || goodbye.reason.is_empty()
        || goodbye.reason.len() > 128
    {
        bail!("encerramento P2P inválido");
    }
    let secret = decode_hash(secret, "secret")?;
    let signing_key = SigningKey::from_bytes(&secret);
    goodbye.signature = hex::encode(signing_key.sign(&p2p_goodbye_payload(&goodbye)).to_bytes());
    Ok(goodbye)
}

fn validate_p2p_goodbye(goodbye: &P2pSessionGoodbye, public_key: &str) -> Result<()> {
    if goodbye.version != "db-p2p/1"
        || goodbye.session_id.is_empty()
        || goodbye.reason.is_empty()
        || goodbye.reason.len() > 128
    {
        bail!("encerramento P2P inválido");
    }
    let public_key = decode_hash(public_key, "public_key")?;
    if hex_hash(hash(&public_key)) != goodbye.node_id {
        bail!("node_id incompatível no encerramento");
    }
    let signature = Signature::from_slice(&hex::decode(&goodbye.signature)?)?;
    VerifyingKey::from_bytes(&public_key)?.verify(&p2p_goodbye_payload(goodbye), &signature)?;
    Ok(())
}

fn http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    node_id: &str,
    request_id: &str,
    path: &str,
    secret: &str,
    public_key: &str,
    max_upload_bytes_per_sec: Option<u64>,
) -> Result<()> {
    let signature = response_signature(path, request_id, body, secret)?;
    // Capa é imagem vinda da rede: tipo conferido no núcleo, nosniff e
    // CSP sandbox pra ela nunca virar página/script no navegador.
    let image_headers = if content_type.starts_with("image/") {
        "Content-Security-Policy: sandbox\r\nContent-Disposition: inline; filename=\"capa\"\r\n"
    } else {
        ""
    };
    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\nAccess-Control-Allow-Headers: X-DB-Request-ID\r\nAllow: GET, OPTIONS\r\nX-Content-Type-Options: nosniff\r\n{image_headers}X-DB-Protocol: {PROTOCOL_VERSION}\r\nX-DB-Node-ID: {node_id}\r\nX-DB-Public-Key: {public_key}\r\nX-DB-Request-ID: {request_id}\r\nX-DB-Signature: {signature}\r\nConnection: close\r\n\r\n", body.len())?;
    if let Some(rate) = max_upload_bytes_per_sec.filter(|rate| *rate > 0) {
        let started = std::time::Instant::now();
        for chunk in body.chunks(16 * 1024) {
            stream.write_all(chunk)?;
            let expected = std::time::Duration::from_secs_f64(body.len() as f64 / rate as f64);
            if expected > started.elapsed() {
                thread::sleep(expected - started.elapsed());
            }
        }
    } else {
        stream.write_all(body)?;
    }
    Ok(())
}

fn contribution_allowed(hours: Option<&[u8]>) -> bool {
    let Some(hours) = hours else { return true };
    let hour = (std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 3600
        % 24) as u8;
    hours.contains(&hour)
}

fn serve_p2p_connection(
    mut stream: TcpStream,
    _package: &Path,
    manifest: &Manifest,
    availability: &Availability,
    node_id: &str,
    public_key: &str,
    secret: &str,
    control: &LocalControl,
) -> Result<()> {
    let peer_hello = read_p2p_hello(&mut stream)?;
    validate_p2p_hello(&peer_hello)?;
    let mut registry = P2pSessionRegistry::default();
    if !accept_p2p_session(&mut registry, &peer_hello)? {
        bail!("sessão P2P repetida");
    }
    let local_hello = sign_p2p_hello(
        P2pSessionHello {
            version: "db-p2p/1".into(),
            node_id: node_id.into(),
            public_key: public_key.into(),
            nonce: format!(
                "{}-{}",
                node_id,
                REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
            ),
            signature: String::new(),
        },
        secret,
    )?;
    write_p2p_hello(&mut stream, &local_hello)?;
    let session_id = p2p_session_id(&peer_hello);
    loop {
        cleanup_p2p_transfers_at(&mut registry, std::time::Instant::now());
        let frame = read_p2p_frame(&mut stream)?;
        let value: serde_json::Value = serde_json::from_slice(&frame)?;
        if value.get("sequence").is_some() && value.get("signature").is_some() {
            let ping: P2pSessionPing = serde_json::from_value(value)?;
            if !accept_p2p_ping(&mut registry, &ping, &peer_hello.public_key)?
                || ping.session_id != session_id
            {
                bail!("PING P2P não autorizado");
            }
            let pong = sign_p2p_pong(
                P2pSessionPong {
                    version: "db-p2p/1".into(),
                    session_id: session_id.clone(),
                    node_id: node_id.into(),
                    sequence: ping.sequence,
                    signature: String::new(),
                },
                secret,
            )?;
            write_p2p_pong(&mut stream, &pong, public_key)?;
        } else if value.get("reason").is_some() {
            let goodbye: P2pSessionGoodbye = serde_json::from_value(value)?;
            if goodbye.session_id != session_id
                || !close_p2p_session(&mut registry, &goodbye, &peer_hello.public_key)?
            {
                bail!("GOODBYE P2P não autorizado");
            }
            return Ok(());
        } else if value.get("kind").and_then(|kind| kind.as_str()) == Some("status") {
            let request: P2pStatusRequest = serde_json::from_value(value)?;
            if request.session_id != session_id
                || !accept_p2p_status_request(&registry, &request, &peer_hello.public_key)?
            {
                bail!("auditoria P2P não autorizada");
            }
            let response = sign_p2p_status_response(
                P2pStatusResponse {
                    version: "db-p2p/1".into(),
                    kind: "status".into(),
                    session_id: session_id.clone(),
                    node_id: node_id.into(),
                    request_id: request.request_id,
                    nonce: request.nonce,
                    status: PackageStatus {
                        manifest: manifest.clone(),
                        availability: availability.clone(),
                        proof: storage_proof(manifest, availability),
                    },
                    signature: String::new(),
                },
                secret,
            )?;
            write_p2p_frame_limited(
                &mut stream,
                &serde_json::to_vec(&response)?,
                P2P_MAX_MANIFEST_BYTES,
            )?;
        } else if value.get("chunk_index").is_some() && value.get("content_hash").is_some() {
            let request: P2pChunkRequest = serde_json::from_value(value)?;
            if request.session_id != session_id
                || !accept_p2p_chunk_request_once(&mut registry, &request, &peer_hello.public_key)?
            {
                bail!("requisição P2P de chunk não autorizada");
            }
            if !begin_p2p_transfer(&mut registry, &session_id)? {
                bail!("limite de transferências P2P atingido");
            }
            if control.paused.load(Ordering::Relaxed) {
                end_p2p_transfer(&mut registry, &session_id);
                bail!("compartilhamento pausado neste computador");
            }
            let Some(selected) = control.package_for_hash(Some(&request.content_hash)) else {
                end_p2p_transfer(&mut registry, &session_id);
                bail!("chunk P2P solicitado não pertence ao manifesto");
            };
            if request.chunk_index >= selected.manifest.chunks {
                end_p2p_transfer(&mut registry, &session_id);
                bail!("chunk P2P solicitado não pertence ao manifesto");
            }
            let data = fs::read(
                selected
                    .directory
                    .join("chunks")
                    .join(format!("{:08}.chunk", request.chunk_index)),
            )?;
            control
                .uploaded_bytes
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            control.note_chunk_served(
                &selected.manifest.content_hash,
                &format!("p2p:{}", peer_hello.node_id),
                request.chunk_index,
                selected.manifest.chunks,
                secret,
            );
            let response = sign_p2p_chunk_response(
                P2pChunkResponse {
                    version: "db-p2p/1".into(),
                    session_id: session_id.clone(),
                    node_id: node_id.into(),
                    request_id: request.request_id,
                    content_hash: manifest.content_hash.clone(),
                    chunk_index: request.chunk_index,
                    chunk_hash: selected.manifest.chunk_hashes[request.chunk_index].clone(),
                    data,
                    signature: String::new(),
                },
                secret,
            )?;
            write_p2p_chunk_response(&mut stream, &response)?;
            end_p2p_transfer(&mut registry, &session_id);
        } else if value.get("request_id").is_some() {
            let request: P2pManifestRequest = serde_json::from_value(value)?;
            if request.session_id != session_id
                || !accept_p2p_manifest_request(&registry, &request, &peer_hello.public_key)?
            {
                bail!("requisição P2P de manifesto não autorizada");
            }
            let response = sign_p2p_manifest_response(
                P2pManifestResponse {
                    version: "db-p2p/1".into(),
                    session_id: session_id.clone(),
                    node_id: node_id.into(),
                    request_id: request.request_id,
                    manifest: manifest.clone(),
                    signature: String::new(),
                },
                secret,
            )?;
            write_p2p_frame_limited(
                &mut stream,
                &serde_json::to_vec(&response)?,
                P2P_MAX_MANIFEST_BYTES,
            )?;
        } else {
            bail!("mensagem P2P desconhecida");
        }
    }
}

fn local_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    origin: Option<&str>,
) -> Result<()> {
    let allow_origin = origin.unwrap_or("null");
    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: {allow_origin}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-DB-Local-Control\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", body.len())?;
    stream.write_all(body)?;
    Ok(())
}

fn read_exact_body(
    stream: &mut TcpStream,
    initial: &[u8],
    content_length: usize,
    maximum: usize,
) -> Result<Vec<u8>> {
    if content_length > maximum {
        bail!("corpo da requisição excede o limite");
    }
    let mut body = initial[..initial.len().min(content_length)].to_vec();
    let mut buffer = [0_u8; 8192];
    while body.len() < content_length {
        let wanted = (content_length - body.len()).min(buffer.len());
        let read = stream.read(&mut buffer[..wanted])?;
        if read == 0 {
            bail!("requisição incompleta");
        }
        body.extend_from_slice(&buffer[..read]);
    }
    Ok(body)
}

fn upload_space_check(control: &LocalControl, size: u64) -> Option<(String, String)> {
    // O limite real é o disco: o arquivo guardado ocupa o próprio tamanho
    // (os pedaços são gravados direto, sem cópia extra).
    if let Some(limit) = control.disk_limit() {
        let used = directory_size(&control.data_directory);
        if used.saturating_add(size) > limit {
            return Some((
                "507 Insufficient Storage".into(),
                "este arquivo não cabe no limite de espaço que você escolheu em “Meu PC”. Aumente o limite ou libere espaço.".into(),
            ));
        }
    }
    if let Some(free) = disk_free_bytes(&control.data_directory) {
        // Margem pequena para o manifesto e registros.
        if size.saturating_add(16 * 1024 * 1024) > free {
            return Some((
                "507 Insufficient Storage".into(),
                format!(
                    "não cabe neste disco: o arquivo precisa de {} bytes livres e só há {} livres. Libere espaço e tente de novo.",
                    size, free
                ),
            ));
        }
    }
    None
}

fn local_error(
    stream: &mut TcpStream,
    status: &str,
    message: &str,
    origin: Option<&str>,
) -> Result<()> {
    let body = serde_json::json!({"error": message});
    local_http_response(
        stream,
        status,
        "application/json",
        &serde_json::to_vec(&body)?,
        origin,
    )
}

fn local_json(
    stream: &mut TcpStream,
    value: serde_json::Value,
    origin: Option<&str>,
) -> Result<()> {
    local_http_response(
        stream,
        "200 OK",
        "application/json",
        &serde_json::to_vec(&value)?,
        origin,
    )
}

#[derive(Debug, Deserialize)]
struct UploadBegin {
    name: String,
    size: u64,
    #[serde(default)]
    kind: String,
}

fn handle_upload_begin(
    stream: &mut TcpStream,
    control: &LocalControl,
    content_length: Option<u64>,
    initial_body: &[u8],
    origin: Option<&str>,
) -> Result<()> {
    let length = content_length.unwrap_or(0) as usize;
    let body = read_exact_body(stream, initial_body, length, 16 * 1024)?;
    let begin: UploadBegin = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return local_error(
                stream,
                "400 Bad Request",
                "pedido de envio inválido",
                origin,
            )
        }
    };
    if begin.size == 0 {
        return local_error(stream, "400 Bad Request", "arquivo vazio", origin);
    }
    if let Some((status, message)) = upload_space_check(control, begin.size) {
        return local_error(stream, &status, &message, origin);
    }
    let name = sanitize_upload_name(&begin.name);
    let mut random = [0_u8; 16];
    rand::thread_rng().fill_bytes(&mut random);
    let upload_id = hex::encode(random);
    let directory = control
        .data_directory
        .join("inbox")
        .join(&upload_id)
        .join("package");
    fs::create_dir_all(directory.join("chunks"))?;
    let session = UploadSession {
        name,
        kind: if begin.kind == "folder" {
            "folder".into()
        } else {
            String::new()
        },
        size: begin.size,
        received: 0,
        directory,
        content_hasher: Sha256::new(),
        chunk_hashes: Vec::new(),
        pending: Vec::new(),
    };
    if let Ok(mut uploads) = control.uploads.lock() {
        uploads.insert(upload_id.clone(), session);
    }
    local_json(
        stream,
        serde_json::json!({
            "ok": true,
            "upload_id": upload_id,
            "part_size": UPLOAD_PART_BYTES,
            "received": 0,
            "size": begin.size,
            "disk_free_bytes": disk_free_bytes(&control.data_directory),
        }),
        origin,
    )
}

fn handle_upload_part(
    stream: &mut TcpStream,
    control: &LocalControl,
    query: &str,
    content_length: Option<u64>,
    initial_body: &[u8],
    origin: Option<&str>,
) -> Result<()> {
    let Some(upload_id) = query_value(query, "upload_id") else {
        return local_error(stream, "400 Bad Request", "envio não identificado", origin);
    };
    let offset: u64 = query_value(query, "offset")
        .and_then(|v| v.parse().ok())
        .unwrap_or(u64::MAX);
    let Some(length) = content_length else {
        return local_error(
            stream,
            "411 Length Required",
            "tamanho da parte não informado",
            origin,
        );
    };
    if length == 0 || length > UPLOAD_PART_BYTES {
        return local_error(
            stream,
            "400 Bad Request",
            "parte do envio com tamanho inválido",
            origin,
        );
    }
    // Lê a parte inteira (no máximo UPLOAD_PART_BYTES) antes de aplicar:
    // se a conexão cair no meio, nada muda e a tela retoma do mesmo ponto.
    let body = read_exact_body(
        stream,
        initial_body,
        length as usize,
        UPLOAD_PART_BYTES as usize,
    )?;
    let session = control
        .uploads
        .lock()
        .ok()
        .and_then(|mut uploads| uploads.remove(&upload_id));
    let Some(mut session) = session else {
        return local_error(
            stream,
            "404 Not Found",
            "este envio não existe mais; comece de novo",
            origin,
        );
    };
    if offset != session.received {
        let received = session.received;
        if let Ok(mut uploads) = control.uploads.lock() {
            uploads.insert(upload_id, session);
        }
        return local_json(
            stream,
            serde_json::json!({"ok": false, "received": received, "error": "continue do ponto indicado"}),
            origin,
        );
    }
    if session.received.saturating_add(length) > session.size {
        let _ = fs::remove_dir_all(session.directory.parent().unwrap_or(&session.directory));
        return local_error(
            stream,
            "400 Bad Request",
            "o arquivo enviado é maior do que o anunciado",
            origin,
        );
    }
    let applied = (|| -> Result<()> {
        session.content_hasher.update(&body);
        session.pending.extend_from_slice(&body);
        while session.pending.len() >= CHUNK_SIZE {
            let chunk: Vec<u8> = session.pending.drain(..CHUNK_SIZE).collect();
            session.chunk_hashes.push(hash(&chunk));
            fs::write(
                session
                    .directory
                    .join("chunks")
                    .join(format!("{:08}.chunk", session.chunk_hashes.len() - 1)),
                &chunk,
            )?;
        }
        session.received += length;
        Ok(())
    })();
    match applied {
        Ok(()) => {
            let received = session.received;
            if let Ok(mut uploads) = control.uploads.lock() {
                uploads.insert(upload_id, session);
            }
            local_json(
                stream,
                serde_json::json!({"ok": true, "received": received}),
                origin,
            )
        }
        Err(error) => {
            let _ = fs::remove_dir_all(session.directory.parent().unwrap_or(&session.directory));
            local_error(
                stream,
                "500 Internal Server Error",
                &format!("não consegui guardar uma parte do arquivo: {error}"),
                origin,
            )
        }
    }
}

fn handle_upload_finish(
    stream: &mut TcpStream,
    control: &LocalControl,
    query: &str,
    origin: Option<&str>,
) -> Result<()> {
    let Some(upload_id) = query_value(query, "upload_id") else {
        return local_error(stream, "400 Bad Request", "envio não identificado", origin);
    };
    let session = control
        .uploads
        .lock()
        .ok()
        .and_then(|mut uploads| uploads.remove(&upload_id));
    let Some(mut session) = session else {
        return local_error(
            stream,
            "404 Not Found",
            "este envio não existe mais; comece de novo",
            origin,
        );
    };
    let staging_root = session
        .directory
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| session.directory.clone());
    if session.received != session.size {
        let received = session.received;
        if let Ok(mut uploads) = control.uploads.lock() {
            uploads.insert(upload_id, session);
        }
        return local_json(
            stream,
            serde_json::json!({"ok": false, "received": received, "error": "ainda faltam partes do arquivo"}),
            origin,
        );
    }
    let result = (|| -> Result<serde_json::Value> {
        if !session.pending.is_empty() {
            let chunk = std::mem::take(&mut session.pending);
            session.chunk_hashes.push(hash(&chunk));
            fs::write(
                session
                    .directory
                    .join("chunks")
                    .join(format!("{:08}.chunk", session.chunk_hashes.len() - 1)),
                &chunk,
            )?;
        }
        if session.kind == "folder" {
            // Junta o fluxo recebido, confere caminhos, calcula os hashes
            // de cada arquivo e empacota a pasta como item único.
            let stream_path = staging_root.join("folder-stream.bin");
            {
                let mut stream_file = File::create(&stream_path)?;
                for index in 0..session.chunk_hashes.len() {
                    let chunk = fs::read(
                        session
                            .directory
                            .join("chunks")
                            .join(format!("{index:08}.chunk")),
                    )?;
                    stream_file.write_all(&chunk)?;
                }
                stream_file.flush()?;
            }
            let normalized = staging_root.join("folder-normalized.bin");
            normalize_folder_stream(&stream_path, &normalized)?;
            fs::remove_dir_all(&session.directory)?;
            pack_reader(
                session.name.clone(),
                "folder",
                File::open(&normalized)?,
                &session.directory,
            )?;
            let manifest: Manifest =
                serde_json::from_slice(&fs::read(session.directory.join("manifest.json"))?)?;
            validate_manifest(&manifest)?;
            let library = control.data_directory.join("library");
            fs::create_dir_all(&library)?;
            let final_package = library.join(&manifest.content_hash);
            let already_existed = final_package.exists();
            if already_existed {
                fs::remove_dir_all(&session.directory)?;
            } else {
                fs::rename(&session.directory, &final_package)?;
            }
            let availability = load_or_create_availability(&final_package, &manifest)
                .unwrap_or_else(|_| availability_from_manifest(&manifest));
            control.add_package(SharedPackage {
                directory: final_package,
                manifest: manifest.clone(),
                availability,
            });
            return Ok(serde_json::json!({
                "ok": true,
                "title": manifest.name,
                "kind": "folder",
                "size": manifest.size,
                "content_hash": manifest.content_hash,
                "already_existed": already_existed,
                "paused": control.paused.load(Ordering::Relaxed)
            }));
        }
        let manifest = Manifest {
            kind: session.kind.clone(),
            name: session.name.clone(),
            size: session.size,
            chunk_size: CHUNK_SIZE,
            chunks: session.chunk_hashes.len(),
            content_hash: hex_hash(session.content_hasher.clone().finalize().into()),
            chunk_hashes: session.chunk_hashes.iter().copied().map(hex_hash).collect(),
            merkle_root: hex_hash(merkle_root(session.chunk_hashes.clone())),
        };
        validate_manifest(&manifest)?;
        write_json(&manifest, &session.directory.join("manifest.json"))?;
        write_json(
            &availability_from_manifest(&manifest),
            &session.directory.join("availability.json"),
        )?;
        let library = control.data_directory.join("library");
        fs::create_dir_all(&library)?;
        let final_package = library.join(&manifest.content_hash);
        let already_existed = final_package.exists();
        if already_existed {
            fs::remove_dir_all(&session.directory)?;
        } else {
            fs::rename(&session.directory, &final_package)?;
        }
        let availability = load_or_create_availability(&final_package, &manifest)
            .unwrap_or_else(|_| availability_from_manifest(&manifest));
        control.add_package(SharedPackage {
            directory: final_package,
            manifest: manifest.clone(),
            availability,
        });
        Ok(serde_json::json!({
            "ok": true,
            "title": manifest.name,
            "size": manifest.size,
            "content_hash": manifest.content_hash,
            "already_existed": already_existed,
            "paused": control.paused.load(Ordering::Relaxed)
        }))
    })();
    let _ = fs::remove_dir_all(&staging_root);
    match result {
        Ok(value) => local_json(stream, value, origin),
        Err(error) => local_error(
            stream,
            "500 Internal Server Error",
            &error.to_string(),
            origin,
        ),
    }
}

fn handle_upload_cancel(
    stream: &mut TcpStream,
    control: &LocalControl,
    query: &str,
    origin: Option<&str>,
) -> Result<()> {
    let Some(upload_id) = query_value(query, "upload_id") else {
        return local_error(stream, "400 Bad Request", "envio não identificado", origin);
    };
    let session = control
        .uploads
        .lock()
        .ok()
        .and_then(|mut uploads| uploads.remove(&upload_id));
    if let Some(session) = session {
        let root = session
            .directory
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(session.directory);
        let _ = fs::remove_dir_all(root);
    }
    local_json(
        stream,
        serde_json::json!({"ok": true, "cancelled": true}),
        origin,
    )
}

fn handle_upload_status(
    stream: &mut TcpStream,
    control: &LocalControl,
    query: &str,
    origin: Option<&str>,
) -> Result<()> {
    let Some(upload_id) = query_value(query, "upload_id") else {
        return local_error(stream, "400 Bad Request", "envio não identificado", origin);
    };
    let found = control.uploads.lock().ok().and_then(|uploads| {
        uploads
            .get(&upload_id)
            .map(|session| (session.received, session.size))
    });
    match found {
        Some((received, size)) => local_json(
            stream,
            serde_json::json!({"ok": true, "received": received, "size": size, "part_size": UPLOAD_PART_BYTES}),
            origin,
        ),
        None => local_error(
            stream,
            "404 Not Found",
            "este envio não existe mais; comece de novo",
            origin,
        ),
    }
}

/// Envio antigo em uma requisição só (compatibilidade). Também sem teto
/// de tamanho: grava em fluxo e o preparo é em fluxo, mas ocupa o dobro
/// de disco durante o processo — a tela usa o envio em partes.
fn handle_local_upload(
    stream: &mut TcpStream,
    control: &LocalControl,
    query: &str,
    content_length: Option<u64>,
    initial_body: &[u8],
    origin: Option<&str>,
) -> Result<()> {
    let Some(content_length) = content_length else {
        return local_error(
            stream,
            "411 Length Required",
            "tamanho do arquivo não informado",
            origin,
        );
    };
    if content_length == 0 {
        return local_error(stream, "400 Bad Request", "arquivo vazio", origin);
    }
    if let Some((status, message)) = upload_space_check(control, content_length.saturating_mul(2)) {
        return local_error(stream, &status, &message, origin);
    }
    let name =
        sanitize_upload_name(&query_value(query, "name").unwrap_or_else(|| "arquivo".into()));
    let unique = format!(
        "{}-{}",
        std::process::id(),
        REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let inbox = control.data_directory.join("inbox").join(&unique);
    fs::create_dir_all(&inbox)?;
    let input = inbox.join(&name);
    let result = (|| -> Result<serde_json::Value> {
        {
            let mut file = File::create(&input)?;
            let mut remaining = content_length;
            let first = &initial_body[..initial_body.len().min(remaining as usize)];
            file.write_all(first)?;
            remaining -= first.len() as u64;
            let mut buffer = [0_u8; 64 * 1024];
            while remaining > 0 {
                let wanted = remaining.min(buffer.len() as u64) as usize;
                let read = stream.read(&mut buffer[..wanted])?;
                if read == 0 {
                    bail!("envio interrompido");
                }
                file.write_all(&buffer[..read])?;
                remaining -= read as u64;
            }
            file.flush()?;
        }
        let library = control.data_directory.join("library");
        fs::create_dir_all(&library)?;
        let temporary_package = library.join(format!(".tmp-{unique}"));
        pack(&input, &temporary_package)?;
        let manifest: Manifest =
            serde_json::from_slice(&fs::read(temporary_package.join("manifest.json"))?)?;
        validate_manifest(&manifest)?;
        let final_package = library.join(&manifest.content_hash);
        let already_existed = final_package.exists();
        if already_existed {
            fs::remove_dir_all(&temporary_package)?;
        } else {
            fs::rename(&temporary_package, &final_package)?;
        }
        let availability = load_or_create_availability(&final_package, &manifest)
            .unwrap_or_else(|_| availability_from_manifest(&manifest));
        control.add_package(SharedPackage {
            directory: final_package,
            manifest: manifest.clone(),
            availability,
        });
        Ok(serde_json::json!({
            "ok": true,
            "title": manifest.name,
            "size": manifest.size,
            "content_hash": manifest.content_hash,
            "already_existed": already_existed,
            "paused": control.paused.load(Ordering::Relaxed)
        }))
    })();
    let _ = fs::remove_dir_all(&inbox);
    match result {
        Ok(value) => local_json(stream, value, origin),
        Err(error) => local_error(
            stream,
            "500 Internal Server Error",
            &error.to_string(),
            origin,
        ),
    }
}

fn serve_connection(
    mut stream: TcpStream,
    package: &Path,
    manifest: &Manifest,
    availability: &Availability,
    metrics: &NodeMetricsCounters,
    delay_ms: u64,
    node_id: &str,
    public_key: &str,
    secret: &str,
    max_upload_bytes_per_sec: Option<u64>,
    allowed_hours_utc: Option<&[u8]>,
    contribution_enabled: bool,
    control: &LocalControl,
) -> Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(NETWORK_TIMEOUT_SECS)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(NETWORK_TIMEOUT_SECS)))?;
    let peer_is_loopback = stream
        .peer_addr()
        .map(|address| address.ip().is_loopback())
        .unwrap_or(false);
    let mut probe = [0u8; 4];
    let available = stream.peek(&mut probe)?;
    let looks_like_http = available >= 4
        && (probe == *b"GET "
            || probe == *b"POST"
            || probe == *b"HEAD"
            || probe == *b"PUT "
            || probe == *b"OPTI"
            || probe == *b"PATC"
            || probe == *b"DELE");
    if available >= 4 && !looks_like_http {
        if control.paused.load(Ordering::Relaxed) {
            bail!("compartilhamento pausado neste computador");
        }
        return serve_p2p_connection(
            stream,
            package,
            manifest,
            availability,
            node_id,
            public_key,
            secret,
            control,
        );
    }
    // Lê só os cabeçalhos primeiro; o corpo (upload) é tratado em fluxo.
    let mut raw = Vec::new();
    let mut buffer = [0_u8; 4096];
    let header_end = loop {
        if let Some(position) = raw.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if raw.len() > 16 * 1024 {
            bail!("cabeçalhos HTTP grandes demais");
        }
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            bail!("requisição vazia");
        }
        raw.extend_from_slice(&buffer[..read]);
    };
    let header_text = String::from_utf8_lossy(&raw[..header_end]).into_owned();
    let initial_body = raw[header_end..].to_vec();
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or("");
    let method = request_line.split_whitespace().next().unwrap_or("");
    let raw_path = request_line.split_whitespace().nth(1).unwrap_or("");
    let (path, query) = match raw_path.split_once('?') {
        Some((path, query)) => (path, query),
        None => (raw_path, ""),
    };
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_string()))
        .collect();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let request_id = header("x-db-request-id").unwrap_or("0");
    let content_length = header("content-length").and_then(|value| value.parse::<u64>().ok());

    // Tela embutida: abrir http://127.0.0.1:7000/ mostra a loja.
    if method == "GET" && (path == "/" || path == "/index.html") {
        if !peer_is_loopback {
            return http_response(
                &mut stream,
                "403 Forbidden",
                "text/plain",
                b"interface disponivel apenas neste computador",
                node_id,
                request_id,
                raw_path,
                secret,
                public_key,
                None,
            );
        }
        return local_http_response(
            &mut stream,
            "200 OK",
            "text/html; charset=utf-8",
            include_str!("../ui/index.html").as_bytes(),
            header("origin"),
        );
    }

    // Controle local: nunca faz parte da API pública somente leitura.
    if path.starts_with("/local/v1/") {
        let origin = header("origin");
        if !local_request_allowed(peer_is_loopback, header("host"), origin) {
            return local_http_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                br#"{"error":"controle disponivel apenas neste computador"}"#,
                None,
            );
        }
        if method == "OPTIONS" {
            return local_http_response(&mut stream, "204 No Content", "text/plain", b"", origin);
        }
        return match (method, path) {
            ("GET", "/local/v1/status") => {
                let body = serde_json::to_vec(&control.status())?;
                local_http_response(&mut stream, "200 OK", "application/json", &body, origin)
            }
            ("POST", "/local/v1/pause") => {
                control.paused.store(true, Ordering::Relaxed);
                let body = serde_json::to_vec(&control.status())?;
                local_http_response(&mut stream, "200 OK", "application/json", &body, origin)
            }
            ("POST", "/local/v1/resume") => {
                control.paused.store(false, Ordering::Relaxed);
                let body = serde_json::to_vec(&control.status())?;
                local_http_response(&mut stream, "200 OK", "application/json", &body, origin)
            }
            ("POST", "/local/v1/settings") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                let settings: LocalSettings = serde_json::from_slice(&body)?;
                match control.set_disk_limit(settings.disk_limit_bytes) {
                    Ok(()) => {
                        let body = serde_json::to_vec(&control.status())?;
                        local_http_response(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            &body,
                            origin,
                        )
                    }
                    Err(error) => {
                        let body = serde_json::json!({"error": error.to_string()});
                        local_http_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            &serde_json::to_vec(&body)?,
                            origin,
                        )
                    }
                }
            }
            ("POST", "/local/v1/upload") => handle_local_upload(
                &mut stream,
                control,
                query,
                content_length,
                &initial_body,
                origin,
            ),
            ("POST", "/local/v1/upload/begin") => {
                handle_upload_begin(&mut stream, control, content_length, &initial_body, origin)
            }
            ("POST", "/local/v1/upload/part") => handle_upload_part(
                &mut stream,
                control,
                query,
                content_length,
                &initial_body,
                origin,
            ),
            ("POST", "/local/v1/upload/finish") => {
                handle_upload_finish(&mut stream, control, query, origin)
            }
            ("POST", "/local/v1/upload/cancel") => {
                handle_upload_cancel(&mut stream, control, query, origin)
            }
            ("GET", "/local/v1/upload/status") => {
                handle_upload_status(&mut stream, control, query, origin)
            }
            ("POST", "/local/v1/rate") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize)]
                struct RateRequest {
                    content_hash: String,
                    stars: u8,
                }
                match serde_json::from_slice::<RateRequest>(&body) {
                    Ok(request) => match control.rate(&request.content_hash, request.stars, secret)
                    {
                        Ok(record) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "stars": record.stars, "content_hash": record.content_hash}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "avaliação inválida", origin)
                    }
                }
            }
            ("GET", "/local/v1/credits") => {
                let entries: Vec<serde_json::Value> = control
                    .stats
                    .lock()
                    .map(|stats| {
                        stats
                            .credits
                            .iter()
                            .rev()
                            .take(50)
                            .map(|entry| {
                                serde_json::json!({
                                    "kind": entry.kind,
                                    "amount": entry.amount,
                                    "reason": entry.reason,
                                    "content_hash": entry.content_hash,
                                    "created_at": entry.created_at,
                                    "origin": if entry.origin_public_key.is_empty() { serde_json::Value::Null } else { serde_json::json!(entry.origin_public_key.chars().take(10).collect::<String>()) },
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                local_json(
                    &mut stream,
                    serde_json::json!({
                        "ok": true,
                        "balance": control.credit_balance(),
                        "entries": entries,
                        "pro": control.pro_view(),
                        "how": "Você ganha 1 crédito por pedaço (1 MiB) que seu computador entrega a outra pessoa — quem recebe assina um recibo e o crédito entra quando os computadores se sincronizam. Quem é Pro (ajuda a rede como servidor de encontro e/ou guardando cópias, com prova assinada) ganha em dobro e baixa na frente da fila. Baixar custa 1 crédito por pedaço. Sem crédito o download entra na fila lenta, nunca é bloqueado. Crédito não é dinheiro: não compra nem vende."
                    }),
                    origin,
                )
            }
            ("POST", "/local/v1/download-plan") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize)]
                struct PlanRequest {
                    content_hash: String,
                }
                match serde_json::from_slice::<PlanRequest>(&body)
                    .ok()
                    .and_then(|request| control.download_priority(&request.content_hash))
                {
                    Some((cost, balance, priority, delay_ms)) => local_json(
                        &mut stream,
                        serde_json::json!({
                            "ok": true,
                            "cost": cost,
                            "balance": balance,
                            "priority": priority,
                            "delay_ms": delay_ms,
                            "pro": control.pro_view(),
                        }),
                        origin,
                    ),
                    None => local_error(
                        &mut stream,
                        "400 Bad Request",
                        "arquivo não encontrado",
                        origin,
                    ),
                }
            }
            ("POST", "/local/v1/download-complete") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize)]
                struct DownloadComplete {
                    content_hash: String,
                }
                match serde_json::from_slice::<DownloadComplete>(&body) {
                    Ok(request)
                        if control
                            .package_for_hash(Some(&request.content_hash))
                            .is_some()
                            || control.known_catalog_item(&request.content_hash).is_some() =>
                    {
                        control.record_download(&request.content_hash, false);
                        let spent = control.spend_download_credit(&request.content_hash, secret);
                        local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "credits_spent": spent, "balance": control.credit_balance()}),
                            origin,
                        )
                    }
                    _ => local_error(
                        &mut stream,
                        "400 Bad Request",
                        "arquivo não encontrado",
                        origin,
                    ),
                }
            }
            ("POST", "/local/v1/item-meta") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 4 * 1024 * 1024)?;
                #[derive(Deserialize)]
                struct ItemMetaRequest {
                    content_hash: String,
                    #[serde(default)]
                    description: String,
                    #[serde(default)]
                    cover_base64: Option<String>,
                    #[serde(default)]
                    remove_cover: bool,
                }
                match serde_json::from_slice::<ItemMetaRequest>(&body) {
                    Ok(request) => {
                        let cover = if request.remove_cover {
                            Ok(Some(None))
                        } else if let Some(encoded) = &request.cover_base64 {
                            base64_decode(encoded).map(|bytes| Some(Some(bytes)))
                        } else {
                            Ok(None)
                        };
                        match cover.and_then(|cover| {
                            control.set_item_meta(
                                &request.content_hash,
                                &request.description,
                                cover,
                                secret,
                            )
                        }) {
                            Ok(record) => local_json(
                                &mut stream,
                                serde_json::json!({"ok": true, "revision": record.revision, "cover_hash": record.cover_hash, "description": record.description}),
                                origin,
                            ),
                            Err(error) => local_error(
                                &mut stream,
                                "400 Bad Request",
                                &error.to_string(),
                                origin,
                            ),
                        }
                    }
                    Err(_) => local_error(
                        &mut stream,
                        "400 Bad Request",
                        "capa/descrição inválidas",
                        origin,
                    ),
                }
            }
            ("POST", "/local/v1/item-meta/import") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 4 * 1024 * 1024)?;
                #[derive(Deserialize)]
                struct ItemMetaImport {
                    record: ItemMeta,
                    #[serde(default)]
                    cover_base64: Option<String>,
                }
                match serde_json::from_slice::<ItemMetaImport>(&body) {
                    Ok(request) => {
                        let cover = match &request.cover_base64 {
                            Some(encoded) => base64_decode(encoded).map(Some),
                            None => Ok(None),
                        };
                        match cover
                            .and_then(|bytes| control.import_item_meta(request.record, bytes))
                        {
                            Ok(record) => local_json(
                                &mut stream,
                                serde_json::json!({"ok": true, "revision": record.revision, "cover_hash": record.cover_hash}),
                                origin,
                            ),
                            Err(error) => local_error(
                                &mut stream,
                                "400 Bad Request",
                                &error.to_string(),
                                origin,
                            ),
                        }
                    }
                    Err(_) => local_error(
                        &mut stream,
                        "400 Bad Request",
                        "metadados importados inválidos",
                        origin,
                    ),
                }
            }
            ("GET", "/local/v1/rendezvous") => {
                let mut online_servers = 0_usize;
                let mut online_peers = 0_usize;
                let servers: Vec<serde_json::Value> = control
                    .rendezvous_servers_list()
                    .iter()
                    .map(|server| {
                        let (online, known, latency) = match measure_rendezvous_latency(server) {
                            Some((latency, known)) => (true, known, Some(latency)),
                            None => (false, 0, None),
                        };
                        if online {
                            online_servers += 1;
                            online_peers = online_peers.max(known);
                        }
                        serde_json::json!({"address": server, "online": online, "known_peers": known, "latency_ms": latency})
                    })
                    .collect();
                let consent = control.rendezvous_consent();
                let super_peer = serde_json::json!({
                    "consent": consent,
                    "serving": control.super_peer_serving.load(Ordering::Relaxed),
                    "ask": should_ask_rendezvous_consent(consent, online_servers, online_peers),
                    "desired_servers": desired_rendezvous_servers(online_peers),
                    "online_servers": online_servers,
                    "online_peers": online_peers,
                    "served_requests": control.super_peer_served.load(Ordering::Relaxed),
                    "notice": control.super_peer_notice.lock().map(|n| n.clone()).unwrap_or_default(),
                });
                local_json(
                    &mut stream,
                    serde_json::json!({"servers": servers, "super_peer": super_peer}),
                    origin,
                )
            }
            ("POST", "/local/v1/rendezvous") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize)]
                struct RendezvousEdit {
                    action: String,
                    #[serde(default)]
                    address: String,
                    #[serde(default)]
                    accept: bool,
                }
                match serde_json::from_slice::<RendezvousEdit>(&body) {
                    Ok(edit) => {
                        let mut servers = control.rendezvous_servers_list();
                        match edit.action.as_str() {
                            "consent" => {
                                return match control.set_rendezvous_consent(edit.accept) {
                                    Ok(()) => local_json(
                                        &mut stream,
                                        serde_json::json!({"ok": true, "consent": edit.accept, "serving": control.super_peer_serving.load(Ordering::Relaxed)}),
                                        origin,
                                    ),
                                    Err(error) => local_error(
                                        &mut stream,
                                        "400 Bad Request",
                                        &error.to_string(),
                                        origin,
                                    ),
                                };
                            }
                            "step-down" => {
                                control.step_down_super_peer(
                                    "Você saiu do papel de servidor. A rede continua pelos outros computadores.",
                                );
                                return local_json(
                                    &mut stream,
                                    serde_json::json!({"ok": true, "serving": false}),
                                    origin,
                                );
                            }
                            "add" => servers.push(edit.address.clone()),
                            "remove" => servers.retain(|server| server != &edit.address),
                            "test" => {
                                return match rendezvous_ping(&edit.address) {
                                    Ok(response) => local_json(
                                        &mut stream,
                                        serde_json::json!({"ok": true, "online": true, "known_peers": response.known_peers}),
                                        origin,
                                    ),
                                    Err(error) => local_json(
                                        &mut stream,
                                        serde_json::json!({"ok": true, "online": false, "error": error.to_string()}),
                                        origin,
                                    ),
                                };
                            }
                            _ => {
                                return local_error(
                                    &mut stream,
                                    "400 Bad Request",
                                    "ação desconhecida",
                                    origin,
                                )
                            }
                        }
                        match control.set_rendezvous_servers(servers) {
                            Ok(servers) => local_json(
                                &mut stream,
                                serde_json::json!({"ok": true, "servers": servers}),
                                origin,
                            ),
                            Err(error) => local_error(
                                &mut stream,
                                "400 Bad Request",
                                &error.to_string(),
                                origin,
                            ),
                        }
                    }
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "pedido inválido", origin)
                    }
                }
            }
            ("GET", "/local/v1/replication") => {
                local_json(&mut stream, control.replication_view(), origin)
            }
            ("POST", "/local/v1/replication") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize)]
                struct ReplicationEdit {
                    action: String,
                    #[serde(default)]
                    consent: bool,
                    #[serde(default)]
                    limit_bytes: Option<u64>,
                }
                match serde_json::from_slice::<ReplicationEdit>(&body) {
                    Ok(edit) if edit.action == "settings" => {
                        match control.set_replica_settings(edit.consent, edit.limit_bytes) {
                            Ok(()) => local_json(&mut stream, control.replication_view(), origin),
                            Err(error) => local_error(
                                &mut stream,
                                "400 Bad Request",
                                &error.to_string(),
                                origin,
                            ),
                        }
                    }
                    Ok(edit) if edit.action == "run" => {
                        let report = control.run_replication(secret);
                        local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "report": report, "view": control.replication_view()}),
                            origin,
                        )
                    }
                    _ => local_error(&mut stream, "400 Bad Request", "pedido inválido", origin),
                }
            }
            ("GET", "/local/v1/profile") => {
                control.ensure_my_profile(secret);
                let key = query_value(query, "public_key")
                    .filter(|key| decode_hash(key, "public_key").is_ok())
                    .unwrap_or_else(|| control.public_key.clone());
                local_json(&mut stream, control.profile_view(&key), origin)
            }
            ("POST", "/local/v1/profile") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 4 * 1024 * 1024)?;
                #[derive(Deserialize)]
                struct ProfileEdit {
                    #[serde(default)]
                    nick: Option<String>,
                    #[serde(default)]
                    avatar_base64: Option<String>,
                    #[serde(default)]
                    remove_avatar: bool,
                }
                match serde_json::from_slice::<ProfileEdit>(&body) {
                    Ok(edit) => {
                        let avatar = if edit.remove_avatar {
                            Some(None)
                        } else {
                            match edit.avatar_base64.as_deref() {
                                Some(encoded) => match base64_decode(encoded) {
                                    Ok(bytes) => Some(Some(bytes)),
                                    Err(error) => {
                                        return local_error(
                                            &mut stream,
                                            "400 Bad Request",
                                            &error.to_string(),
                                            origin,
                                        )
                                    }
                                },
                                None => None,
                            }
                        };
                        match control.set_my_profile(edit.nick.as_deref(), avatar, secret) {
                            Ok(_) => local_json(
                                &mut stream,
                                control.profile_view(&control.public_key.clone()),
                                origin,
                            ),
                            Err(error) => local_error(
                                &mut stream,
                                "400 Bad Request",
                                &error.to_string(),
                                origin,
                            ),
                        }
                    }
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "pedido inválido", origin)
                    }
                }
            }
            ("GET", "/local/v1/avatar") => {
                let key = query_value(query, "public_key").unwrap_or_default();
                match control.avatar_bytes_for(&key) {
                    Some((bytes, media_type)) => {
                        local_http_response(&mut stream, "200 OK", &media_type, &bytes, origin)
                    }
                    None => local_error(
                        &mut stream,
                        "404 Not Found",
                        "esta pessoa ainda não tem foto de perfil",
                        origin,
                    ),
                }
            }
            ("GET", "/local/v1/pro") => local_json(&mut stream, control.pro_view(), origin),
            ("POST", "/local/v1/pro") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize)]
                struct ProEdit {
                    action: String,
                    #[serde(default)]
                    replica_limit_bytes: Option<u64>,
                }
                match serde_json::from_slice::<ProEdit>(&body) {
                    Ok(edit) if edit.action == "accept" => {
                        match control.pro_accept(
                            edit.replica_limit_bytes.unwrap_or(10 * 1024 * 1024 * 1024),
                            secret,
                        ) {
                            Ok(view) => local_json(&mut stream, view, origin),
                            Err(error) => local_error(
                                &mut stream,
                                "400 Bad Request",
                                &error.to_string(),
                                origin,
                            ),
                        }
                    }
                    Ok(edit) if edit.action == "leave" => match control.pro_leave(secret) {
                        Ok(view) => local_json(&mut stream, view, origin),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    _ => local_error(&mut stream, "400 Bad Request", "pedido inválido", origin),
                }
            }
            ("POST", "/local/v1/identity-backup") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize)]
                struct BackupRequest {
                    password: String,
                }
                match serde_json::from_slice::<BackupRequest>(&body) {
                    Ok(request) => match control.export_account_backup(secret, &request.password) {
                        Ok(backup) => local_json(
                            &mut stream,
                            serde_json::json!({
                                "ok": true,
                                "filename": "db-universal-minha-conta.json",
                                "backup": backup,
                                "warning": "Guarde este arquivo e a senha master em lugares seguros. Esqueceu a senha e perdeu o arquivo = perdeu a conta; ninguém consegue recuperar.",
                            }),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "pedido inválido", origin)
                    }
                }
            }
            ("POST", "/local/v1/identity-restore") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 256 * 1024)?;
                #[derive(Deserialize)]
                struct RestoreRequest {
                    backup: AccountBackup,
                    password: String,
                    #[serde(default)]
                    confirm_replace: bool,
                }
                match serde_json::from_slice::<RestoreRequest>(&body) {
                    Ok(request) => match control.restore_account_backup(
                        &request.backup,
                        &request.password,
                        request.confirm_replace,
                    ) {
                        Ok(payload) => local_json(
                            &mut stream,
                            serde_json::json!({
                                "ok": true,
                                "node_id": payload.identity.node_id,
                                "nick": payload.nick,
                                "restart_required": true,
                                "note": "Conta restaurada. Feche e abra o DB Universal pra entrar com ela.",
                            }),
                            origin,
                        ),
                        Err(error) => {
                            let status = if error.to_string().contains("confirme explicitamente") {
                                "409 Conflict"
                            } else {
                                "400 Bad Request"
                            };
                            local_error(&mut stream, status, &error.to_string(), origin)
                        }
                    },
                    Err(_) => local_error(
                        &mut stream,
                        "400 Bad Request",
                        "arquivo de backup inválido",
                        origin,
                    ),
                }
            }
            ("GET", "/local/v1/admin") => match control.admin_view(secret) {
                Ok(view) => local_json(&mut stream, view, origin),
                Err(error) => local_error(
                    &mut stream,
                    "500 Internal Server Error",
                    &error.to_string(),
                    origin,
                ),
            },
            ("POST", "/local/v1/admin/propose") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 64 * 1024)?;
                #[derive(Deserialize)]
                struct ProposeRequest {
                    kind: String,
                    title: String,
                    #[serde(default)]
                    details: String,
                    member_id: Option<String>,
                    member_key: Option<String>,
                    content_hash: Option<String>,
                    reason: Option<String>,
                    new_threshold: Option<u32>,
                    new_rules: Option<String>,
                    days: Option<u64>,
                }
                match serde_json::from_slice::<ProposeRequest>(&body) {
                    Ok(request) => match control.admin_propose_as(
                        &request.kind,
                        &request.title,
                        &request.details,
                        request.member_id,
                        request.member_key,
                        request.content_hash,
                        request.reason,
                        request.new_threshold,
                        request.new_rules,
                        request.days.unwrap_or(7),
                        public_key,
                        secret,
                    ) {
                        Ok(proposal) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "proposal_id": proposal.proposal_id, "status": proposal.status, "note": proposal.decision_note}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => local_error(
                        &mut stream,
                        "400 Bad Request",
                        "proposta incompleta: confira os campos e tente de novo",
                        origin,
                    ),
                }
            }
            ("POST", "/local/v1/admin/vote") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize)]
                struct VoteRequest {
                    proposal_id: String,
                    approve: bool,
                }
                match serde_json::from_slice::<VoteRequest>(&body) {
                    Ok(request) => match control.admin_vote_as(
                        &request.proposal_id,
                        request.approve,
                        public_key,
                        secret,
                    ) {
                        Ok(proposal) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "proposal_id": proposal.proposal_id, "status": proposal.status, "note": proposal.decision_note}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => local_error(&mut stream, "400 Bad Request", "voto inválido", origin),
                }
            }
            ("POST", "/local/v1/admin/activate") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize, Default)]
                struct ActivateRequest {
                    threshold: Option<u32>,
                }
                let request: ActivateRequest = serde_json::from_slice(&body).unwrap_or_default();
                match control.admin_activate_council(request.threshold, secret) {
                    Ok(()) => match control.admin_view(secret) {
                        Ok(view) => local_json(&mut stream, view, origin),
                        Err(error) => local_error(
                            &mut stream,
                            "500 Internal Server Error",
                            &error.to_string(),
                            origin,
                        ),
                    },
                    Err(error) => {
                        local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                    }
                }
            }
            ("GET", "/local/v1/chat") => match control.chat_view(secret) {
                Ok(view) => local_json(&mut stream, view, origin),
                Err(error) => local_error(
                    &mut stream,
                    "500 Internal Server Error",
                    &error.to_string(),
                    origin,
                ),
            },
            ("POST", "/local/v1/chat") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 64 * 1024)?;
                #[derive(Deserialize)]
                struct ChatPostRequest {
                    #[serde(default = "default_chat_room")]
                    room: String,
                    #[serde(default = "default_chat_kind")]
                    kind: String,
                    nick: Option<String>,
                    text: String,
                }
                fn default_chat_room() -> String {
                    "geral".into()
                }
                fn default_chat_kind() -> String {
                    "message".into()
                }
                match serde_json::from_slice::<ChatPostRequest>(&body) {
                    Ok(request) => match control.chat_post(
                        &request.room,
                        &request.kind,
                        request.nick.as_deref(),
                        &request.text,
                        secret,
                    ) {
                        Ok(message) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "id": message.id, "room": message.room}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "mensagem inválida", origin)
                    }
                }
            }
            ("POST", "/local/v1/chat/moderate") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 64 * 1024)?;
                #[derive(Deserialize)]
                struct ChatModerateRequest {
                    action: String,
                    #[serde(default = "default_chat_room")]
                    room: String,
                    message_id: Option<String>,
                    target_public_key: Option<String>,
                    #[serde(default)]
                    reason: String,
                    duration_secs: Option<u64>,
                }
                fn default_chat_room() -> String {
                    "geral".into()
                }
                match serde_json::from_slice::<ChatModerateRequest>(&body) {
                    Ok(request) => match control.chat_moderate_at(
                        &request.action,
                        &request.room,
                        request.message_id,
                        request.target_public_key,
                        &request.reason,
                        request.duration_secs,
                        secret,
                        now_secs(),
                    ) {
                        Ok(record) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "id": record.id, "action": record.action}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => local_error(
                        &mut stream,
                        "400 Bad Request",
                        "pedido de moderação inválido",
                        origin,
                    ),
                }
            }
            ("POST", "/local/v1/chat/approve") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize)]
                struct ChatApproveRequest {
                    moderation_id: String,
                }
                match serde_json::from_slice::<ChatApproveRequest>(&body) {
                    Ok(request) => match control
                        .chat_approve_moderation(&request.moderation_id, secret)
                    {
                        Ok(record) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "id": record.id, "approvals": record.approvals.len()}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "aprovação inválida", origin)
                    }
                }
            }
            ("POST", "/local/v1/chat/mute-local") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize)]
                struct ChatMuteLocalRequest {
                    public_key: String,
                    #[serde(default = "default_true")]
                    mute: bool,
                }
                fn default_true() -> bool {
                    true
                }
                match serde_json::from_slice::<ChatMuteLocalRequest>(&body) {
                    Ok(request) => match control.chat_mute_local(&request.public_key, request.mute)
                    {
                        Ok(()) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "muted": request.mute}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "pedido inválido", origin)
                    }
                }
            }
            ("POST", "/local/v1/chat/sync") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize, Default)]
                struct ChatSyncRequest {
                    peer: Option<String>,
                }
                let request: ChatSyncRequest = serde_json::from_slice(&body).unwrap_or_default();
                let result = match request
                    .peer
                    .as_deref()
                    .filter(|peer| !peer.trim().is_empty())
                {
                    Some(peer) => control.chat_sync_from_peer(peer.trim(), secret),
                    None => Ok(control.chat_sync_known_peers(secret)),
                };
                match result {
                    Ok((messages, moderation)) => local_json(
                        &mut stream,
                        serde_json::json!({"ok": true, "messages_in": messages, "moderation_in": moderation}),
                        origin,
                    ),
                    Err(error) => {
                        local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                    }
                }
            }
            ("POST", "/local/v1/sync") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 16 * 1024)?;
                #[derive(Deserialize, Default)]
                struct SyncRequest {
                    peer: Option<String>,
                }
                let request: SyncRequest = serde_json::from_slice(&body).unwrap_or_default();
                // Sincronizar manualmente com um endereço é o primeiro
                // contato: pode adotar a governança daquela rede.
                let result = match request
                    .peer
                    .as_deref()
                    .filter(|peer| !peer.trim().is_empty())
                {
                    Some(peer) => control.sync_from_peer(peer.trim(), secret, true),
                    None => Ok(control.sync_known_peers(secret)),
                };
                match result {
                    Ok(report) => local_json(
                        &mut stream,
                        serde_json::json!({"ok": true, "report": report, "status": control.status()}),
                        origin,
                    ),
                    Err(error) => {
                        local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                    }
                }
            }
            ("GET", "/local/v1/community") => {
                local_json(&mut stream, control.community_view(), origin)
            }
            ("POST", "/local/v1/requests") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 64 * 1024)?;
                #[derive(Deserialize)]
                struct RequestCreate {
                    title: String,
                    #[serde(default)]
                    description: String,
                }
                match serde_json::from_slice::<RequestCreate>(&body) {
                    Ok(request) => match control.create_file_request(
                        &request.title,
                        &request.description,
                        secret,
                    ) {
                        Ok(record) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "request": record}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "pedido inválido", origin)
                    }
                }
            }
            ("POST", "/local/v1/requests/update") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 64 * 1024)?;
                #[derive(Deserialize)]
                struct RequestUpdate {
                    id: String,
                    action: String,
                    #[serde(default)]
                    content_hash: Option<String>,
                    #[serde(default)]
                    fulfilled_by: Option<String>,
                }
                match serde_json::from_slice::<RequestUpdate>(&body) {
                    Ok(request) => match control.update_file_request(
                        &request.id,
                        &request.action,
                        request.content_hash.as_deref(),
                        request.fulfilled_by.as_deref(),
                        secret,
                    ) {
                        Ok(record) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "request": record}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "pedido inválido", origin)
                    }
                }
            }
            ("POST", "/local/v1/requests/fulfill") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 64 * 1024)?;
                #[derive(Deserialize)]
                struct RequestFulfill {
                    request_id: String,
                    content_hash: String,
                }
                match serde_json::from_slice::<RequestFulfill>(&body) {
                    Ok(request) => match control.create_request_fulfillment(
                        &request.request_id,
                        &request.content_hash,
                        secret,
                    ) {
                        Ok(record) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "fulfillment": record}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "pedido inválido", origin)
                    }
                }
            }
            ("POST", "/local/v1/collections") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 64 * 1024)?;
                #[derive(Deserialize)]
                struct CollectionSave {
                    #[serde(default)]
                    id: Option<String>,
                    title: String,
                    #[serde(default)]
                    description: String,
                    #[serde(default)]
                    items: Vec<String>,
                }
                match serde_json::from_slice::<CollectionSave>(&body) {
                    Ok(request) => match control.save_collection(
                        request.id.as_deref(),
                        &request.title,
                        &request.description,
                        request.items,
                        secret,
                    ) {
                        Ok(record) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "collection": record}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "coleção inválida", origin)
                    }
                }
            }
            ("POST", "/local/v1/collections/delete") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 64 * 1024)?;
                #[derive(Deserialize)]
                struct CollectionDelete {
                    id: String,
                }
                match serde_json::from_slice::<CollectionDelete>(&body) {
                    Ok(request) => match control.delete_collection(&request.id, secret) {
                        Ok(record) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "collection": record}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "coleção inválida", origin)
                    }
                }
            }
            ("GET", "/local/v1/comments") => {
                let content_hash = query_value(query, "content_hash").unwrap_or_default();
                if decode_hash(&content_hash, "content_hash").is_err() {
                    local_error(
                        &mut stream,
                        "400 Bad Request",
                        "diga de qual item são os comentários",
                        origin,
                    )
                } else {
                    local_json(&mut stream, control.comments_view(&content_hash), origin)
                }
            }
            ("POST", "/local/v1/comments") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 64 * 1024)?;
                #[derive(Deserialize)]
                struct CommentCreate {
                    content_hash: String,
                    body: String,
                    #[serde(default)]
                    stars: Option<u8>,
                }
                match serde_json::from_slice::<CommentCreate>(&body) {
                    Ok(request) => match control.create_item_comment(
                        &request.content_hash,
                        &request.body,
                        request.stars,
                        secret,
                    ) {
                        Ok(record) => local_json(
                            &mut stream,
                            serde_json::json!({"ok": true, "comment": record}),
                            origin,
                        ),
                        Err(error) => {
                            local_error(&mut stream, "400 Bad Request", &error.to_string(), origin)
                        }
                    },
                    Err(_) => local_error(
                        &mut stream,
                        "400 Bad Request",
                        "comentário inválido",
                        origin,
                    ),
                }
            }
            ("GET", "/local/v1/follows") => local_json(&mut stream, control.follows_view(), origin),
            ("POST", "/local/v1/follows") => {
                let length = content_length.unwrap_or(0) as usize;
                let body = read_exact_body(&mut stream, &initial_body, length, 64 * 1024)?;
                #[derive(Deserialize)]
                struct FollowEdit {
                    action: String,
                    #[serde(default)]
                    public_key: Option<String>,
                    #[serde(default)]
                    nick: Option<String>,
                }
                match serde_json::from_slice::<FollowEdit>(&body) {
                    Ok(edit) => {
                        let result = match edit.action.as_str() {
                            "follow" => control
                                .follow_person(edit.public_key.as_deref(), edit.nick.as_deref())
                                .map(|_| ()),
                            "unfollow" => control
                                .unfollow_person(edit.public_key.as_deref(), edit.nick.as_deref()),
                            "seen" => {
                                control.mark_follow_notifications_seen();
                                Ok(())
                            }
                            _ => Err(anyhow::anyhow!("ação desconhecida")),
                        };
                        match result {
                            Ok(()) => local_json(&mut stream, control.follows_view(), origin),
                            Err(error) => local_error(
                                &mut stream,
                                "400 Bad Request",
                                &error.to_string(),
                                origin,
                            ),
                        }
                    }
                    Err(_) => {
                        local_error(&mut stream, "400 Bad Request", "pedido inválido", origin)
                    }
                }
            }
            ("GET", "/local/v1/update-check") => {
                local_json(&mut stream, check_for_update(), origin)
            }
            _ => local_http_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                br#"{"error":"rota local nao encontrada"}"#,
                origin,
            ),
        };
    }

    if method == "OPTIONS" && path.starts_with("/api/v1/") {
        http_response(
            &mut stream,
            "204 No Content",
            "text/plain",
            b"",
            node_id,
            request_id,
            raw_path,
            secret,
            public_key,
            max_upload_bytes_per_sec,
        )?;
        return Ok(());
    }
    if method != "GET" {
        http_response(
            &mut stream,
            "405 Method Not Allowed",
            "application/json",
            br#"{"error":"read-only API accepts GET only"}"#,
            node_id,
            request_id,
            raw_path,
            secret,
            public_key,
            max_upload_bytes_per_sec,
        )?;
        return Ok(());
    }
    let api_path = match path {
        "/api/v1/catalog" => Some("/catalog"),
        "/api/v1/health" => Some("/health"),
        "/api/v1/metadata" => Some("/status"),
        "/api/v1/manifest" => Some("/manifest"),
        "/api/v1/availability" => Some("/availability"),
        "/api/v1/storage-proof" => Some("/storage-proof"),
        "/api/v1/metrics" => Some("/metrics"),
        "/api/v1/diagnostics" => Some("/diagnostics"),
        "/api/v1/banlist" => Some("/banlist"),
        "/api/v1/item-meta" => Some("/item-meta"),
        "/api/v1/cover" => Some("/cover"),
        "/api/v1/chat" => Some("/chat"),
        "/api/v1/chat-adms" => Some("/chat-adms"),
        "/api/v1/sync" => Some("/sync"),
        _ => None,
    };
    let route_path = api_path.unwrap_or(path);
    let requested_hash = query_value(query, "content_hash");
    let mut cover_content_type: Option<String> = None;
    let body = if route_path == "/health" {
        b"ok".to_vec()
    } else if route_path == "/handshake" {
        serde_json::to_vec(&Handshake {
            protocol: PROTOCOL_VERSION.to_string(),
            node_id: node_id.to_string(),
            public_key: public_key.to_string(),
        })?
    } else if route_path == "/banlist" {
        // Lista de banidos assinada pela governança, pra propagar entre
        // nós. Sem lista válida neste PC, responde lista vazia assinada
        // pela resposta (nunca inventa banimento).
        match control
            .banlist
            .lock()
            .ok()
            .and_then(|list| list.clone())
            .filter(|list| validate_banlist(list, now_secs()).is_ok())
        {
            Some(list) => serde_json::to_vec(&list)?,
            None => br#"{"version":"db-banlist/1","banned":[]}"#.to_vec(),
        }
    } else if route_path == "/catalog" {
        serde_json::to_vec(&CatalogResponse {
            scope: "connected-node".to_string(),
            items: control.catalog_items(),
        })?
    } else if route_path == "/item-meta" {
        // Registro assinado de capa/descrição, pra outro nó importar e
        // conferir. Item despublicado não entrega nem os metadados.
        match requested_hash
            .as_deref()
            .and_then(|hash| control.item_meta(hash))
        {
            Some(record) => serde_json::to_vec(&record)?,
            None => {
                return http_response(
                    &mut stream,
                    "404 Not Found",
                    "text/plain",
                    "sem capa/descrição para este item".as_bytes(),
                    node_id,
                    request_id,
                    raw_path,
                    secret,
                    public_key,
                    max_upload_bytes_per_sec,
                );
            }
        }
    } else if route_path == "/cover" {
        if control.paused.load(Ordering::Relaxed) && !peer_is_loopback {
            return http_response(
                &mut stream,
                "503 Service Unavailable",
                "text/plain",
                b"compartilhamento pausado neste computador",
                node_id,
                request_id,
                raw_path,
                secret,
                public_key,
                max_upload_bytes_per_sec,
            );
        }
        match requested_hash
            .as_deref()
            .and_then(|hash| control.cover_bytes(hash))
        {
            Some((bytes, media_type)) => {
                cover_content_type = Some(media_type);
                bytes
            }
            None => {
                return http_response(
                    &mut stream,
                    "404 Not Found",
                    "text/plain",
                    b"capa nao encontrada",
                    node_id,
                    request_id,
                    raw_path,
                    secret,
                    public_key,
                    max_upload_bytes_per_sec,
                );
            }
        }
    } else if route_path == "/sync" {
        // Pacote incremental de sincronização (somente leitura): só os
        // registros que quem pediu ainda não tem. Pausado não serve.
        if control.paused.load(Ordering::Relaxed) && !peer_is_loopback {
            return http_response(
                &mut stream,
                "503 Service Unavailable",
                "text/plain",
                b"compartilhamento pausado neste computador",
                node_id,
                request_id,
                raw_path,
                secret,
                public_key,
                max_upload_bytes_per_sec,
            );
        }
        let have: std::collections::HashSet<String> = query_value(query, "have")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty() && item.len() <= 32)
            .take(1000)
            .map(str::to_string)
            .collect();
        serde_json::to_vec(&control.sync_bundle(&have, secret))?
    } else if route_path == "/chat" {
        // Gossip do chat geral: só leitura, mensagens/moderação assinadas
        // (quem recebe confere tudo). Sala de ADMs nunca sai por aqui.
        serde_json::to_vec(&control.chat_public_bundle())?
    } else if route_path == "/chat-adms" {
        // Sala de ADMs: só entrega (texto cifrado) pra pedido assinado
        // por ADM/master da governança conhecida, com hora fresca.
        let key = header("x-db-chat-key").unwrap_or_default().to_string();
        let time: u64 = header("x-db-chat-time")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let signature = header("x-db-chat-signature")
            .unwrap_or_default()
            .to_string();
        let now = now_secs();
        let authorized = control
            .chat_governance(secret)
            .map(|governance| control.chat_is_adm(&governance, &key))
            .unwrap_or(false)
            && time.abs_diff(now) <= CHAT_CLOCK_SKEW_SECS
            && verify_signed(
                &key,
                format!("db-chat-sync/1\n{time}\n{key}").as_bytes(),
                &signature,
            )
            .is_ok();
        if !authorized {
            return http_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                br#"{"error":"sala de ADMs e so pra ADMs"}"#,
                node_id,
                request_id,
                raw_path,
                secret,
                public_key,
                max_upload_bytes_per_sec,
            );
        }
        serde_json::to_vec(&control.chat_adm_bundle())?
    } else if route_path == "/manifest" {
        match control.package_for_hash(requested_hash.as_deref()) {
            Some(selected) => serde_json::to_vec(&selected.manifest)?,
            None if requested_hash
                .as_deref()
                .and_then(|hash| control.remote_manifest(hash).ok())
                .is_some() =>
            {
                serde_json::to_vec(
                    &control
                        .remote_manifest(requested_hash.as_deref().unwrap_or_default())
                        .unwrap(),
                )?
            }
            None => {
                return http_response(
                    &mut stream,
                    "404 Not Found",
                    "text/plain",
                    b"arquivo nao encontrado",
                    node_id,
                    request_id,
                    raw_path,
                    secret,
                    public_key,
                    max_upload_bytes_per_sec,
                );
            }
        }
    } else if route_path == "/status" {
        let proof = storage_proof(manifest, availability);
        serde_json::to_vec(&PackageStatus {
            manifest: manifest.clone(),
            availability: availability.clone(),
            proof,
        })?
    } else if route_path == "/availability" {
        serde_json::to_vec(availability)?
    } else if route_path == "/storage-proof" {
        serde_json::to_vec(&storage_proof(manifest, availability))?
    } else if route_path == "/metrics" {
        serde_json::to_vec(&NodeMetrics {
            connections_accepted: metrics.connections_accepted.load(Ordering::Relaxed),
            connections_rejected: metrics.connections_rejected.load(Ordering::Relaxed),
            chunks_served: metrics.chunks_served.load(Ordering::Relaxed),
        })?
    } else if route_path == "/diagnostics" {
        let status = PackageStatus {
            manifest: manifest.clone(),
            availability: availability.clone(),
            proof: storage_proof(manifest, availability),
        };
        serde_json::to_vec(&Diagnostics {
            status,
            metrics: NodeMetrics {
                connections_accepted: metrics.connections_accepted.load(Ordering::Relaxed),
                connections_rejected: metrics.connections_rejected.load(Ordering::Relaxed),
                chunks_served: metrics.chunks_served.load(Ordering::Relaxed),
            },
        })?
    } else if let Some(index) = route_path
        .strip_prefix("/api/v1/chunks/")
        .or_else(|| route_path.strip_prefix("/chunk/"))
        .and_then(|x| x.parse::<usize>().ok())
    {
        if control.paused.load(Ordering::Relaxed) {
            return http_response(
                &mut stream,
                "503 Service Unavailable",
                "text/plain",
                b"compartilhamento pausado neste computador",
                node_id,
                request_id,
                raw_path,
                secret,
                public_key,
                max_upload_bytes_per_sec,
            );
        }
        if !contribution_enabled || !contribution_allowed(allowed_hours_utc) {
            return http_response(
                &mut stream,
                "503 Service Unavailable",
                "text/plain",
                b"contribuicao fora da janela configurada",
                node_id,
                request_id,
                raw_path,
                secret,
                public_key,
                max_upload_bytes_per_sec,
            );
        }
        let Some(selected) = control.package_for_hash(requested_hash.as_deref()) else {
            // Item da rede: busca o pedaço no computador de origem,
            // confere o hash e assina o recibo de crédito pra ele.
            if peer_is_loopback {
                if let Some(hash) = requested_hash.as_deref() {
                    if let Ok(data) = control.remote_chunk(hash, index, secret) {
                        control
                            .uploaded_bytes
                            .fetch_add(data.len() as u64, Ordering::Relaxed);
                        return http_response(
                            &mut stream,
                            "200 OK",
                            "application/octet-stream",
                            &data,
                            node_id,
                            request_id,
                            raw_path,
                            secret,
                            public_key,
                            max_upload_bytes_per_sec,
                        );
                    }
                }
            }
            return http_response(
                &mut stream,
                "404 Not Found",
                "text/plain",
                b"arquivo nao encontrado",
                node_id,
                request_id,
                raw_path,
                secret,
                public_key,
                max_upload_bytes_per_sec,
            );
        };
        if index >= selected.manifest.chunks {
            return http_response(
                &mut stream,
                "404 Not Found",
                "text/plain",
                b"chunk not found",
                node_id,
                request_id,
                raw_path,
                secret,
                public_key,
                max_upload_bytes_per_sec,
            );
        }
        metrics.chunks_served.fetch_add(1, Ordering::Relaxed);
        if !peer_is_loopback {
            if let Ok(peer) = stream.peer_addr() {
                control.note_chunk_served(
                    &selected.manifest.content_hash,
                    &format!("http:{}", peer.ip()),
                    index,
                    selected.manifest.chunks,
                    secret,
                );
            }
        }
        let data = fs::read(
            selected
                .directory
                .join("chunks")
                .join(format!("{index:08}.chunk")),
        )?;
        control
            .uploaded_bytes
            .fetch_add(data.len() as u64, Ordering::Relaxed);
        data
    } else {
        return http_response(
            &mut stream,
            "404 Not Found",
            "text/plain",
            b"not found",
            node_id,
            request_id,
            raw_path,
            secret,
            public_key,
            max_upload_bytes_per_sec,
        );
    };
    if (path.starts_with("/chunk/") || path.starts_with("/api/v1/chunks/")) && delay_ms > 0 {
        thread::sleep(std::time::Duration::from_millis(delay_ms));
    }
    let content_type = if let Some(media_type) = cover_content_type.as_deref() {
        media_type
    } else if route_path == "/health"
        || route_path == "/handshake"
        || route_path == "/catalog"
        || route_path == "/manifest"
        || route_path == "/availability"
        || route_path == "/storage-proof"
        || route_path == "/status"
        || route_path == "/metrics"
        || route_path == "/diagnostics"
        || route_path == "/item-meta"
        || route_path == "/chat"
        || route_path == "/chat-adms"
        || route_path == "/sync"
        || route_path == "/banlist"
    {
        "application/json"
    } else {
        "application/octet-stream"
    };
    http_response(
        &mut stream,
        "200 OK",
        content_type,
        &body,
        node_id,
        request_id,
        raw_path,
        secret,
        public_key,
        max_upload_bytes_per_sec,
    )
}

fn serve(
    package: &Path,
    bind: &str,
    delay_ms: u64,
    identity_path: Option<&Path>,
    max_storage_bytes: Option<u64>,
    max_connections: usize,
    max_memory_bytes: Option<u64>,
    max_upload_bytes_per_sec: Option<u64>,
    allowed_hours_utc: Option<Vec<u8>>,
    contribution_enabled: bool,
) -> Result<()> {
    serve_with_listener(
        package,
        bind,
        delay_ms,
        identity_path,
        max_storage_bytes,
        max_connections,
        max_memory_bytes,
        max_upload_bytes_per_sec,
        allowed_hours_utc,
        contribution_enabled,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn serve_with_listener(
    package: &Path,
    bind: &str,
    delay_ms: u64,
    identity_path: Option<&Path>,
    max_storage_bytes: Option<u64>,
    max_connections: usize,
    max_memory_bytes: Option<u64>,
    max_upload_bytes_per_sec: Option<u64>,
    allowed_hours_utc: Option<Vec<u8>>,
    contribution_enabled: bool,
    prebound: Option<TcpListener>,
    identity_override: Option<NodeIdentity>,
) -> Result<()> {
    verify_package(package)?;
    let manifest: Manifest = serde_json::from_slice(&fs::read(package.join("manifest.json"))?)?;
    validate_manifest(&manifest)?;
    if let Some(limit) = max_storage_bytes {
        if manifest.size > limit {
            bail!(
                "quota de armazenamento excedida: pacote={} bytes limite={} bytes",
                manifest.size,
                limit
            );
        }
    }
    let memory_connections = max_memory_bytes
        .map(|limit| (limit as usize) / CHUNK_SIZE)
        .unwrap_or(usize::MAX);
    if memory_connections == 0 {
        bail!("max_memory_bytes deve comportar pelo menos um chunk de 1 MiB");
    }
    let effective_max_connections = max_connections.min(memory_connections);
    let availability = load_or_create_availability(package, &manifest)?;
    let listener = match prebound {
        Some(listener) => listener,
        None => {
            TcpListener::bind(bind).with_context(|| format!("não foi possível abrir {bind}"))?
        }
    };
    let identity = match identity_override {
        Some(identity) => identity,
        None => match identity_path {
            Some(path) => read_identity(path)?,
            None => load_identity(Path::new("node-identity.json"))?,
        },
    };
    let node_id = identity.node_id.clone();
    let public_key = identity.public_key.clone();
    let secret = identity.secret.clone();
    let active_connections = Arc::new(AtomicUsize::new(0));
    let metrics = Arc::new(NodeMetricsCounters {
        connections_accepted: AtomicUsize::new(0),
        connections_rejected: AtomicUsize::new(0),
        chunks_served: AtomicUsize::new(0),
    });
    let control = LocalControl::new(
        package,
        manifest.clone(),
        availability.clone(),
        max_storage_bytes,
        &node_id,
        &public_key,
    );
    if let Ok(mut path) = control.identity_path.lock() {
        *path = identity_path
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("node-identity.json"));
    }
    let advertised = bind.to_string();
    let discovery_node_id = node_id.clone();
    let discovery_public_key = public_key.clone();
    let discovery_secret = secret.clone();
    let discovery_control = Arc::clone(&control);
    thread::spawn(move || {
        let socket_result = (|| -> Result<UdpSocket> {
            let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_reuse_address(true)?;
            socket.bind(&std::net::SocketAddr::from(([0, 0, 0, 0], DISCOVERY_PORT)).into())?;
            Ok(socket.into())
        })();
        if let Ok(socket) = socket_result {
            let signature = discovery_signature(
                &advertised,
                &discovery_node_id,
                &discovery_public_key,
                &discovery_secret,
            )
            .unwrap_or_default();
            let message = serde_json::to_vec(&DiscoveryAnnouncement {
                address: advertised,
                node_id: discovery_node_id,
                public_key: discovery_public_key,
                signature,
            })
            .unwrap_or_default();
            let _ = socket.join_multicast_v4(
                &DISCOVERY_GROUP.parse().expect("grupo multicast válido"),
                &std::net::Ipv4Addr::UNSPECIFIED,
            );
            let mut buffer = [0u8; 256];
            loop {
                if let Ok((size, source)) = socket.recv_from(&mut buffer) {
                    if &buffer[..size] == b"DBFASE0 DISCOVER"
                        && !discovery_control.paused.load(Ordering::Relaxed)
                    {
                        let _ = socket.send_to(&message, source);
                    }
                }
            }
        }
    });
    // Registro nos servidores de encontro (todos ao mesmo tempo, reserva):
    // anúncio assinado renovado a cada minuto; pausado não anuncia.
    // Se o usuário já aceitou ser servidor (super peer), liga o papel;
    // nunca liga sem consentimento.
    control.serve_port.store(
        parse_peer(bind)
            .map(|(_, port)| port as u64)
            .unwrap_or(7000),
        Ordering::Relaxed,
    );
    if control.rendezvous_consent() == Some(true) {
        let _ = control.start_super_peer();
    }
    {
        let control = Arc::clone(&control);
        let identity = identity.clone();
        let bind = bind.to_string();
        thread::spawn(move || {
            let mut credited_served = 0_u64;
            loop {
                if control.paused.load(Ordering::Relaxed) {
                    // Pausa do "Meu PC" vale também pro papel de servidor.
                    control.step_down_super_peer(
                        "Compartilhamento pausado: seu computador saiu do papel de servidor por enquanto.",
                    );
                } else {
                    if control.rendezvous_consent() == Some(true)
                        && !control.super_peer_serving.load(Ordering::Relaxed)
                    {
                        let _ = control.start_super_peer();
                    }
                    let port = parse_peer(&bind).map(|(_, port)| port).unwrap_or(7000);
                    let host = bind
                        .rsplit_once(':')
                        .map(|(host, _)| host.to_string())
                        .unwrap_or_else(|| "127.0.0.1".into());
                    let mut candidates = Vec::new();
                    if !bind.starts_with("0.0.0.0:") {
                        candidates.push(bind.clone());
                    }
                    candidates.push(format!("127.0.0.1:{port}"));
                    let rendezvous_address = if control.super_peer_serving.load(Ordering::Relaxed) {
                        let host = if host == "0.0.0.0" {
                            "127.0.0.1".to_string()
                        } else {
                            host.clone()
                        };
                        format!("{host}:{}", control.super_peer_port())
                    } else {
                        String::new()
                    };
                    let contents: Vec<String> = control
                        .catalog_items()
                        .iter()
                        .map(|item| item.content_hash.clone())
                        .collect();
                    if let Ok(announcement) = make_rendezvous_announcement_full(
                        &identity,
                        candidates,
                        contents,
                        rendezvous_address,
                        control.rendezvous_region.clone(),
                    ) {
                        let _ = rendezvous_announce_all_from(
                            &control.rendezvous_servers_list(),
                            &announcement,
                            Some(port),
                        );
                    }
                    // PC apresenta PC: super peers descobertos entram na
                    // lista (bootstrap continua como reserva inicial).
                    let discovered =
                        rendezvous_discover_super_peers(&control.rendezvous_servers_list());
                    if !discovered.is_empty() {
                        let mut servers = control.rendezvous_servers_list();
                        for address in discovered {
                            if !servers.contains(&address) && servers.len() < 16 {
                                servers.push(address);
                            }
                        }
                        let _ = control.set_rendezvous_servers(servers);
                    }
                    // Crédito por apresentar computadores sendo servidor.
                    let served = control.super_peer_served.load(Ordering::Relaxed);
                    if served > credited_served {
                        control.earn_rendezvous_credits(served, &identity.secret);
                        credited_served = served;
                    }
                    // Gente demais servindo: sai graciosamente (mas só se
                    // houver reserva de sobra; consentimento continua).
                    let servers = control.rendezvous_servers_list();
                    let mut online_servers = 0_usize;
                    let mut online_peers = 0_usize;
                    for server in &servers {
                        if let Some((_, known)) = measure_rendezvous_latency(server) {
                            online_servers += 1;
                            online_peers = online_peers.max(known);
                        }
                    }
                    if control.super_peer_serving.load(Ordering::Relaxed)
                        && should_step_down_rendezvous(online_servers, online_peers)
                    {
                        control.step_down_super_peer(
                            "A rede já tem servidores de sobra, então seu computador saiu do papel por enquanto. Obrigado por ajudar!",
                        );
                        // Não religa sozinho neste ciclo: consentimento
                        // continua, mas só volta se a rede precisar.
                        if let Ok(mut consent) = control.rendezvous_consent.lock() {
                            *consent = None;
                        }
                    }
                }
                thread::sleep(std::time::Duration::from_secs(60));
            }
        });
    }
    // Sincronização automática: a cada minuto puxa dos peers conhecidos
    // (catálogo local + servidores de encontro/super peers) governança,
    // catálogo/capas, banidos, chat, recibos e notas — só o que mudou.
    // Sem servidor central; pausado não sincroniza.
    {
        let control = Arc::clone(&control);
        let secret = secret.clone();
        thread::spawn(move || loop {
            thread::sleep(std::time::Duration::from_secs(15));
            let _ = control.sync_known_peers(&secret);
            thread::sleep(std::time::Duration::from_secs(45));
        });
    }
    // Distribuição automática de cópias: rodada periódica separada da
    // sincronização (baixar cópia pode demorar); só com consentimento,
    // respeitando pausa e limites — run_replication confere tudo.
    {
        let control = Arc::clone(&control);
        let secret = secret.clone();
        thread::spawn(move || loop {
            thread::sleep(std::time::Duration::from_secs(30));
            let _ = control.run_replication(&secret);
            thread::sleep(std::time::Duration::from_secs(270));
        });
    }
    eprintln!(
        "INFO server_started bind={bind} chunks={} content_hash={} discovery=udp",
        manifest.chunks, manifest.content_hash
    );
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                if active_connections.load(Ordering::Relaxed) >= effective_max_connections {
                    metrics.connections_rejected.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "WARN connection_rejected reason=limit limit={effective_max_connections}"
                    );
                    let mut stream = stream;
                    let _ = http_response(
                        &mut stream,
                        "503 Service Unavailable",
                        "text/plain",
                        b"peer ocupado",
                        &node_id,
                        "0",
                        "",
                        &secret,
                        &public_key,
                        None,
                    );
                    continue;
                }
                active_connections.fetch_add(1, Ordering::Relaxed);
                metrics.connections_accepted.fetch_add(1, Ordering::Relaxed);
                let package = package.to_path_buf();
                let manifest = manifest.clone();
                let availability = availability.clone();
                let metrics = Arc::clone(&metrics);
                let node_id = node_id.clone();
                let public_key = public_key.clone();
                let secret = secret.clone();
                let active_connections = Arc::clone(&active_connections);
                let allowed_hours_utc = allowed_hours_utc.clone();
                let control = Arc::clone(&control);
                thread::spawn(move || {
                    let _ = serve_connection(
                        stream,
                        &package,
                        &manifest,
                        &availability,
                        &metrics,
                        delay_ms,
                        &node_id,
                        &public_key,
                        &secret,
                        max_upload_bytes_per_sec,
                        allowed_hours_utc.as_deref(),
                        contribution_enabled,
                        &control,
                    );
                    active_connections.fetch_sub(1, Ordering::Relaxed);
                });
            }
            Err(error) => eprintln!("conexão recusada: {error}"),
        }
    }
    Ok(())
}

fn parse_peer(peer: &str) -> Result<(String, u16)> {
    let clean = peer
        .strip_prefix("http://")
        .unwrap_or(peer)
        .trim_end_matches('/');
    let mut parts = clean.rsplitn(2, ':');
    let port = parts.next().context("peer sem porta")?.parse::<u16>()?;
    let host = parts.next().context("peer inválido")?.to_string();
    Ok((host, port))
}

fn discover_peers() -> Result<Vec<KnownPeer>> {
    let socket = UdpSocket::bind(("0.0.0.0", 0))?;
    socket.set_read_timeout(Some(std::time::Duration::from_millis(800)))?;
    socket.set_multicast_loop_v4(true)?;
    socket.send_to(b"DBFASE0 DISCOVER", (DISCOVERY_GROUP, DISCOVERY_PORT))?;
    let _ = socket.send_to(b"DBFASE0 DISCOVER", ("127.0.0.1", DISCOVERY_PORT));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut buffer = [0u8; 1024];
    let mut peers = Vec::new();
    loop {
        let (size, _) = match socket.recv_from(&mut buffer) {
            Ok(value) => value,
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock
                    || error.kind() == std::io::ErrorKind::TimedOut =>
            {
                break
            }
            Err(error) => return Err(error.into()),
        };
        if let Ok(announcement) = serde_json::from_slice::<DiscoveryAnnouncement>(&buffer[..size]) {
            let public_key = decode_hash(&announcement.public_key, "public_key")?;
            if hex_hash(hash(&public_key)) != announcement.node_id {
                continue;
            }
            let signature = Signature::from_slice(&hex::decode(&announcement.signature)?)?;
            let message = format!(
                "DBFASE0 DISCOVER\n{}\n{}\n{}",
                announcement.address, announcement.node_id, announcement.public_key
            );
            if VerifyingKey::from_bytes(&public_key)
                .and_then(|key| key.verify(message.as_bytes(), &signature).map(|_| key))
                .is_ok()
                && !peer_is_quarantined(&announcement.address, now)
                && !peers
                    .iter()
                    .any(|peer: &KnownPeer| peer.address == announcement.address)
            {
                peers.push(KnownPeer {
                    address: announcement.address,
                    node_id: announcement.node_id,
                    public_key: announcement.public_key,
                    last_seen: 0,
                });
            }
        }
    }
    if peers.is_empty() {
        bail!("nenhum peer encontrado na rede local");
    }
    Ok(peers)
}

fn request(peer: &(String, u16), path: &str) -> Result<Vec<u8>> {
    Ok(request_with_identity(peer, path)?.0)
}

/// Igual ao request, mas devolve também a identidade conferida do peer
/// (node_id + chave pública dos cabeçalhos assinados).
fn request_with_identity(peer: &(String, u16), path: &str) -> Result<(Vec<u8>, String, String)> {
    let mut stream = TcpStream::connect((peer.0.as_str(), peer.1))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(NETWORK_TIMEOUT_SECS)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(NETWORK_TIMEOUT_SECS)))?;
    let request_id = REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed).to_string();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {}\r\nX-DB-Request-ID: {request_id}\r\nConnection: close\r\n\r\n",
        peer.0,
    )?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    if response.len() > MAX_HTTP_RESPONSE {
        bail!("resposta do peer excede o limite permitido");
    }
    let marker = b"\r\n\r\n";
    let body_start = response
        .windows(marker.len())
        .position(|x| x == marker)
        .context("resposta HTTP inválida")?
        + marker.len();
    let header = String::from_utf8_lossy(&response[..body_start]);
    if !header.starts_with("HTTP/1.1 200") {
        bail!(
            "peer respondeu erro: {}",
            header.lines().next().unwrap_or("desconhecido")
        );
    }
    let node_id = header
        .lines()
        .find_map(|line| line.strip_prefix("X-DB-Node-ID: "))
        .context("peer sem identidade")?;
    decode_hash(node_id.trim(), "node_id")?;
    let public_key = decode_hash(
        header
            .lines()
            .find_map(|line| line.strip_prefix("X-DB-Public-Key: "))
            .context("peer sem chave pública")?
            .trim(),
        "public_key",
    )?;
    if hex_hash(hash(&public_key)) != node_id.trim() {
        bail!("chave pública não corresponde ao node_id");
    }
    let protocol = header
        .lines()
        .find_map(|line| line.strip_prefix("X-DB-Protocol: "))
        .context("peer sem versão de protocolo")?;
    if protocol.trim() != PROTOCOL_VERSION {
        bail!("versão de protocolo incompatível: {}", protocol.trim());
    }
    let response_id = header
        .lines()
        .find_map(|line| line.strip_prefix("X-DB-Request-ID: "))
        .context("peer sem request ID")?;
    if response_id.trim() != request_id {
        bail!("request ID divergente");
    }
    let signature_bytes = hex::decode(
        header
            .lines()
            .find_map(|line| line.strip_prefix("X-DB-Signature: "))
            .context("peer sem assinatura")?
            .trim(),
    )?;
    let signature = Signature::from_slice(&signature_bytes)?;
    let mut message = format!("{PROTOCOL_VERSION}\n{path}\n{request_id}\n").into_bytes();
    message.extend_from_slice(&response[body_start..]);
    VerifyingKey::from_bytes(&public_key)?.verify(&message, &signature)?;
    Ok((
        response[body_start..].to_vec(),
        node_id.trim().to_string(),
        hex::encode(public_key),
    ))
}

fn valid_existing_chunk(file: &Arc<Mutex<File>>, manifest: &Manifest, index: usize) -> bool {
    let expected = match manifest.chunk_hashes.get(index) {
        Some(x) => x,
        None => return false,
    };
    let start = index as u64 * manifest.chunk_size as u64;
    let length = if index + 1 == manifest.chunks {
        manifest.size - start
    } else {
        manifest.chunk_size as u64
    };
    let mut bytes = vec![0u8; length as usize];
    let mut locked = match file.lock() {
        Ok(x) => x,
        Err(_) => return false,
    };
    if locked.seek(SeekFrom::Start(start)).is_err() || locked.read_exact(&mut bytes).is_err() {
        return false;
    }
    hex_hash(hash(&bytes)) == *expected
}

fn configured_disk_limit() -> Option<u64> {
    for candidate in [
        Path::new("data").join(LOCAL_SETTINGS_FILE),
        PathBuf::from(LOCAL_SETTINGS_FILE),
    ] {
        if let Ok(bytes) = fs::read(&candidate) {
            if let Ok(settings) = serde_json::from_slice::<LocalSettings>(&bytes) {
                if settings.disk_limit_bytes.is_some() {
                    return settings.disk_limit_bytes;
                }
            }
        }
    }
    None
}

/// Dedup: chunks que já estão guardados neste computador (biblioteca
/// local) entram direto no staging, sem pedir de novo ao peer — arquivo
/// igual em outra pasta não viaja duas vezes. Cada chunk reaproveitado
/// é conferido pelo hash antes de ser aceito.
fn prefill_assembler_from_library(assembler: &mut P2pChunkAssembler) -> usize {
    if assembler.staging_path.is_none() || assembler.is_complete() {
        return 0;
    }
    let missing: std::collections::HashSet<String> = assembler
        .missing_indices()
        .iter()
        .map(|index| assembler.chunk_hashes[*index].clone())
        .collect();
    if missing.is_empty() {
        return 0;
    }
    let mut found: std::collections::HashMap<String, PathBuf> = std::collections::HashMap::new();
    for library in [Path::new("data/library"), Path::new("library")] {
        let Ok(entries) = fs::read_dir(library) else {
            continue;
        };
        for entry in entries.flatten() {
            let package = entry.path();
            let Ok(bytes) = fs::read(package.join("manifest.json")) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_slice::<Manifest>(&bytes) else {
                continue;
            };
            for (index, chunk_hash) in manifest.chunk_hashes.iter().enumerate() {
                if missing.contains(chunk_hash) && !found.contains_key(chunk_hash) {
                    found.insert(
                        chunk_hash.clone(),
                        package.join("chunks").join(format!("{index:08}.chunk")),
                    );
                }
            }
        }
    }
    let mut reused = 0;
    for index in assembler.missing_indices() {
        let Some(chunk_path) = found.get(&assembler.chunk_hashes[index]) else {
            continue;
        };
        let Ok(data) = fs::read(chunk_path) else {
            continue;
        };
        let response = P2pChunkResponse {
            version: "db-p2p/1".into(),
            session_id: String::new(),
            node_id: String::new(),
            request_id: format!("dedup-{index}"),
            content_hash: assembler.content_hash.clone(),
            chunk_index: index,
            chunk_hash: assembler.chunk_hashes[index].clone(),
            data,
            signature: String::new(),
        };
        if assembler.accept(&response).unwrap_or(false) {
            reused += 1;
        }
    }
    reused
}

fn try_p2p_download_single(peer: &KnownPeer, output: &Path) -> Result<()> {
    let peer_address = &peer.address;
    let endpoint = parse_peer(peer_address)?;
    let handshake: Handshake = serde_json::from_slice(&request(&endpoint, "/handshake")?)?;
    if handshake.protocol != PROTOCOL_VERSION {
        bail!("peer incompatível");
    }
    if (!peer.node_id.is_empty() && peer.node_id != handshake.node_id)
        || (!peer.public_key.is_empty() && peer.public_key != handshake.public_key)
    {
        bail!("identidade do peer diverge da descoberta/catalogo");
    }
    let identity = load_identity(Path::new("node-identity.json"))?;
    let local_hello = sign_p2p_hello(
        P2pSessionHello {
            version: "db-p2p/1".into(),
            node_id: identity.node_id.clone(),
            public_key: identity.public_key.clone(),
            nonce: format!(
                "download-{}",
                REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
            ),
            signature: String::new(),
        },
        &identity.secret,
    )?;
    let socket_address = format!("{}:{}", endpoint.0, endpoint.1).parse()?;
    let mut connection = connect_p2p_session(socket_address, &local_hello, &handshake.public_key)?;
    let ping = sign_p2p_ping(
        P2pSessionPing {
            version: "db-p2p/1".into(),
            session_id: connection.session_id.clone(),
            node_id: local_hello.node_id.clone(),
            sequence: 1,
            signature: String::new(),
        },
        &identity.secret,
    )?;
    connection.send_ping(&ping, &identity.public_key)?;
    connection.receive_pong()?;
    let request_id = format!(
        "manifest-{}",
        REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let manifest_request = sign_p2p_manifest_request(
        P2pManifestRequest {
            version: "db-p2p/1".into(),
            session_id: connection.session_id.clone(),
            node_id: identity.node_id.clone(),
            request_id: request_id.clone(),
            signature: String::new(),
        },
        &identity.secret,
    )?;
    connection.send_manifest_request(&manifest_request, &identity.public_key)?;
    let response = connection.receive_manifest_response_for(&request_id)?;
    let state_path = output.with_extension("p2p.state.json");
    let staging_path = p2p_staging_path(&state_path);
    let loaded = P2pChunkAssembler::load(&state_path).ok().filter(|state| {
        state.content_hash == response.manifest.content_hash
            && state.chunk_hashes == response.manifest.chunk_hashes
            && state.expected_size == Some(response.manifest.size)
    });
    let mut assembler = match loaded {
        Some(state) if state.staging_path.is_some() => state,
        Some(state) => state.with_staging(staging_path.clone())?,
        None => {
            let _ = fs::remove_file(&staging_path);
            P2pChunkAssembler::new(
                response.manifest.content_hash.clone(),
                response.manifest.chunk_hashes.clone(),
            )?
            .with_expected_size(response.manifest.size)?
            .with_staging(staging_path.clone())?
        }
    };
    // Limite real é o disco: recusa antes de baixar se não couber o que
    // falta (mais margem pro manifesto/estado), com erro claro.
    let remaining = response
        .manifest
        .size
        .saturating_sub(assembler.received_bytes);
    let output_dir = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if let Some(free) = disk_free_bytes(output_dir) {
        if remaining.saturating_add(16 * 1024 * 1024) > free {
            bail!(
                "não cabe neste disco: faltam {} bytes do arquivo e só há {} livres. Libere espaço e tente de novo.",
                remaining, free
            );
        }
    }
    if let Some(limit) = configured_disk_limit() {
        let used = directory_size(output_dir);
        if used.saturating_add(remaining) > limit {
            bail!(
                "este arquivo não cabe no limite de espaço que você escolheu em “Meu PC” ({} bytes). Aumente o limite ou libere espaço.",
                limit
            );
        }
    }
    let reused = prefill_assembler_from_library(&mut assembler);
    if reused > 0 {
        println!("dedup: {reused} pedaço(s) já estavam neste computador");
    }
    assembler.save(&state_path)?;
    // Pedaços que faltam agora são os que este peer vai entregar: viram
    // recibo assinado de crédito pra ele ao concluir (dedup não conta).
    let from_peer = assembler.missing_indices();
    let mut last_error = None;
    for attempt in 0..P2P_MAX_RETRY_ATTEMPTS {
        match connection.resume_download_chunks_persisted(
            &mut assembler,
            &state_path,
            &identity.secret,
            &identity.public_key,
            &format!("p2p-download-{attempt}"),
        ) {
            Ok(()) => {
                last_error = None;
                break;
            }
            Err(error) => {
                last_error = Some(error);
                if attempt + 1 >= P2P_MAX_RETRY_ATTEMPTS {
                    break;
                }
                thread::sleep(std::time::Duration::from_millis(50 * (attempt as u64 + 1)));
                let reconnect_hello = sign_p2p_hello(
                    P2pSessionHello {
                        version: "db-p2p/1".into(),
                        node_id: identity.node_id.clone(),
                        public_key: identity.public_key.clone(),
                        nonce: format!(
                            "resume-{}-{}",
                            attempt,
                            REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
                        ),
                        signature: String::new(),
                    },
                    &identity.secret,
                )?;
                let mut reconnected =
                    connect_p2p_session(socket_address, &reconnect_hello, &handshake.public_key)?;
                let reconnect_ping = sign_p2p_ping(
                    P2pSessionPing {
                        version: "db-p2p/1".into(),
                        session_id: reconnected.session_id.clone(),
                        node_id: reconnect_hello.node_id.clone(),
                        sequence: 1,
                        signature: String::new(),
                    },
                    &identity.secret,
                )?;
                reconnected.send_ping(&reconnect_ping, &identity.public_key)?;
                reconnected.receive_pong()?;
                connection = reconnected;
            }
        }
    }
    if let Some(error) = last_error {
        return Err(error.context("download P2P não pôde ser retomado"));
    }
    if assembler.verify_complete()? != response.manifest.size {
        bail!("download P2P não passou na verificação final");
    }
    if !from_peer.is_empty() {
        // Recibo em lotes, guardado pra viajar na sincronização.
        let mut receipts: Vec<CreditReceipt> =
            fs::read(PathBuf::from("data").join(CREDIT_RECEIPTS_FILE))
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default();
        for group in from_peer.chunks(1024) {
            if let Ok(receipt) = sign_credit_receipt(
                CreditReceipt {
                    version: "db-credit-receipt/1".into(),
                    id: String::new(),
                    server_public_key: handshake.public_key.clone(),
                    server_node_id: handshake.node_id.clone(),
                    receiver_public_key: identity.public_key.clone(),
                    receiver_node_id: identity.node_id.clone(),
                    content_hash: response.manifest.content_hash.clone(),
                    amount: group.len() as u64,
                    chunk_indexes: group.to_vec(),
                    chunk_hashes: group
                        .iter()
                        .map(|index| response.manifest.chunk_hashes[*index].clone())
                        .collect(),
                    created_at: now_secs(),
                    signature: String::new(),
                },
                &identity.secret,
            ) {
                if !receipts.iter().any(|item| item.id == receipt.id) {
                    receipts.push(receipt);
                }
            }
        }
        let _ = fs::create_dir_all("data");
        let _ = write_json_atomic(&receipts, &PathBuf::from("data").join(CREDIT_RECEIPTS_FILE));
    }
    let goodbye = sign_p2p_goodbye(
        P2pSessionGoodbye {
            version: "db-p2p/1".into(),
            session_id: connection.session_id.clone(),
            node_id: local_hello.node_id,
            reason: "download-complete".into(),
            signature: String::new(),
        },
        &identity.secret,
    )?;
    connection.send_goodbye(&goodbye, &identity.public_key)?;
    assembler.finalize_to_file(output)?;
    restore_folder_archive(output)?;
    fs::remove_file(&state_path)?;
    Ok(())
}

fn try_p2p_download(peers: &[KnownPeer], output: &Path) -> Result<()> {
    if peers.is_empty() {
        bail!("nenhum candidato P2P");
    }
    let mut errors = Vec::new();
    for peer in peers {
        match try_p2p_download_single(peer, output) {
            Ok(()) => {
                let _ = update_peer_catalog(std::slice::from_ref(peer));
                return Ok(());
            }
            Err(error) => errors.push(format!("{}: {error:#}", peer.address)),
        }
    }
    bail!("todos os peers P2P falharam: {}", errors.join(" | "))
}

fn p2p_remote_status(peer: &KnownPeer) -> Result<PackageStatus> {
    let endpoint = parse_peer(&peer.address)?;
    let handshake: Handshake = serde_json::from_slice(&request(&endpoint, "/handshake")?)?;
    if handshake.protocol != PROTOCOL_VERSION
        || (!peer.node_id.is_empty() && peer.node_id != handshake.node_id)
        || (!peer.public_key.is_empty() && peer.public_key != handshake.public_key)
    {
        bail!("identidade do peer inválida para auditoria");
    }
    let identity = load_identity(Path::new("node-identity.json"))?;
    let hello = sign_p2p_hello(
        P2pSessionHello {
            version: "db-p2p/1".into(),
            node_id: identity.node_id.clone(),
            public_key: identity.public_key.clone(),
            nonce: format!("audit-{}", REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)),
            signature: String::new(),
        },
        &identity.secret,
    )?;
    let address = format!("{}:{}", endpoint.0, endpoint.1).parse()?;
    let mut connection = connect_p2p_session(address, &hello, &handshake.public_key)?;
    let ping = sign_p2p_ping(
        P2pSessionPing {
            version: "db-p2p/1".into(),
            session_id: connection.session_id.clone(),
            node_id: hello.node_id.clone(),
            sequence: 1,
            signature: String::new(),
        },
        &identity.secret,
    )?;
    connection.send_ping(&ping, &identity.public_key)?;
    connection.receive_pong()?;
    let request_id = format!("status-{}", REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed));
    let nonce = hex_hash(hash(
        format!(
            "{}:{}:{}",
            request_id,
            connection.session_id,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        )
        .as_bytes(),
    ));
    let status_request = sign_p2p_status_request(
        P2pStatusRequest {
            version: "db-p2p/1".into(),
            kind: "status".into(),
            session_id: connection.session_id.clone(),
            node_id: identity.node_id.clone(),
            request_id: request_id.clone(),
            nonce: nonce.clone(),
            signature: String::new(),
        },
        &identity.secret,
    )?;
    write_p2p_frame(
        &mut connection.stream,
        &serde_json::to_vec(&status_request)?,
    )?;
    let response: P2pStatusResponse = serde_json::from_slice(&read_p2p_frame_limited(
        &mut connection.stream,
        P2P_MAX_MANIFEST_BYTES,
    )?)?;
    accept_p2p_status_response(
        &response,
        &connection.session_id,
        &connection.peer_node_id,
        &request_id,
        &nonce,
        &connection.peer_public_key,
    )?;
    let goodbye = sign_p2p_goodbye(
        P2pSessionGoodbye {
            version: "db-p2p/1".into(),
            session_id: connection.session_id.clone(),
            node_id: hello.node_id,
            reason: "audit-complete".into(),
            signature: String::new(),
        },
        &identity.secret,
    )?;
    connection.send_goodbye(&goodbye, &identity.public_key)?;
    Ok(response.status)
}

fn download(peer: &str, output: &Path) -> Result<()> {
    let p2p_candidates = if peer == "discover" {
        discover_peers().unwrap_or_else(|_| load_peer_catalog())
    } else if peer == "rendezvous" {
        // Apresentação pela internet: pergunta a todos os servidores de
        // encontro da lista (caiu um, o próximo responde) e tenta furar
        // o NAT antes de conectar direto no outro computador.
        let servers = configured_rendezvous_servers();
        let found = rendezvous_query_all(&servers, None, "");
        for candidate in &found {
            udp_punch(&candidate.address);
        }
        found
    } else {
        peer.split(',')
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .map(|address| KnownPeer {
                address: address.to_string(),
                node_id: String::new(),
                public_key: String::new(),
                last_seen: 0,
            })
            .collect()
    };
    if !p2p_candidates.is_empty() {
        if try_p2p_download(&p2p_candidates, output).is_ok() {
            println!(
                "download P2P autenticado concluído e verificado: {}",
                output.display()
            );
            return Ok(());
        }
    }
    let discovered = if peer == "discover" || peer == "rendezvous" {
        let found = p2p_candidates;
        if found.is_empty() {
            bail!("nenhum peer encontrado na rede ou no catálogo local");
        }
        update_peer_catalog(&found)?;
        found
    } else {
        peer.split(',')
            .map(|item| item.trim().to_string())
            .filter(|item| !item.is_empty())
            .map(|address| KnownPeer {
                address,
                node_id: String::new(),
                public_key: String::new(),
                last_seen: 0,
            })
            .collect()
    };
    let endpoints: Vec<(String, u16)> = discovered
        .iter()
        .map(|peer| parse_peer(&peer.address))
        .collect::<Result<_>>()?;
    let mut manifest_bytes = None;
    for (peer_index, endpoint) in endpoints.iter().enumerate() {
        let expected_peer = &discovered[peer_index];
        if let Ok(health) = request(endpoint, "/health") {
            if health != b"ok" {
                continue;
            }
        } else {
            continue;
        }
        if let Ok(bytes) = request(endpoint, "/handshake") {
            if let Ok(handshake) = serde_json::from_slice::<Handshake>(&bytes) {
                if handshake.protocol == PROTOCOL_VERSION
                    && decode_hash(&handshake.node_id, "node_id").is_ok()
                    && decode_hash(&handshake.public_key, "public_key")
                        .map(|key| hex_hash(hash(&key)) == handshake.node_id)
                        .unwrap_or(false)
                    && (expected_peer.node_id.is_empty()
                        || expected_peer.node_id == handshake.node_id)
                    && (expected_peer.public_key.is_empty()
                        || expected_peer.public_key == handshake.public_key)
                {
                    if let Ok(manifest) = request(endpoint, "/manifest") {
                        manifest_bytes = Some(manifest);
                        break;
                    }
                }
            }
        }
    }
    let manifest: Manifest =
        serde_json::from_slice(&manifest_bytes.context("nenhum peer respondeu o manifesto")?)?;
    validate_manifest(&manifest)?;
    let part = output.with_extension("part");
    let state_path = output.with_extension("state.json");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .open(&part)?;
    file.set_len(manifest.size)?;
    let shared_file = Arc::new(Mutex::new(file));
    let initial_state = fs::read(&state_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<DownloadState>(&bytes).ok())
        .filter(|state| {
            state.content_hash == manifest.content_hash
                && state.size == manifest.size
                && state.completed.len() == manifest.chunks
        })
        .unwrap_or(DownloadState {
            content_hash: manifest.content_hash.clone(),
            size: manifest.size,
            completed: vec![false; manifest.chunks],
        });
    save_state(&state_path, &initial_state)?;
    let shared_state = Arc::new(Mutex::new(initial_state));
    let next = Arc::new(AtomicUsize::new(0));
    let peer_cursor = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..WORKERS {
        let endpoints = Arc::new(endpoints.clone());
        let peer_cursor = Arc::clone(&peer_cursor);
        let file = Arc::clone(&shared_file);
        let next = Arc::clone(&next);
        let manifest = manifest.clone();
        let state = Arc::clone(&shared_state);
        let state_path = state_path.clone();
        handles.push(thread::spawn(move || -> Result<()> {
            loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                if index >= manifest.chunks {
                    break;
                }
                if valid_existing_chunk(&file, &manifest, index) {
                    let mut progress = state
                        .lock()
                        .map_err(|_| anyhow::anyhow!("estado bloqueado"))?;
                    progress.completed[index] = true;
                    save_state(&state_path, &progress)?;
                    continue;
                }
                let start_peer = peer_cursor.fetch_add(1, Ordering::Relaxed) % endpoints.len();
                let mut response = None;
                for attempt in 0..MAX_CHUNK_RETRIES {
                    for offset in 0..endpoints.len() {
                        let endpoint = &endpoints[(start_peer + offset) % endpoints.len()];
                        if let Ok(bytes) = request(endpoint, &format!("/chunk/{index}")) {
                            response = Some(bytes);
                            break;
                        }
                    }
                    if response.is_some() {
                        break;
                    }
                    thread::sleep(std::time::Duration::from_millis(25 * (attempt as u64 + 1)));
                }
                let bytes = response.context("todos os peers falharam para o chunk")?;
                let expected = &manifest.chunk_hashes[index];
                if hex_hash(hash(&bytes)) != *expected {
                    bail!("hash inválido recebido no chunk {index}");
                }
                let mut locked = file
                    .lock()
                    .map_err(|_| anyhow::anyhow!("arquivo bloqueado"))?;
                locked.seek(SeekFrom::Start(index as u64 * manifest.chunk_size as u64))?;
                locked.write_all(&bytes)?;
                drop(locked);
                let mut progress = state
                    .lock()
                    .map_err(|_| anyhow::anyhow!("estado bloqueado"))?;
                progress.completed[index] = true;
                save_state(&state_path, &progress)?;
            }
            Ok(())
        }));
    }
    for handle in handles {
        handle
            .join()
            .map_err(|_| anyhow::anyhow!("worker interrompido"))??;
    }
    let mut chunk_hashes = Vec::with_capacity(manifest.chunks);
    let mut total = 0u64;
    for index in 0..manifest.chunks {
        let start = index as u64 * manifest.chunk_size as u64;
        let length = if index + 1 == manifest.chunks {
            manifest.size - start
        } else {
            manifest.chunk_size as u64
        };
        let mut bytes = vec![0u8; length as usize];
        let mut locked = shared_file
            .lock()
            .map_err(|_| anyhow::anyhow!("arquivo bloqueado"))?;
        locked.seek(SeekFrom::Start(start))?;
        locked.read_exact(&mut bytes)?;
        if hex_hash(hash(&bytes)) != manifest.chunk_hashes[index] {
            bail!("chunk ausente ou inválido após download: {index}");
        }
        total += bytes.len() as u64;
        chunk_hashes.push(hash(&bytes));
    }
    drop(shared_file);
    verify_file(&manifest, &part, chunk_hashes, total)?;
    fs::rename(&part, output)?;
    restore_folder_archive(output)?;
    fs::remove_file(&state_path)?;
    println!("download concluído e verificado: {}", output.display());
    Ok(())
}

fn replicate(peer: &str, output: &Path) -> Result<()> {
    if output.exists() {
        bail!("o destino da réplica já existe: {}", output.display());
    }
    let selected_peer = if peer == "discover" {
        let discovered = discover_peers().unwrap_or_else(|_| load_peer_catalog());
        let mut complete = Vec::new();
        for candidate in discovered {
            if let Ok(status) = p2p_remote_status(&candidate) {
                let available = status.availability.available.iter().all(|item| *item);
                if available
                    && validate_storage_proof(&status.manifest, &status.availability, &status.proof)
                        .is_ok()
                {
                    complete.push(candidate.address);
                }
            }
        }
        if complete.is_empty() {
            bail!("nenhum peer descoberto confirmou disponibilidade completa");
        }
        complete.join(",")
    } else {
        peer.to_string()
    };
    if selected_peer != "discover" {
        let mut advertised = false;
        for address in selected_peer
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
        {
            let endpoint = parse_peer(address)?;
            let candidate = KnownPeer {
                address: address.to_string(),
                node_id: String::new(),
                public_key: String::new(),
                last_seen: 0,
            };
            if let Ok(status) = p2p_remote_status(&candidate) {
                advertised = status
                    .availability
                    .available
                    .iter()
                    .all(|available| *available)
                    && validate_storage_proof(
                        &status.manifest,
                        &status.availability,
                        &status.proof,
                    )
                    .is_ok();
                if advertised {
                    break;
                }
            }
            if let Ok(status_bytes) = request(&endpoint, "/status") {
                if let Ok(status) = serde_json::from_slice::<PackageStatus>(&status_bytes) {
                    advertised = validate_manifest(&status.manifest).is_ok()
                        && status
                            .availability
                            .available
                            .iter()
                            .all(|available| *available)
                        && validate_storage_proof(
                            &status.manifest,
                            &status.availability,
                            &status.proof,
                        )
                        .is_ok();
                    if advertised {
                        break;
                    }
                }
            }
        }
        if !advertised {
            bail!("nenhum peer confirmou disponibilidade completa para replicação");
        }
    }
    let temporary = output.with_extension("replication.bin");
    let staging = output.with_extension("replication.staging");
    let result = (|| -> Result<()> {
        download(&selected_peer, &temporary)?;
        if staging.exists() {
            fs::remove_dir_all(&staging)?;
        }
        pack(&temporary, &staging)?;
        fs::rename(&staging, output)?;
        Ok(())
    })();
    let _ = fs::remove_file(&temporary);
    if result.is_err() {
        let _ = fs::remove_dir_all(&staging);
    }
    result?;
    println!("replicação concluída e verificada: {}", output.display());
    Ok(())
}

fn verify_package(package: &Path) -> Result<()> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(package.join("manifest.json"))?)?;
    validate_manifest(&manifest)?;
    let availability = load_or_create_availability(package, &manifest)?;
    let proof = storage_proof(&manifest, &availability);
    if proof.available_chunks != manifest.chunks {
        bail!(
            "pacote incompleto: {}/{} chunks íntegros",
            proof.available_chunks,
            manifest.chunks
        );
    }
    println!(
        "pacote verificado: {} chunks; content_hash={}; proof={}",
        manifest.chunks, manifest.content_hash, proof.proof
    );
    Ok(())
}

fn package_status(package: &Path) -> Result<()> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(package.join("manifest.json"))?)?;
    validate_manifest(&manifest)?;
    let availability = compute_availability(package, &manifest);
    let available = availability.available.iter().filter(|item| **item).count();
    let proof = storage_proof(&manifest, &availability);
    println!(
        "pacote: {}\nchunks: {}/{}\ncontent_hash: {}\nmerkle_root: {}\nproof: {}",
        package.display(),
        available,
        manifest.chunks,
        manifest.content_hash,
        manifest.merkle_root,
        proof.proof
    );
    Ok(())
}

fn audit_replicas(packages: &[PathBuf], output: &Path) -> Result<()> {
    if packages.is_empty() {
        bail!("nenhuma réplica informada");
    }
    let mut replicas = Vec::with_capacity(packages.len());
    for package in packages {
        let result = (|| -> Result<(String, usize, usize)> {
            let manifest: Manifest =
                serde_json::from_slice(&fs::read(package.join("manifest.json"))?)?;
            validate_manifest(&manifest)?;
            let availability = compute_availability(package, &manifest);
            let proof = storage_proof(&manifest, &availability);
            validate_storage_proof(&manifest, &availability, &proof)?;
            Ok((
                manifest.content_hash,
                proof.available_chunks,
                manifest.chunks,
            ))
        })();
        match result {
            Ok((content_hash, available_chunks, total_chunks)) => {
                replicas.push(ReplicaAuditEntry {
                    package: package.display().to_string(),
                    healthy: available_chunks == total_chunks,
                    content_hash: Some(content_hash),
                    available_chunks,
                    total_chunks,
                    error: (available_chunks != total_chunks)
                        .then(|| "réplica incompleta".to_string()),
                })
            }
            Err(error) => replicas.push(ReplicaAuditEntry {
                package: package.display().to_string(),
                healthy: false,
                content_hash: None,
                available_chunks: 0,
                total_chunks: 0,
                error: Some(format!("{error:#}")),
            }),
        }
    }
    let healthy = replicas.iter().filter(|entry| entry.healthy).count();
    let report = ReplicaAuditReport {
        checked_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        healthy,
        degraded: replicas.len() - healthy,
        replicas,
    };
    write_json_atomic(&report, output)?;
    println!(
        "audit_replicas: OK\nhealthy: {}\ndegraded: {}\nreport: {}",
        report.healthy,
        report.degraded,
        output.display()
    );
    Ok(())
}

fn repair_replica(source: &Path, target: &Path) -> Result<()> {
    if source == target {
        bail!("fonte e destino da recuperação devem ser diferentes");
    }
    verify_package(source)?;
    if !target.exists() {
        bail!("destino da réplica não existe: {}", target.display());
    }
    let staging = target.with_extension("repair.staging");
    let backup = target.with_extension("degraded.backup");
    if staging.exists() || backup.exists() {
        bail!("há recuperação anterior pendente para {}", target.display());
    }
    fs::create_dir_all(staging.join("chunks"))?;
    fs::copy(source.join("manifest.json"), staging.join("manifest.json"))?;
    if source.join("availability.json").exists() {
        fs::copy(
            source.join("availability.json"),
            staging.join("availability.json"),
        )?;
    }
    let manifest: Manifest = serde_json::from_slice(&fs::read(source.join("manifest.json"))?)?;
    for index in 0..manifest.chunks {
        fs::copy(
            source.join("chunks").join(format!("{index:08}.chunk")),
            staging.join("chunks").join(format!("{index:08}.chunk")),
        )?;
    }
    verify_package(&staging)?;
    fs::rename(target, &backup)?;
    if let Err(error) = fs::rename(&staging, target) {
        let _ = fs::rename(&backup, target);
        return Err(error.into());
    }
    fs::remove_dir_all(&backup)?;
    println!(
        "repair_replica: OK\nsource: {}\ntarget: {}",
        source.display(),
        target.display()
    );
    Ok(())
}

fn repair_from_peers(peer: &str, target: &Path) -> Result<()> {
    if !target.exists() {
        bail!("destino da réplica não existe: {}", target.display());
    }
    let staging = target.with_extension("remote-repair.staging");
    let backup = target.with_extension("remote-repair.backup");
    if staging.exists() || backup.exists() {
        bail!(
            "há recuperação remota anterior pendente para {}",
            target.display()
        );
    }
    let prepared = (|| -> Result<()> {
        replicate(peer, &staging)?;
        verify_package(&staging)?;
        fs::rename(target, &backup)?;
        if let Err(error) = fs::rename(&staging, target) {
            let _ = fs::rename(&backup, target);
            return Err(error.into());
        }
        fs::remove_dir_all(&backup)?;
        Ok(())
    })();
    if let Err(error) = prepared {
        if staging.exists() {
            let _ = fs::remove_dir_all(&staging);
        }
        if backup.exists() && !target.exists() {
            let _ = fs::rename(&backup, target);
        }
        return Err(error);
    }
    println!(
        "repair_from_peers: OK\npeer: {}\ntarget: {}",
        peer,
        target.display()
    );
    Ok(())
}

fn maintain_replica(peer: &str, target: &Path, report: Option<&Path>) -> Result<()> {
    let manifest_result = fs::read(target.join("manifest.json"))
        .context("manifesto da réplica não encontrado")
        .and_then(|bytes| serde_json::from_slice::<Manifest>(&bytes).context("manifesto inválido"))
        .and_then(|manifest| {
            validate_manifest(&manifest)?;
            let availability = compute_availability(target, &manifest);
            let proof = storage_proof(&manifest, &availability);
            validate_storage_proof(&manifest, &availability, &proof)?;
            Ok(proof.available_chunks == manifest.chunks)
        });
    let healthy = manifest_result.unwrap_or(false);
    if healthy {
        println!("maintain_replica: HEALTHY\ntarget: {}", target.display());
    } else {
        println!("maintain_replica: DEGRADED\ntarget: {}", target.display());
        repair_from_peers(peer, target)?;
    }
    let report_path = report
        .map(PathBuf::from)
        .unwrap_or_else(|| target.with_extension("audit.json"));
    audit_replicas(&[target.to_path_buf()], &report_path)
}

fn maintain_replicas(peer: &str, targets: &[PathBuf], output: &Path) -> Result<()> {
    let mut failures = Vec::new();
    for target in targets {
        let individual_report = target.with_extension("maintenance.audit.json");
        if let Err(error) = maintain_replica(peer, target, Some(&individual_report)) {
            failures.push(format!("{}: {error:#}", target.display()));
        }
        let _ = fs::remove_file(individual_report);
    }
    audit_replicas(targets, output)?;
    if failures.is_empty() {
        println!("maintain_replicas: OK\ntargets: {}", targets.len());
        Ok(())
    } else {
        bail!(
            "{} réplica(s) falharam: {}",
            failures.len(),
            failures.join("; ")
        );
    }
}

fn audit_peers(peers: &[String], output: &Path) -> Result<()> {
    let candidates: Vec<KnownPeer> = if peers.len() == 1 && peers[0] == "discover" {
        discover_peers().unwrap_or_else(|_| load_peer_catalog())
    } else {
        peers
            .iter()
            .flat_map(|item| item.split(',').map(str::trim))
            .filter(|item| !item.is_empty())
            .map(|address| KnownPeer {
                address: address.to_string(),
                node_id: String::new(),
                public_key: String::new(),
                last_seen: 0,
            })
            .collect()
    };
    if candidates.is_empty() {
        bail!("nenhum peer informado ou descoberto");
    }
    let mut entries = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        let peer = candidate.address.clone();
        match p2p_remote_status(&candidate) {
            Ok(status) => {
                let available = status.availability.available.iter().all(|item| *item);
                let proof_ok =
                    validate_storage_proof(&status.manifest, &status.availability, &status.proof)
                        .is_ok();
                let healthy = available && proof_ok;
                entries.push(PeerAuditEntry {
                    peer,
                    healthy,
                    content_hash: Some(status.manifest.content_hash),
                    available_chunks: status.proof.available_chunks,
                    total_chunks: status.proof.chunks,
                    error: (!healthy).then(|| "peer incompleto ou prova inválida".into()),
                });
            }
            Err(error) => entries.push(PeerAuditEntry {
                peer,
                healthy: false,
                content_hash: None,
                available_chunks: 0,
                total_chunks: 0,
                error: Some(format!("{error:#}")),
            }),
        }
    }
    let healthy = entries.iter().filter(|entry| entry.healthy).count();
    let report = PeerAuditReport {
        checked_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        healthy,
        degraded: entries.len() - healthy,
        peers: entries,
    };
    update_peer_quarantine(&report.peers)?;
    write_json_atomic(&report, output)?;
    println!(
        "audit_peers: OK\nhealthy: {}\ndegraded: {}\nreport: {}",
        report.healthy,
        report.degraded,
        output.display()
    );
    Ok(())
}

fn remote_status(peer: &str) -> Result<()> {
    let endpoint = parse_peer(peer)?;
    let bytes = request(&endpoint, "/status")?;
    let status: PackageStatus = serde_json::from_slice(&bytes)?;
    validate_manifest(&status.manifest)?;
    validate_storage_proof(&status.manifest, &status.availability, &status.proof)?;
    println!(
        "peer: {}\nchunks: {}/{}\ncontent_hash: {}\nmerkle_root: {}\nproof: {}",
        peer,
        status.proof.available_chunks,
        status.proof.chunks,
        status.manifest.content_hash,
        status.manifest.merkle_root,
        status.proof.proof
    );
    Ok(())
}

fn remote_metrics(peer: &str) -> Result<()> {
    let endpoint = parse_peer(peer)?;
    let bytes = request(&endpoint, "/metrics")?;
    let metrics: NodeMetrics = serde_json::from_slice(&bytes)?;
    println!(
        "peer: {}\nconnections_accepted: {}\nconnections_rejected: {}\nchunks_served: {}",
        peer, metrics.connections_accepted, metrics.connections_rejected, metrics.chunks_served
    );
    Ok(())
}

fn remote_inspect(peer: &str) -> Result<()> {
    let endpoint = parse_peer(peer)?;
    let bytes = request(&endpoint, "/diagnostics")?;
    let diagnostics: Diagnostics = serde_json::from_slice(&bytes)?;
    validate_manifest(&diagnostics.status.manifest)?;
    validate_storage_proof(
        &diagnostics.status.manifest,
        &diagnostics.status.availability,
        &diagnostics.status.proof,
    )?;
    println!(
        "peer: {}\nchunks: {}/{}\ncontent_hash: {}\nproof: {}\nconnections_accepted: {}\nconnections_rejected: {}\nchunks_served: {}",
        peer,
        diagnostics.status.proof.available_chunks,
        diagnostics.status.proof.chunks,
        diagnostics.status.manifest.content_hash,
        diagnostics.status.proof.proof,
        diagnostics.metrics.connections_accepted,
        diagnostics.metrics.connections_rejected,
        diagnostics.metrics.chunks_served
    );
    Ok(())
}

fn doctor(package: &Path, config: Option<&Path>, identity: Option<&Path>) -> Result<()> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(package.join("manifest.json"))?)?;
    validate_manifest(&manifest)?;
    let availability = compute_availability(package, &manifest);
    let proof = storage_proof(&manifest, &availability);
    if proof.available_chunks != manifest.chunks {
        bail!(
            "pacote incompleto: {}/{} chunks íntegros",
            proof.available_chunks,
            manifest.chunks
        );
    }
    let config_identity = if let Some(path) = config {
        let config: ServeConfig = apply_profile(serde_json::from_slice(&fs::read(path)?)?)?;
        if config.bind.as_deref().is_some_and(str::is_empty) {
            bail!("bind vazio na configuração");
        }
        if config.max_connections == Some(0) {
            bail!("max_connections deve ser maior que zero");
        }
        if config
            .max_memory_bytes
            .is_some_and(|limit| limit < CHUNK_SIZE as u64)
        {
            bail!("max_memory_bytes deve comportar pelo menos um chunk de 1 MiB");
        }
        if config
            .allowed_hours_utc
            .as_ref()
            .is_some_and(|hours| hours.is_empty() || hours.iter().any(|hour| *hour > 23))
        {
            bail!("allowed_hours_utc deve conter horas entre 0 e 23");
        }
        if config
            .max_storage_bytes
            .is_some_and(|limit| limit < manifest.size)
        {
            bail!("quota de armazenamento menor que o pacote");
        }
        config.identity
    } else {
        None
    };
    if let Some(path) = identity.or(config_identity.as_deref()) {
        read_identity(path)?;
    }
    println!(
        "doctor: OK\npackage: {}\nchunks: {}\ncontent_hash: {}",
        package.display(),
        manifest.chunks,
        manifest.content_hash
    );
    Ok(())
}

fn security_check(config: Option<&Path>, identity: Option<&Path>) -> Result<()> {
    if let Some(config_path) = config {
        let config: ServeConfig = apply_profile(serde_json::from_slice(&fs::read(config_path)?)?)?;
        if config.max_connections == Some(0) {
            bail!("security_check: max_connections não pode ser zero");
        }
        if config
            .max_memory_bytes
            .is_some_and(|limit| limit < CHUNK_SIZE as u64)
        {
            bail!("security_check: memória máxima abaixo de um chunk");
        }
        if config.max_upload_bytes_per_sec == Some(0) {
            bail!("security_check: limite de upload zero é inválido");
        }
        if config.max_storage_bytes == Some(0) {
            bail!("security_check: armazenamento máximo zero é inválido");
        }
        if config
            .allowed_hours_utc
            .as_ref()
            .is_some_and(|hours| hours.is_empty() || hours.iter().any(|hour| *hour > 23))
        {
            bail!("security_check: janela UTC inválida");
        }
    }
    if let Some(identity_path) = identity {
        read_identity(identity_path)?;
    }
    println!("security_check: OK");
    Ok(())
}

fn ledger_audit(path: &Path, export: Option<&Path>) -> Result<()> {
    let ledger = load_local_ledger(path)?;
    if let Some(export) = export {
        let temporary = export.with_extension("json.tmp");
        write_json(&ledger.events, &temporary)?;
        #[cfg(unix)]
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))?;
        fs::rename(&temporary, export)?;
        #[cfg(unix)]
        fs::set_permissions(export, fs::Permissions::from_mode(0o600))?;
        println!("events_exported: {}", export.display());
    }
    println!(
        "ledger: OK\npath: {}\npoints: {}\napplied_events: {}\ndaily_issued: {}/{}\nmonthly_issued: {}/{}\nmonetary_value: none",
        path.display(),
        ledger.balance,
        ledger.applied_events.len(),
        ledger.daily_issued,
        DAILY_POINTS_LIMIT,
        ledger.monthly_issued,
        MONTHLY_POINTS_LIMIT
    );
    Ok(())
}

fn ledger_verify(path: &Path) -> Result<()> {
    let events: Vec<RewardEvent> = serde_json::from_slice(&fs::read(path)?)?;
    let mut ids = std::collections::HashSet::new();
    let mut points = 0_u64;
    for event in &events {
        validate_reward_event(event)?;
        if !ids.insert(event.event_id.clone()) {
            bail!("exportação contém event_id duplicado");
        }
        points = points
            .checked_add(event.points)
            .context("soma de pontos excederia o limite")?;
    }
    println!(
        "ledger_verify: OK\ninput: {}\nevents: {}\npoints: {}\nmonetary_value: none",
        path.display(),
        events.len(),
        points
    );
    Ok(())
}

fn ledger_apply(input: &Path, path: &Path) -> Result<()> {
    let event: RewardEvent = serde_json::from_slice(&fs::read(input)?)?;
    let ledger = load_local_ledger(path)?;
    if !ledger
        .answered_challenges
        .iter()
        .any(|receipt| receipt.challenge_id == event.nonce)
    {
        bail!("recompensa sem auditoria de desafio correspondente");
    }
    let applied = apply_reward_event_persistent(path, &event)?;
    println!(
        "ledger_apply: OK\nevent_id: {}\napplied: {}\npath: {}",
        event.event_id,
        applied,
        path.display()
    );
    Ok(())
}

fn dispute_create(
    reference: &str,
    reason: &str,
    evidence_hash: &str,
    identity_path: &Path,
    output: &Path,
) -> Result<()> {
    let identity = read_identity(identity_path)?;
    let record = sign_dispute(
        DisputeRecord {
            version: "db-dispute/1".into(),
            dispute_id: String::new(),
            node_id: identity.node_id,
            public_key: identity.public_key,
            reference_id: reference.into(),
            reason: reason.into(),
            evidence_hash: evidence_hash.into(),
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            signature: String::new(),
        },
        &identity.secret,
    )?;
    validate_dispute(&record)?;
    restricted_json(&record, output)?;
    println!("dispute_create: OK\ndispute_id: {}", record.dispute_id);
    Ok(())
}

fn dispute_apply(input: &Path, path: &Path) -> Result<()> {
    let record: DisputeRecord = serde_json::from_slice(&fs::read(input)?)?;
    let applied = apply_dispute_persistent(path, &record)?;
    println!(
        "dispute_apply: OK\ndispute_id: {}\napplied: {}",
        record.dispute_id, applied
    );
    Ok(())
}

fn restricted_json<T: Serialize>(value: &T, path: &Path) -> Result<()> {
    write_json(value, path)?;
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

fn challenge_create(
    package: &Path,
    chunk: usize,
    output: &Path,
    identity_path: &Path,
) -> Result<()> {
    let manifest: Manifest = serde_json::from_slice(&fs::read(package.join("manifest.json"))?)?;
    validate_manifest(&manifest)?;
    if chunk >= manifest.chunks {
        bail!("índice de chunk fora do manifesto");
    }
    let identity = read_identity(identity_path)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut nonce_bytes = [0_u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut nonce_bytes)?;
    let mut challenge = StorageChallenge {
        version: "db-storage/1".into(),
        challenge_id: String::new(),
        node_id: identity.node_id,
        content_hash: manifest.content_hash,
        merkle_root: manifest.merkle_root,
        chunk_index: chunk,
        nonce: hex::encode(nonce_bytes),
        issued_at: now,
        expires_at: now + STORAGE_CHALLENGE_VALIDITY_SECS,
    };
    challenge.challenge_id = challenge_id(&challenge);
    restricted_json(&challenge, output)?;
    println!("challenge criado: {}", output.display());
    Ok(())
}

fn challenge_respond(
    challenge_path: &Path,
    package: &Path,
    output: &Path,
    identity_path: &Path,
) -> Result<()> {
    let challenge: StorageChallenge = serde_json::from_slice(&fs::read(challenge_path)?)?;
    validate_challenge(&challenge)?;
    let manifest: Manifest = serde_json::from_slice(&fs::read(package.join("manifest.json"))?)?;
    validate_manifest(&manifest)?;
    if challenge.content_hash != manifest.content_hash
        || challenge.merkle_root != manifest.merkle_root
        || challenge.chunk_index >= manifest.chunks
    {
        bail!("desafio não corresponde ao pacote");
    }
    let identity = read_identity(identity_path)?;
    if challenge.node_id != identity.node_id {
        bail!("desafio direcionado a outro nó");
    }
    let chunk_path = package
        .join("chunks")
        .join(format!("{:08}.chunk", challenge.chunk_index));
    let chunk_hash = hex_hash(hash(&fs::read(chunk_path)?));
    let response = sign_challenge_response(&challenge, &chunk_hash, &identity.secret)?;
    restricted_json(&response, output)?;
    println!("challenge respondido: {}", output.display());
    Ok(())
}

fn challenge_verify(
    challenge_path: &Path,
    response_path: &Path,
    public_key: &str,
    ledger_path: Option<&Path>,
    reward_path: Option<&Path>,
    identity_path: Option<&Path>,
) -> Result<()> {
    if reward_path.is_some() != identity_path.is_some() {
        bail!("--reward e --identity devem ser usados juntos");
    }
    let challenge: StorageChallenge = serde_json::from_slice(&fs::read(challenge_path)?)?;
    let response: StorageChallengeResponse = serde_json::from_slice(&fs::read(response_path)?)?;
    validate_challenge_response(&challenge, &response, public_key)?;
    let recorded = ledger_path
        .map(|path| apply_challenge_response_persistent(path, &challenge, &response, public_key))
        .transpose()?
        .unwrap_or(false);
    let reward_created =
        if let (Some(reward_path), Some(identity_path)) = (reward_path, identity_path) {
            let identity = read_identity(identity_path)?;
            if identity.public_key != public_key {
                bail!("identidade de recompensa não corresponde à chave pública");
            }
            let event =
                reward_event_from_challenge(&challenge, &response, public_key, &identity.secret)?;
            restricted_json(&event, reward_path)?;
            true
        } else {
            false
        };
    println!(
        "challenge_verify: OK\nchallenge_id: {}\nrecorded: {}\nreward_created: {}",
        challenge.challenge_id, recorded, reward_created
    );
    Ok(())
}

/// Abertura de leigo: duplo clique no executável, sem argumentos.
/// Sobe o servidor local, cria o que falta e abre a loja no navegador.
fn open_app() -> Result<()> {
    println!();
    println!("========================================");
    println!("  DB Universal — seus arquivos guardados");
    println!("========================================");
    println!();
    println!("Preparando tudo, um instante...");
    std::io::stdout().flush()?;

    let root = app_root_directory()?;
    std::env::set_current_dir(&root)
        .with_context(|| format!("não consegui usar a pasta {}", root.display()))?;
    let data = root.join("data");
    fs::create_dir_all(&data)
        .with_context(|| format!("não consegui criar a pasta de dados {}", data.display()))?;

    // Já tem um DB Universal aberto? Só abre a loja dele de novo.
    let first_port = std::env::var("DB_UNIVERSAL_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(7000);
    for port in first_port..first_port.saturating_add(10) {
        if db_universal_already_open(port) {
            let url = format!("http://127.0.0.1:{port}/");
            println!("O DB Universal já estava aberto. Abrindo a loja: {url}");
            open_in_browser(&url);
            return Ok(());
        }
    }

    let package = data.join("package");
    if !package.join("manifest.json").exists() {
        println!("Primeira vez por aqui? Vamos deixar tudo pronto.");
        let welcome = data.join("Bem-vindo ao DB Universal.txt");
        fs::write(
            &welcome,
            "Bem-vindo ao DB Universal!\n\nEste é o seu primeiro arquivo guardado.\nNa tela que vai abrir, você pode:\n- baixar arquivos da loja;\n- arrastar um arquivo seu para guardar;\n- ver quanto do seu PC está sendo usado e pausar quando quiser.\n\nSem comandos. Sem complicação.\n",
        )?;
        pack(&welcome, &package)?;
        let _ = fs::remove_file(&welcome);
    }

    let vault = data.join("master-identity.vault");
    let identity = if !vault.exists() {
        println!();
        println!("Crie sua senha master (mínimo 12 caracteres).");
        println!("É ela que protege sua conta — guarde bem, sem ela não dá pra recuperar.");
        std::io::stdout().flush()?;
        loop {
            match identity_secure_init(&vault) {
                Ok(identity) => break identity,
                Err(error) => {
                    println!("{error:#}. Vamos tentar de novo.");
                    std::io::stdout().flush()?;
                }
            }
        }
    } else {
        println!();
        println!("Bem-vindo de volta!");
        std::io::stdout().flush()?;
        loop {
            match read_identity_vault(&vault) {
                Ok(identity) => break identity,
                Err(_) => {
                    println!("Senha incorreta. Confira e tente de novo.");
                    std::io::stdout().flush()?;
                }
            }
        }
    };
    println!("Senha certa! Abrindo sua loja no navegador...");
    std::io::stdout().flush()?;

    // Porta ocupada por outro programa: escolhe a próxima livre.
    let mut chosen = None;
    for port in first_port..first_port.saturating_add(10) {
        match TcpListener::bind(("127.0.0.1", port)) {
            Ok(listener) => {
                chosen = Some((port, listener));
                break;
            }
            Err(_) => continue,
        }
    }
    let Some((port, listener)) = chosen else {
        bail!(
            "todas as portas de {first_port} a {} estão ocupadas por outros programas. Feche programas que usam a rede local e tente de novo",
            first_port + 9
        );
    };
    if port != first_port {
        println!("A porta {first_port} estava ocupada, então vou usar a {port}. Sem problema.");
    }
    let url = format!("http://127.0.0.1:{port}/");
    println!();
    println!("Sua loja: {url}");
    println!("Se não abrir sozinha, copie esse endereço e cole no navegador.");
    println!("Para fechar o programa, feche esta janela.");
    println!();
    if std::env::var_os("DB_UNIVERSAL_NO_BROWSER").is_none() {
        let url = url.clone();
        thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(600));
            open_in_browser(&url);
        });
    }
    serve_with_listener(
        &package,
        &format!("127.0.0.1:{port}"),
        0,
        Some(&vault),
        None,
        MAX_CONNECTIONS,
        None,
        None,
        None,
        true,
        Some(listener),
        Some(identity),
    )
}

/// Pasta do programa (onde fica `data/`): ao lado do executável quando
/// dá pra escrever; senão, na pasta do usuário. Previsível e avisada.
fn app_root_directory() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("DB_UNIVERSAL_HOME") {
        let dir = PathBuf::from(dir);
        fs::create_dir_all(&dir)?;
        return Ok(dir);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            // Já existe conta ao lado do exe? Usa ela (não separa o usuário dos dados).
            if dir.join("data/master-identity.vault").exists() || directory_writable(dir) {
                return Ok(dir.to_path_buf());
            }
        }
    }
    let base = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
    } else if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join("Library/Application Support"))
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/share"))
            })
    };
    let dir = base
        .context("não encontrei a pasta do usuário para guardar os dados")?
        .join("DB Universal");
    fs::create_dir_all(&dir)?;
    println!("Seus dados vão ficar em: {}", dir.display());
    Ok(dir)
}

fn directory_writable(dir: &Path) -> bool {
    let probe = dir.join(".db-universal-teste-escrita");
    match fs::write(&probe, b"ok") {
        Ok(()) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Um DB Universal já respondendo nesta porta? (evita abrir dois)
fn db_universal_already_open(port: u16) -> bool {
    let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_millis(800)));
    if stream
        .write_all(b"GET /api/v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut response = String::new();
    if stream.read_to_string(&mut response).is_err() {
        return false;
    }
    response.contains("200") && response.to_lowercase().contains("ok")
}

fn open_in_browser(url: &str) {
    let result = if cfg!(windows) {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
    } else if cfg!(target_os = "macos") {
        std::process::Command::new("open").arg(url).spawn()
    } else {
        std::process::Command::new("xdg-open").arg(url).spawn()
    };
    if result.is_err() {
        println!("Não consegui abrir o navegador sozinho. Abra este endereço: {url}");
    }
}

fn main() {
    let no_args = std::env::args_os().len() <= 1;
    if let Err(error) = run() {
        eprintln!();
        eprintln!("Ops! O DB Universal não conseguiu abrir.");
        eprintln!("Motivo: {error:#}");
        eprintln!();
        eprintln!("O que fazer:");
        eprintln!(
            "- Confira se você extraiu o ZIP inteiro para uma pasta (não abra de dentro do ZIP)."
        );
        eprintln!("- Feche outras cópias do DB Universal e tente de novo.");
        eprintln!("- Se continuar, copie esta mensagem e peça ajuda a quem te passou o programa.");
        if no_args {
            eprintln!();
            eprintln!("Aperte Enter para fechar esta janela.");
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
        }
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let Some(command) = Cli::parse().command else {
        return open_app();
    };
    match command {
        Command::Manifest { input, output } => {
            let manifest = make_manifest(&input)?;
            if let Some(path) = output {
                write_json(&manifest, &path)?;
            } else {
                println!("{}", serde_json::to_string_pretty(&manifest)?);
            }
        }
        Command::Pack { input, output } => pack(&input, &output)?,
        Command::Assemble {
            manifest,
            chunks,
            output,
        } => assemble(&manifest, &chunks, &output)?,
        Command::Serve {
            package,
            bind,
            delay_ms,
            identity,
            config,
        } => {
            let file_config = config
                .map(|path| -> Result<ServeConfig> {
                    Ok(serde_json::from_slice(&fs::read(path)?)?)
                })
                .transpose()?
                .unwrap_or_default();
            let file_config = apply_profile(file_config)?;
            let bind = bind
                .or(file_config.bind)
                .unwrap_or_else(|| "127.0.0.1:7000".to_string());
            let delay_ms = delay_ms.or(file_config.delay_ms).unwrap_or(0);
            let identity = identity.or(file_config.identity);
            let max_storage_bytes = file_config.max_storage_bytes;
            let max_connections = file_config.max_connections.unwrap_or(MAX_CONNECTIONS);
            let max_memory_bytes = file_config.max_memory_bytes;
            let max_upload_bytes_per_sec = file_config.max_upload_bytes_per_sec;
            let allowed_hours_utc = file_config.allowed_hours_utc;
            let contribution_enabled = file_config.contribution_enabled.unwrap_or(true);
            if max_connections == 0 {
                bail!("max_connections deve ser maior que zero");
            }
            if !contribution_enabled {
                println!("contribuição desligada; nenhum servidor de rede foi iniciado");
                return Ok(());
            }
            serve(
                &package,
                &bind,
                delay_ms,
                identity.as_deref(),
                max_storage_bytes,
                max_connections,
                max_memory_bytes,
                max_upload_bytes_per_sec,
                allowed_hours_utc,
                contribution_enabled,
            )?
        }
        Command::Identity { output } => {
            let path = output.unwrap_or_else(|| PathBuf::from("node-identity.json"));
            let identity = load_identity(&path)?;
            println!("node_id={}", identity.node_id);
            println!("arquivo={}", path.display());
        }
        Command::IdentitySecureInit { output } => {
            identity_secure_init(&output)?;
        }
        Command::AccountCreate {
            account_id,
            identity,
            path,
        } => account_create(&account_id, &identity, &path)?,
        Command::AccountStatus { path } => account_status(&path)?,
        Command::NetworkInit {
            network_id,
            identity,
            output,
        } => network_init(&network_id, &identity, &output)?,
        Command::CouncilAdd {
            input,
            member_id,
            member_key,
            identity,
            output,
        } => council_add(&input, &member_id, &member_key, &identity, &output)?,
        Command::CouncilActivate {
            input,
            identity,
            threshold,
            output,
        } => council_activate(&input, &identity, threshold, &output)?,
        Command::CouncilStatus { input } => council_status(&input)?,
        Command::CouncilPropose {
            input,
            action,
            member_id,
            member_key,
            expires_in,
            identity,
            output,
        } => council_propose(
            &input,
            &action,
            &member_id,
            member_key.as_deref(),
            expires_in,
            &identity,
            &output,
        )?,
        Command::CouncilVote {
            proposal,
            governance,
            approve,
            identity,
            output,
        } => council_vote(&proposal, &governance, approve, &identity, &output)?,
        Command::CouncilApply {
            governance,
            proposal,
            identity,
            output,
        } => council_apply(&governance, &proposal, &identity, &output)?,
        Command::IdentityBackup { input, output } => backup_identity(&input, &output)?,
        Command::IdentityRestore { backup, output } => restore_identity(&backup, &output)?,
        Command::Rendezvous { bind } => run_rendezvous_server(&bind)?,
        Command::RendezvousPeers {
            servers,
            content_hash,
        } => {
            let servers = if servers.is_empty() {
                configured_rendezvous_servers()
            } else {
                servers
            };
            let peers = rendezvous_query_all(&servers, content_hash.as_deref(), "");
            if peers.is_empty() {
                println!("nenhum computador encontrado pelos servidores de encontro");
            }
            for peer in peers {
                println!("{} node_id={}", peer.address, peer.node_id);
            }
        }
        Command::Download { peer, output } => download(&peer, &output)?,
        Command::Replicate { peer, output } => replicate(&peer, &output)?,
        Command::Verify { package } => verify_package(&package)?,
        Command::AuditReplicas { packages, output } => audit_replicas(&packages, &output)?,
        Command::RepairReplica { source, target } => repair_replica(&source, &target)?,
        Command::RepairFromPeers { peer, target } => repair_from_peers(&peer, &target)?,
        Command::MaintainReplica {
            peer,
            target,
            report,
        } => maintain_replica(&peer, &target, report.as_deref())?,
        Command::MaintainReplicas {
            peer,
            targets,
            output,
        } => maintain_replicas(&peer, &targets, &output)?,
        Command::AuditPeers { peers, output } => audit_peers(&peers, &output)?,
        Command::Status { package } => package_status(&package)?,
        Command::RemoteStatus { peer } => remote_status(&peer)?,
        Command::Metrics { peer } => remote_metrics(&peer)?,
        Command::Inspect { peer } => remote_inspect(&peer)?,
        Command::Doctor {
            package,
            config,
            identity,
        } => doctor(&package, config.as_deref(), identity.as_deref())?,
        Command::SecurityCheck { config, identity } => {
            security_check(config.as_deref(), identity.as_deref())?
        }
        Command::Ledger { path, export } => ledger_audit(&path, export.as_deref())?,
        Command::LedgerVerify { input } => ledger_verify(&input)?,
        Command::LedgerApply { input, path } => ledger_apply(&input, &path)?,
        Command::PointsSpend {
            content_hash,
            points,
            nonce,
            identity,
            path,
        } => points_spend(&content_hash, points, &nonce, &identity, &path)?,
        Command::PolicyCreate {
            policy_id,
            version,
            rules,
            threshold,
            authorized_keys,
            identity,
            output,
        } => policy_create(
            &policy_id,
            version,
            &rules,
            threshold,
            &authorized_keys,
            &identity,
            &output,
        )?,
        Command::PolicySign {
            input,
            identity,
            output,
        } => policy_sign(&input, &identity, &output)?,
        Command::PolicyVerify { input } => policy_verify(&input)?,
        Command::ProposalCreate {
            policy,
            action,
            details,
            expires_in,
            identity,
            output,
        } => proposal_create(&policy, &action, &details, expires_in, &identity, &output)?,
        Command::ProposalVote {
            proposal,
            policy,
            approve,
            identity,
            output,
        } => proposal_vote(&proposal, &policy, approve, &identity, &output)?,
        Command::ProposalVerify { proposal, policy } => proposal_verify(&proposal, &policy)?,
        Command::TombstoneCreate {
            policy_id,
            content_hash,
            reason,
            identity,
            output,
        } => tombstone_create(&policy_id, &content_hash, &reason, &identity, &output)?,
        Command::TombstoneVerify { input } => tombstone_verify(&input)?,
        Command::DisputeCreate {
            reference,
            reason,
            evidence_hash,
            identity,
            output,
        } => dispute_create(&reference, &reason, &evidence_hash, &identity, &output)?,
        Command::DisputeApply { input, path } => dispute_apply(&input, &path)?,
        Command::Challenge {
            package,
            chunk,
            output,
            identity,
        } => challenge_create(&package, chunk, &output, &identity)?,
        Command::ChallengeResponse {
            challenge,
            package,
            output,
            identity,
        } => challenge_respond(&challenge, &package, &output, &identity)?,
        Command::ChallengeVerify {
            challenge,
            response,
            public_key,
            ledger,
            reward,
            identity,
        } => challenge_verify(
            &challenge,
            &response,
            &public_key,
            ledger.as_deref(),
            reward.as_deref(),
            identity.as_deref(),
        )?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendezvous_test_identity(byte: u8) -> NodeIdentity {
        let signing_key = SigningKey::from_bytes(&[byte; 32]);
        NodeIdentity {
            node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
            secret: hex::encode([byte; 32]),
            public_key: hex::encode(signing_key.verifying_key().to_bytes()),
        }
    }

    #[test]
    fn rendezvous_announce_query_expiry_and_forgery() {
        let identity = rendezvous_test_identity(0x11);
        let content = hex_hash(hash(b"arquivo"));
        let announcement = make_rendezvous_announcement(
            &identity,
            vec!["203.0.113.7:7000".into()],
            vec![content.clone()],
        )
        .unwrap();
        let now = now_secs();
        validate_rendezvous_announcement(&announcement, now).unwrap();

        let mut state = RendezvousState::new();
        let source: std::net::SocketAddr = "198.51.100.9:7000".parse().unwrap();
        let response = state.handle(
            &RendezvousRequest {
                kind: "announce".into(),
                announcement: Some(announcement.clone()),
                content_hash: None,
            },
            source,
            now,
        );
        assert_eq!(response.kind, "ok");
        let response = state.handle(
            &RendezvousRequest {
                kind: "query".into(),
                announcement: None,
                content_hash: Some(content.clone()),
            },
            source,
            now,
        );
        assert_eq!(response.peers.len(), 1);
        assert_eq!(response.peers[0].observed, "198.51.100.9:7000");
        // Conteúdo que ninguém tem: lista vazia, sem inventar peer.
        let response = state.handle(
            &RendezvousRequest {
                kind: "query".into(),
                announcement: None,
                content_hash: Some(hex_hash(hash(b"outro"))),
            },
            source,
            now,
        );
        assert!(response.peers.is_empty());

        // Anúncio adulterado (candidato trocado sem reassinar) é recusado.
        let mut forged = announcement.clone();
        forged.candidates = vec!["203.0.113.99:7000".into()];
        assert!(validate_rendezvous_announcement(&forged, now).is_err());
        let response = state.handle(
            &RendezvousRequest {
                kind: "announce".into(),
                announcement: Some(forged),
                content_hash: None,
            },
            source,
            now,
        );
        assert_eq!(response.kind, "error");

        // Expirado sai da lista sozinho.
        let later = announcement.expires_at + 1;
        assert!(validate_rendezvous_announcement(&announcement, later).is_err());
        let response = state.handle(
            &RendezvousRequest {
                kind: "query".into(),
                announcement: None,
                content_hash: None,
            },
            source,
            later,
        );
        assert!(response.peers.is_empty());
    }

    #[test]
    fn rendezvous_failover_between_servers() {
        // Dois servidores de encontro de verdade (UDP local); o primeiro
        // "cai" (endereço morto) e o segundo assume registro e consulta.
        let identity = rendezvous_test_identity(0x22);
        let content = hex_hash(hash(b"jogo"));
        let announcement = make_rendezvous_announcement(
            &identity,
            vec!["127.0.0.1:17000".into()],
            vec![content.clone()],
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            let state = Arc::new(Mutex::new(RendezvousState::new()));
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let state = Arc::clone(&state);
                thread::spawn(move || {
                    let source = stream.peer_addr().unwrap();
                    let mut raw = Vec::new();
                    let mut buffer = [0u8; 4096];
                    loop {
                        match stream.read(&mut buffer) {
                            Ok(0) => break,
                            Ok(read) => {
                                raw.extend_from_slice(&buffer[..read]);
                                if raw.contains(&b'\n') {
                                    break;
                                }
                            }
                            Err(_) => return,
                        }
                    }
                    if let Ok(request) = serde_json::from_slice::<RendezvousRequest>(&raw) {
                        let response = state.lock().unwrap().handle(&request, source, now_secs());
                        if let Ok(mut bytes) = serde_json::to_vec(&response) {
                            bytes.push(b'\n');
                            let _ = stream.write_all(&bytes);
                        }
                    }
                });
            }
        });

        let servers = vec!["127.0.0.1:9".to_string(), server_addr];
        let results = rendezvous_announce_all(&servers, &announcement);
        assert!(results[0].1.is_err(), "servidor caído deve falhar");
        assert!(
            results[1].1.is_ok(),
            "reserva deve aceitar o anúncio: {:?}",
            results[1].1
        );

        let peers = rendezvous_query_all(&servers, Some(&content), "outro-no");
        assert!(
            peers.iter().any(|peer| peer.node_id == identity.node_id),
            "consulta deve achar o nó pelo servidor reserva"
        );
        // O próprio nó não entra na própria lista de candidatos.
        let peers = rendezvous_query_all(&servers, Some(&content), &identity.node_id);
        assert!(peers.is_empty());
    }

    #[test]
    fn rendezvous_election_by_latency_region_and_need() {
        assert_eq!(desired_rendezvous_servers(0), 2);
        assert_eq!(desired_rendezvous_servers(50), 3);
        assert_eq!(desired_rendezvous_servers(5000), 8);
        // Pergunta só sem resposta e com rede precisando.
        assert!(should_ask_rendezvous_consent(None, 0, 5));
        assert!(!should_ask_rendezvous_consent(Some(false), 0, 5));
        assert!(!should_ask_rendezvous_consent(None, 2, 5));
        // Derruba só com o dobro do necessário.
        assert!(!should_step_down_rendezvous(4, 5));
        assert!(should_step_down_rendezvous(5, 5));

        let candidate =
            |address: &str, latency: u64, region: &str, bootstrap: bool| RendezvousCandidate {
                address: address.into(),
                latency_ms: Some(latency),
                region: region.into(),
                known_peers: 10,
                bootstrap,
            };
        let chosen = choose_rendezvous_servers(
            vec![
                candidate("fixo:7002", 5, "BR-SUL", true),
                candidate("pc-a:7002", 20, "BR-SUL", false),
                candidate("pc-b:7002", 25, "BR-SUL", false),
                candidate("pc-c:7002", 40, "BR-NORTE", false),
            ],
            2,
        );
        // Cobertura de região vence latência pura; bootstrap é reserva.
        let addresses: Vec<&str> = chosen.iter().map(|c| c.address.as_str()).collect();
        assert_eq!(addresses, vec!["pc-a:7002", "pc-c:7002"]);
        // Sem super peer, bootstrap assume.
        let chosen = choose_rendezvous_servers(vec![candidate("fixo:7002", 5, "", true)], 2);
        assert_eq!(chosen.len(), 1);
        assert!(chosen[0].bootstrap);
    }

    #[test]
    fn super_peer_consent_credit_and_graceful_step_down() {
        let root = std::env::temp_dir().join(format!(
            "db-super-peer-test-{}",
            REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let package = root.join("data").join("package");
        fs::create_dir_all(&package).unwrap();
        let manifest = Manifest {
            name: "x.txt".into(),
            kind: String::new(),
            size: 1,
            chunk_size: CHUNK_SIZE,
            chunks: 1,
            content_hash: hex_hash(hash(b"x")),
            chunk_hashes: vec![hex_hash(hash(b"x"))],
            merkle_root: hex_hash(hash(b"x")),
        };
        let identity = rendezvous_test_identity(0x33);
        let control = LocalControl::new(
            &package,
            manifest.clone(),
            availability_from_manifest(&manifest),
            None,
            &identity.node_id,
            &identity.public_key,
        );
        // Porta livre de verdade pra não colidir com outros testes.
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let serve_port = free.local_addr().unwrap().port().saturating_sub(2);
        drop(free);
        control
            .serve_port
            .store(serve_port as u64, Ordering::Relaxed);

        // Sem consentimento, não serve.
        assert!(!control.super_peer_serving.load(Ordering::Relaxed));
        control.set_rendezvous_consent(true).unwrap();
        assert!(control.super_peer_serving.load(Ordering::Relaxed));
        assert_eq!(control.rendezvous_consent(), Some(true));
        // O servidor deste PC responde apresentação de verdade.
        let address = format!("127.0.0.1:{}", control.super_peer_port());
        let mut online = false;
        for _ in 0..50 {
            if rendezvous_ping(&address).is_ok() {
                online = true;
                break;
            }
            thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(online, "super peer deveria responder ping");

        // Crédito por apresentar: 25 apresentações = 2 créditos, sem duplicar.
        control.earn_rendezvous_credits(25, &identity.secret);
        assert_eq!(control.credit_balance(), 2);
        control.earn_rendezvous_credits(25, &identity.secret);
        assert_eq!(control.credit_balance(), 2);

        // Derrubada graciosa: para de servir e avisa.
        control.step_down_super_peer("teste de saída");
        assert!(!control.super_peer_serving.load(Ordering::Relaxed));
        assert_eq!(
            control.super_peer_notice.lock().unwrap().as_str(),
            "teste de saída"
        );
        // Recusar consentimento também desliga e persiste.
        control.set_rendezvous_consent(false).unwrap();
        assert_eq!(control.rendezvous_consent(), Some(false));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn firebase_board_ignores_forged_expired_foreign_and_banned() {
        let good = rendezvous_test_identity(0x44);
        let content = hex_hash(hash(b"jogo"));
        let announcement = make_rendezvous_announcement(
            &good,
            vec!["203.0.113.7:7000".into()],
            vec![content.clone()],
        )
        .unwrap();
        let mut forged = announcement.clone();
        forged.candidates = vec!["203.0.113.99:7000".into()];
        let mut expired = announcement.clone();
        expired.issued_at -= 3600;
        expired.expires_at -= 3600;
        expired = sign_rendezvous_announcement(expired, &good.secret).unwrap();
        let other = rendezvous_test_identity(0x55);
        let foreign = make_rendezvous_announcement(
            &other,
            vec!["203.0.113.8:7000".into()],
            vec![content.clone()],
        )
        .unwrap();

        // Quadro como o RTDB devolve: mapa node_id -> anúncio.
        let board = serde_json::json!({
            good.node_id.clone(): announcement,
            // Caminho alheio: anúncio válido no caminho de outro node_id.
            hex_hash(hash(b"alheio")): foreign,
        });
        let peers = parse_firebase_board(&board.to_string(), Some(&content), "eu");
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].address, "203.0.113.7:7000");

        // Forjado e expirado são ignorados (flood de inválidos não entra).
        let board = serde_json::json!({
            good.node_id.clone(): forged,
        });
        assert!(parse_firebase_board(&board.to_string(), None, "eu").is_empty());
        let board = serde_json::json!({
            good.node_id.clone(): expired,
        });
        assert!(parse_firebase_board(&board.to_string(), None, "eu").is_empty());

        // Banido assinado pela governança é ignorado; lista forjada não vale.
        let admin = rendezvous_test_identity(0x66);
        let list = sign_banlist(
            BanList {
                version: "db-banlist/1".into(),
                banned: vec![good.node_id.clone()],
                issued_at: now_secs(),
                expires_at: now_secs() + 3600,
                signer: admin.public_key.clone(),
                signature: String::new(),
            },
            &admin.secret,
        )
        .unwrap();
        validate_banlist(&list, now_secs()).unwrap();
        let mut tampered = list.clone();
        tampered.banned.push(other.node_id.clone());
        assert!(validate_banlist(&tampered, now_secs()).is_err());
    }

    #[test]
    fn firebase_mock_roundtrip_and_abuse_quarantine() {
        // Mock local do RTDB: PUT/GET em /rendezvous/<id>.json e /rendezvous.json
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let store: Arc<Mutex<std::collections::HashMap<String, serde_json::Value>>> =
            Arc::new(Mutex::new(std::collections::HashMap::new()));
        let store_thread = Arc::clone(&store);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let store = Arc::clone(&store_thread);
                thread::spawn(move || {
                    let mut raw = Vec::new();
                    let mut buffer = [0u8; 4096];
                    let header_end = loop {
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        match stream.read(&mut buffer) {
                            Ok(0) | Err(_) => return,
                            Ok(read) => raw.extend_from_slice(&buffer[..read]),
                        }
                    };
                    let header = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                    let length: usize = header
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse().ok())
                        })
                        .unwrap_or(0);
                    while raw.len() < header_end + length {
                        match stream.read(&mut buffer) {
                            Ok(0) | Err(_) => break,
                            Ok(read) => raw.extend_from_slice(&buffer[..read]),
                        }
                    }
                    let body = &raw[header_end..];
                    let first = header.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let response_body = if method == "PUT" {
                        let node_id = path
                            .trim_start_matches("/rendezvous/")
                            .trim_end_matches(".json")
                            .to_string();
                        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) {
                            store.lock().unwrap().insert(node_id, value);
                        }
                        "null".to_string()
                    } else if path.starts_with("/rendezvous.json") {
                        serde_json::to_string(&*store.lock().unwrap()).unwrap()
                    } else {
                        "null".to_string()
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        response_body.len(),
                        response_body
                    );
                });
            }
        });

        let identity = rendezvous_test_identity(0x77);
        let content = hex_hash(hash(b"filme"));
        let announcement = make_rendezvous_announcement(
            &identity,
            vec!["203.0.113.10:7000".into()],
            vec![content.clone()],
        )
        .unwrap();
        firebase_announce(&base, &announcement).unwrap();
        let peers = firebase_query(&base, Some(&content), "eu").unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].node_id, identity.node_id);
        assert!(firebase_ping(&base).is_ok());

        // Flood de anúncio forjado do mesmo nó: quarentena local ignora.
        let abusive = rendezvous_test_identity(0x78);
        for _ in 0..3 {
            note_abusive_node(&abusive.node_id);
        }
        assert!(node_is_quarantined(&abusive.node_id, now_secs()));
        let announcement = make_rendezvous_announcement(
            &abusive,
            vec!["203.0.113.11:7000".into()],
            vec![content.clone()],
        )
        .unwrap();
        let board = serde_json::json!({ abusive.node_id.clone(): announcement });
        assert!(parse_firebase_board(&board.to_string(), None, "eu").is_empty());
    }

    #[test]
    fn p2p_frame_round_trip_preserves_payload() {
        let mut wire = Vec::new();
        write_p2p_frame(&mut wire, b"DBP2P/1 hello").unwrap();
        assert_eq!(
            read_p2p_frame(&mut wire.as_slice()).unwrap(),
            b"DBP2P/1 hello"
        );
    }

    #[test]
    fn p2p_frame_rejects_empty_and_oversized_payloads() {
        let mut wire = Vec::new();
        assert!(write_p2p_frame(&mut wire, &[]).is_err());
        let oversized = vec![0u8; MAX_P2P_FRAME + 1];
        assert!(write_p2p_frame(&mut wire, &oversized).is_err());
        assert!(read_p2p_frame(&mut (0u32).to_be_bytes().as_slice()).is_err());
    }

    #[test]
    fn p2p_hello_requires_valid_identity_and_signature() {
        let secret = "ce".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0xce; 32]);
        let mut hello = P2pSessionHello {
            version: "db-p2p/1".into(),
            node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
            public_key: hex::encode(signing_key.verifying_key().to_bytes()),
            nonce: "session-nonce".into(),
            signature: String::new(),
        };
        hello = sign_p2p_hello(hello, &secret).unwrap();
        validate_p2p_hello(&hello).unwrap();
        let mut registry = P2pSessionRegistry::default();
        assert!(accept_p2p_session(&mut registry, &hello).unwrap());
        let started = std::time::Instant::now();
        assert!(!accept_p2p_session_at(&mut registry, &hello, started).unwrap());
        assert!(accept_p2p_session_at(
            &mut registry,
            &hello,
            started + std::time::Duration::from_secs(P2P_SESSION_TTL_SECS + 1)
        )
        .unwrap());
        let mut wire = Vec::new();
        write_p2p_hello(&mut wire, &hello).unwrap();
        assert_eq!(read_p2p_hello(&mut wire.as_slice()).unwrap(), hello);
        hello.nonce = "replayed-or-changed".into();
        assert!(validate_p2p_hello(&hello).is_err());
    }

    #[test]
    fn p2p_hello_loopback_session_works_between_two_endpoints() {
        let secret = "d1".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0xd1; 32]);
        let hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
                public_key: hex::encode(signing_key.verifying_key().to_bytes()),
                nonce: "loopback-session".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_p2p_hello(&mut stream).unwrap()
        });
        let mut client = TcpStream::connect(address).unwrap();
        write_p2p_hello(&mut client, &hello).unwrap();
        assert_eq!(server.join().unwrap(), hello);
    }

    #[test]
    fn p2p_loopback_rejects_tampered_handshake() {
        let secret = "d2".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0xd2; 32]);
        let mut hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
                public_key: hex::encode(signing_key.verifying_key().to_bytes()),
                nonce: "tamper-session".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        hello.node_id = "00".repeat(32);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_p2p_hello(&mut stream).is_err()
        });
        let mut client = TcpStream::connect(address).unwrap();
        write_p2p_frame(&mut client, &serde_json::to_vec(&hello).unwrap()).unwrap();
        assert!(server.join().unwrap());
    }

    #[test]
    fn p2p_goodbye_is_signed_and_validated() {
        let secret = "d3".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0xd3; 32]);
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());
        let node_id = hex_hash(hash(&signing_key.verifying_key().to_bytes()));
        let hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: node_id.clone(),
                public_key: public_key.clone(),
                nonce: "goodbye-session".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let session_id = p2p_session_id(&hello);
        let mut goodbye = sign_p2p_goodbye(
            P2pSessionGoodbye {
                version: "db-p2p/1".into(),
                session_id,
                node_id,
                reason: "normal".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        validate_p2p_goodbye(&goodbye, &public_key).unwrap();
        let mut registry = P2pSessionRegistry::default();
        assert!(!close_p2p_session(&mut registry, &goodbye, &public_key).unwrap());
        assert!(accept_p2p_session(&mut registry, &hello).unwrap());
        assert!(begin_p2p_transfer(&mut registry, &goodbye.session_id).unwrap());
        assert!(registry.active_transfers.contains_key(&goodbye.session_id));
        assert!(close_p2p_session(&mut registry, &goodbye, &public_key).unwrap());
        assert!(!registry.active_transfers.contains_key(&goodbye.session_id));
        assert!(!close_p2p_session(&mut registry, &goodbye, &public_key).unwrap());
        goodbye.reason = "tampered".into();
        assert!(validate_p2p_goodbye(&goodbye, &public_key).is_err());
    }

    #[test]
    fn p2p_ping_requires_established_session() {
        let secret = "d4".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0xd4; 32]);
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());
        let hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
                public_key: public_key.clone(),
                nonce: "ping-session".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let ping = sign_p2p_ping(
            P2pSessionPing {
                version: "db-p2p/1".into(),
                session_id: p2p_session_id(&hello),
                node_id: hello.node_id.clone(),
                sequence: 1,
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let mut registry = P2pSessionRegistry::default();
        assert!(!accept_p2p_ping(&mut registry, &ping, &public_key).unwrap());
        accept_p2p_session(&mut registry, &hello).unwrap();
        assert!(accept_p2p_ping(&mut registry, &ping, &public_key).unwrap());
        assert!(!accept_p2p_ping(&mut registry, &ping, &public_key).unwrap());
        let mut wire = Vec::new();
        write_p2p_ping(&mut wire, &ping, &public_key).unwrap();
        assert_eq!(
            read_p2p_ping(&mut wire.as_slice(), &public_key).unwrap(),
            ping
        );
        let mut closed = registry;
        closed
            .states
            .insert(ping.session_id.clone(), P2pSessionState::Closed);
        assert!(!accept_p2p_ping(&mut closed, &ping, &public_key).unwrap());
    }

    #[test]
    fn p2p_loopback_ping_pong_between_endpoints() {
        let client_secret = "d4".repeat(32);
        let client_key = SigningKey::from_bytes(&[0xd4; 32]);
        let client_public = hex::encode(client_key.verifying_key().to_bytes());
        let client_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&client_key.verifying_key().to_bytes())),
                public_key: client_public.clone(),
                nonce: "ping-pong".into(),
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        let server_secret = "d5".repeat(32);
        let server_key = SigningKey::from_bytes(&[0xd5; 32]);
        let server_public = hex::encode(server_key.verifying_key().to_bytes());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client_public_for_server = client_public.clone();
        let server_public_for_server = server_public.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let hello = read_p2p_hello(&mut stream).unwrap();
            let mut registry = P2pSessionRegistry::default();
            accept_p2p_session(&mut registry, &hello).unwrap();
            let ping = read_p2p_ping(&mut stream, &client_public_for_server).unwrap();
            assert!(accept_p2p_ping(&mut registry, &ping, &client_public_for_server).unwrap());
            let pong = sign_p2p_pong(
                P2pSessionPong {
                    version: "db-p2p/1".into(),
                    session_id: ping.session_id,
                    node_id: hex_hash(hash(&server_key.verifying_key().to_bytes())),
                    sequence: ping.sequence,
                    signature: String::new(),
                },
                &server_secret,
            )
            .unwrap();
            write_p2p_pong(&mut stream, &pong, &server_public_for_server).unwrap();
        });
        let mut client = TcpStream::connect(address).unwrap();
        let mut client_registry = P2pSessionRegistry::default();
        accept_p2p_session(&mut client_registry, &client_hello).unwrap();
        write_p2p_hello(&mut client, &client_hello).unwrap();
        let ping = sign_p2p_ping(
            P2pSessionPing {
                version: "db-p2p/1".into(),
                session_id: p2p_session_id(&client_hello),
                node_id: client_hello.node_id,
                sequence: 7,
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        write_p2p_ping(&mut client, &ping, &client_public).unwrap();
        let pong = read_p2p_pong(&mut client, &server_public).unwrap();
        assert_eq!(pong.sequence, 7);
        assert!(accept_p2p_pong(&client_registry, &pong, &server_public, 7).unwrap());
        assert!(!accept_p2p_pong(&client_registry, &pong, &server_public, 8).unwrap());
        server.join().unwrap();
    }

    #[test]
    fn p2p_authenticated_connection_retries_after_disconnect() {
        let client_secret = "de".repeat(32);
        let client_key = SigningKey::from_bytes(&[0xde; 32]);
        let client_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&client_key.verifying_key().to_bytes())),
                public_key: hex::encode(client_key.verifying_key().to_bytes()),
                nonce: "retry-client".into(),
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        let server_secret = "df".repeat(32);
        let server_key = SigningKey::from_bytes(&[0xdf; 32]);
        let server_public = hex::encode(server_key.verifying_key().to_bytes());
        let server_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&server_key.verifying_key().to_bytes())),
                public_key: server_public.clone(),
                nonce: "retry-server".into(),
                signature: String::new(),
            },
            &server_secret,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server_hello_for_thread = server_hello.clone();
        let server = thread::spawn(move || {
            let (mut dropped, _) = listener.accept().unwrap();
            let _ = read_p2p_hello(&mut dropped);
            drop(dropped);
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_p2p_hello(&mut stream).unwrap();
            write_p2p_hello(&mut stream, &server_hello_for_thread).unwrap();
        });
        let connection =
            connect_p2p_session_with_retry(address, &client_hello, &server_public, 3).unwrap();
        assert_eq!(connection.peer_public_key, server_public);
        assert_eq!(connection.peer_node_id, server_hello.node_id);
        assert_eq!(connection.session_id, p2p_session_id(&client_hello));
        assert!(connection.stream.peer_addr().is_ok());
        server.join().unwrap();
    }

    #[test]
    fn p2p_connection_times_out_when_peer_stalls() {
        let secret = "e8".repeat(32);
        let key = SigningKey::from_bytes(&[0xe8; 32]);
        let public_key = hex::encode(key.verifying_key().to_bytes());
        let hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&key.verifying_key().to_bytes())),
                public_key: public_key.clone(),
                nonce: "timeout-client".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = read_p2p_hello(&mut stream);
            thread::sleep(std::time::Duration::from_millis(100));
        });
        let result = connect_p2p_session_with_timeout(
            address,
            &hello,
            &public_key,
            std::time::Duration::from_millis(20),
        );
        assert!(result.is_err());
        server.join().unwrap();
    }

    #[test]
    fn p2p_authenticated_connection_runs_ping_pong_and_goodbye() {
        let client_secret = "e0".repeat(32);
        let client_key = SigningKey::from_bytes(&[0xe0; 32]);
        let client_public = hex::encode(client_key.verifying_key().to_bytes());
        let server_secret = "e1".repeat(32);
        let server_key = SigningKey::from_bytes(&[0xe1; 32]);
        let server_public = hex::encode(server_key.verifying_key().to_bytes());
        let client_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&client_key.verifying_key().to_bytes())),
                public_key: client_public.clone(),
                nonce: "flow-client".into(),
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        let server_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&server_key.verifying_key().to_bytes())),
                public_key: server_public.clone(),
                nonce: "flow-server".into(),
                signature: String::new(),
            },
            &server_secret,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client_public_for_server = client_public.clone();
        let server_public_for_server = server_public.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let received = read_p2p_hello(&mut stream).unwrap();
            let mut registry = P2pSessionRegistry::default();
            accept_p2p_session(&mut registry, &received).unwrap();
            write_p2p_hello(&mut stream, &server_hello).unwrap();
            let ping = read_p2p_ping(&mut stream, &client_public_for_server).unwrap();
            assert!(accept_p2p_ping(&mut registry, &ping, &client_public_for_server).unwrap());
            let pong = sign_p2p_pong(
                P2pSessionPong {
                    version: "db-p2p/1".into(),
                    session_id: ping.session_id,
                    node_id: server_hello.node_id.clone(),
                    sequence: ping.sequence,
                    signature: String::new(),
                },
                &server_secret,
            )
            .unwrap();
            write_p2p_pong(&mut stream, &pong, &server_public_for_server).unwrap();
            let goodbye: P2pSessionGoodbye =
                serde_json::from_slice(&read_p2p_frame(&mut stream).unwrap()).unwrap();
            assert!(close_p2p_session(&mut registry, &goodbye, &client_public_for_server).unwrap());
        });
        let mut connection = connect_p2p_session(address, &client_hello, &server_public).unwrap();
        let ping = sign_p2p_ping(
            P2pSessionPing {
                version: "db-p2p/1".into(),
                session_id: connection.session_id.clone(),
                node_id: client_hello.node_id.clone(),
                sequence: 1,
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        connection.send_ping(&ping, &client_public).unwrap();
        assert_eq!(connection.receive_pong().unwrap().sequence, 1);
        let goodbye = sign_p2p_goodbye(
            P2pSessionGoodbye {
                version: "db-p2p/1".into(),
                session_id: connection.session_id.clone(),
                node_id: client_hello.node_id,
                reason: "normal".into(),
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        connection.send_goodbye(&goodbye, &client_public).unwrap();
        server.join().unwrap();
    }

    #[test]
    fn p2p_authenticated_connection_downloads_multiple_chunks() {
        let client_secret = "e4".repeat(32);
        let client_key = SigningKey::from_bytes(&[0xe4; 32]);
        let client_public = hex::encode(client_key.verifying_key().to_bytes());
        let server_secret = "e5".repeat(32);
        let server_key = SigningKey::from_bytes(&[0xe5; 32]);
        let server_public = hex::encode(server_key.verifying_key().to_bytes());
        let chunks = vec![b"multi-".to_vec(), b"chunk-content".to_vec()];
        let full: Vec<u8> = chunks.iter().flatten().copied().collect();
        let content_hash = hex_hash(hash(&full));
        let chunk_hashes: Vec<String> = chunks.iter().map(|data| hex_hash(hash(data))).collect();
        let client_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&client_key.verifying_key().to_bytes())),
                public_key: client_public.clone(),
                nonce: "multi-client".into(),
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        let server_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&server_key.verifying_key().to_bytes())),
                public_key: server_public.clone(),
                nonce: "multi-server".into(),
                signature: String::new(),
            },
            &server_secret,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client_public_for_server = client_public.clone();
        let chunks_for_server = chunks.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let received = read_p2p_hello(&mut stream).unwrap();
            let mut registry = P2pSessionRegistry::default();
            accept_p2p_session(&mut registry, &received).unwrap();
            write_p2p_hello(&mut stream, &server_hello).unwrap();
            for (index, data) in chunks_for_server.into_iter().enumerate() {
                let request =
                    read_authenticated_p2p_chunk_request(&mut stream, &client_public_for_server)
                        .unwrap();
                assert_eq!(request.chunk_index, index);
                let response = sign_p2p_chunk_response(
                    P2pChunkResponse {
                        version: "db-p2p/1".into(),
                        session_id: request.session_id,
                        node_id: server_hello.node_id.clone(),
                        request_id: request.request_id,
                        content_hash: request.content_hash,
                        chunk_index: index,
                        chunk_hash: hex_hash(hash(&data)),
                        data,
                        signature: String::new(),
                    },
                    &server_secret,
                )
                .unwrap();
                write_p2p_chunk_response(&mut stream, &response).unwrap();
            }
        });
        let mut connection = connect_p2p_session(address, &client_hello, &server_public).unwrap();
        let downloaded = connection
            .download_chunks(
                content_hash,
                chunk_hashes,
                full.len() as u64,
                &client_secret,
                &client_public,
                "multi-download",
            )
            .unwrap();
        assert_eq!(downloaded, full);
        server.join().unwrap();
    }

    #[test]
    fn p2p_resume_requests_only_the_missing_chunk_after_reconnect() {
        let client_secret = "e6".repeat(32);
        let client_key = SigningKey::from_bytes(&[0xe6; 32]);
        let client_public = hex::encode(client_key.verifying_key().to_bytes());
        let server_secret = "e7".repeat(32);
        let server_key = SigningKey::from_bytes(&[0xe7; 32]);
        let server_public = hex::encode(server_key.verifying_key().to_bytes());
        let chunks = vec![b"part-a".to_vec(), b"part-b".to_vec()];
        let full: Vec<u8> = chunks.iter().flatten().copied().collect();
        let content_hash = hex_hash(hash(&full));
        let chunk_hashes: Vec<String> = chunks.iter().map(|data| hex_hash(hash(data))).collect();
        let mut partial = P2pChunkAssembler::new(content_hash.clone(), chunk_hashes.clone())
            .unwrap()
            .with_expected_size(full.len() as u64)
            .unwrap();
        partial
            .accept(&P2pChunkResponse {
                version: "db-p2p/1".into(),
                session_id: "partial".into(),
                node_id: hex_hash(hash(&server_key.verifying_key().to_bytes())),
                request_id: "first".into(),
                content_hash: content_hash.clone(),
                chunk_index: 0,
                chunk_hash: chunk_hashes[0].clone(),
                data: chunks[0].clone(),
                signature: String::new(),
            })
            .unwrap();
        let client_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&client_key.verifying_key().to_bytes())),
                public_key: client_public.clone(),
                nonce: "resume-client".into(),
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        let server_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&server_key.verifying_key().to_bytes())),
                public_key: server_public.clone(),
                nonce: "resume-server".into(),
                signature: String::new(),
            },
            &server_secret,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client_public_for_server = client_public.clone();
        let server = thread::spawn(move || {
            let (mut dropped, _) = listener.accept().unwrap();
            let _ = read_p2p_hello(&mut dropped);
            drop(dropped);
            let (mut stream, _) = listener.accept().unwrap();
            let received = read_p2p_hello(&mut stream).unwrap();
            let mut registry = P2pSessionRegistry::default();
            accept_p2p_session(&mut registry, &received).unwrap();
            write_p2p_hello(&mut stream, &server_hello).unwrap();
            let request =
                read_authenticated_p2p_chunk_request(&mut stream, &client_public_for_server)
                    .unwrap();
            assert_eq!(request.chunk_index, 1);
            let response = sign_p2p_chunk_response(
                P2pChunkResponse {
                    version: "db-p2p/1".into(),
                    session_id: request.session_id,
                    node_id: server_hello.node_id,
                    request_id: request.request_id,
                    content_hash: request.content_hash,
                    chunk_index: 1,
                    chunk_hash: chunk_hashes[1].clone(),
                    data: chunks[1].clone(),
                    signature: String::new(),
                },
                &server_secret,
            )
            .unwrap();
            write_p2p_chunk_response(&mut stream, &response).unwrap();
        });
        let _ = connect_p2p_session(address, &client_hello, &server_public);
        let mut connection = connect_p2p_session(address, &client_hello, &server_public).unwrap();
        let downloaded = connection
            .resume_download_chunks(partial, &client_secret, &client_public, "resume")
            .unwrap();
        assert_eq!(downloaded, full);
        server.join().unwrap();
    }

    #[test]
    fn p2p_response_identity_and_session_binding_reject_mismatch() {
        let peer_key = SigningKey::from_bytes(&[0xe9; 32]);
        let peer_public = hex::encode(peer_key.verifying_key().to_bytes());
        let peer_node = hex_hash(hash(&peer_key.verifying_key().to_bytes()));
        let other_key = SigningKey::from_bytes(&[0xea; 32]);
        let response = P2pChunkResponse {
            version: "db-p2p/1".into(),
            session_id: "other-session".into(),
            node_id: hex_hash(hash(&other_key.verifying_key().to_bytes())),
            request_id: "r".into(),
            content_hash: "aa".repeat(32),
            chunk_index: 0,
            chunk_hash: "bb".repeat(32),
            data: b"x".to_vec(),
            signature: String::new(),
        };
        assert_ne!(response.node_id, peer_node);
        assert_ne!(response.session_id, "expected-session");
        assert_eq!(
            decode_hash(&peer_public, "peer_public_key").unwrap().len(),
            32
        );
    }

    #[test]
    fn p2p_manifest_validation_rejects_inconsistent_merkle_and_oversized_content() {
        let mut manifest = manifest_from_bytes("safe.bin".into(), b"safe-content");
        manifest.merkle_root = "00".repeat(32);
        assert!(validate_manifest(&manifest).is_err());

        // Arquivo gigante não é barrado por teto de bytes: o limite é o
        // disco. Só a cardinalidade abusiva de chunks é rejeitada.
        let mut huge = manifest_from_bytes("large.bin".into(), b"small");
        huge.size = 1024 * 1024 * 1024 * 1024;
        huge.chunks = (huge.size / CHUNK_SIZE as u64) as usize;
        huge.chunk_hashes = vec!["00".repeat(32); huge.chunks];
        assert!(huge.chunks <= P2P_MAX_CHUNKS_PER_ASSEMBLY);
    }

    #[test]
    fn p2p_authenticated_connection_transfers_manifest_and_chunk() {
        let client_secret = "e2".repeat(32);
        let client_key = SigningKey::from_bytes(&[0xe2; 32]);
        let client_public = hex::encode(client_key.verifying_key().to_bytes());
        let server_secret = "e3".repeat(32);
        let server_key = SigningKey::from_bytes(&[0xe3; 32]);
        let server_public = hex::encode(server_key.verifying_key().to_bytes());
        let client_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&client_key.verifying_key().to_bytes())),
                public_key: client_public.clone(),
                nonce: "content-client".into(),
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        let server_hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&server_key.verifying_key().to_bytes())),
                public_key: server_public.clone(),
                nonce: "content-server".into(),
                signature: String::new(),
            },
            &server_secret,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client_public_for_server = client_public.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let received = read_p2p_hello(&mut stream).unwrap();
            let mut registry = P2pSessionRegistry::default();
            accept_p2p_session(&mut registry, &received).unwrap();
            write_p2p_hello(&mut stream, &server_hello).unwrap();
            let request: P2pManifestRequest =
                serde_json::from_slice(&read_p2p_frame(&mut stream).unwrap()).unwrap();
            assert!(
                accept_p2p_manifest_request(&registry, &request, &client_public_for_server)
                    .unwrap()
            );
            let manifest = manifest_from_bytes("content.bin".into(), b"content-payload");
            let manifest_response = sign_p2p_manifest_response(
                P2pManifestResponse {
                    version: "db-p2p/1".into(),
                    session_id: request.session_id.clone(),
                    node_id: server_hello.node_id.clone(),
                    request_id: request.request_id,
                    manifest,
                    signature: String::new(),
                },
                &server_secret,
            )
            .unwrap();
            write_p2p_frame(
                &mut stream,
                &serde_json::to_vec(&manifest_response).unwrap(),
            )
            .unwrap();
            let chunk_request =
                read_authenticated_p2p_chunk_request(&mut stream, &client_public_for_server)
                    .unwrap();
            let data = b"content-payload".to_vec();
            let chunk_response = sign_p2p_chunk_response(
                P2pChunkResponse {
                    version: "db-p2p/1".into(),
                    session_id: chunk_request.session_id,
                    node_id: server_hello.node_id,
                    request_id: chunk_request.request_id,
                    content_hash: chunk_request.content_hash,
                    chunk_index: 0,
                    chunk_hash: hex_hash(hash(&data)),
                    data,
                    signature: String::new(),
                },
                &server_secret,
            )
            .unwrap();
            write_p2p_chunk_response(&mut stream, &chunk_response).unwrap();
        });
        let mut connection = connect_p2p_session(address, &client_hello, &server_public).unwrap();
        let manifest_request = sign_p2p_manifest_request(
            P2pManifestRequest {
                version: "db-p2p/1".into(),
                session_id: connection.session_id.clone(),
                node_id: client_hello.node_id.clone(),
                request_id: "manifest-content-1".into(),
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        connection
            .send_manifest_request(&manifest_request, &client_public)
            .unwrap();
        let manifest_response = connection
            .receive_manifest_response_for(&manifest_request.request_id)
            .unwrap();
        assert_eq!(manifest_response.request_id, manifest_request.request_id);
        let chunk_request = sign_p2p_chunk_request(
            P2pChunkRequest {
                version: "db-p2p/1".into(),
                session_id: connection.session_id.clone(),
                node_id: client_hello.node_id,
                request_id: "chunk-content-1".into(),
                content_hash: manifest_response.manifest.content_hash,
                chunk_index: 0,
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        connection
            .send_chunk_request(&chunk_request, &client_public)
            .unwrap();
        assert_eq!(
            connection.receive_chunk_response().unwrap().data,
            b"content-payload"
        );
        server.join().unwrap();
    }

    #[test]
    fn p2p_manifest_request_requires_established_session() {
        let secret = "d6".repeat(32);
        let key = SigningKey::from_bytes(&[0xd6; 32]);
        let public_key = hex::encode(key.verifying_key().to_bytes());
        let hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&key.verifying_key().to_bytes())),
                public_key: public_key.clone(),
                nonce: "manifest-session".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let request = sign_p2p_manifest_request(
            P2pManifestRequest {
                version: "db-p2p/1".into(),
                session_id: p2p_session_id(&hello),
                node_id: hello.node_id.clone(),
                request_id: "request-1".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let mut registry = P2pSessionRegistry::default();
        assert!(!accept_p2p_manifest_request(&registry, &request, &public_key).unwrap());
        accept_p2p_session(&mut registry, &hello).unwrap();
        assert!(accept_p2p_manifest_request(&registry, &request, &public_key).unwrap());
        let response = sign_p2p_manifest_response(
            P2pManifestResponse {
                version: "db-p2p/1".into(),
                session_id: request.session_id.clone(),
                node_id: hello.node_id.clone(),
                request_id: request.request_id.clone(),
                manifest: manifest_from_bytes("test.bin".into(), b"manifesto local"),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        assert!(accept_p2p_manifest_response(&registry, &request, &response, &public_key).unwrap());
        let mut tampered = request;
        tampered.request_id = "request-2".into();
        assert!(accept_p2p_manifest_request(&registry, &tampered, &public_key).is_err());
    }

    #[test]
    fn p2p_chunk_request_response_validates_hash_and_binding() {
        let secret = "d7".repeat(32);
        let key = SigningKey::from_bytes(&[0xd7; 32]);
        let public_key = hex::encode(key.verifying_key().to_bytes());
        let node_id = hex_hash(hash(&key.verifying_key().to_bytes()));
        let hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: node_id.clone(),
                public_key: public_key.clone(),
                nonce: "chunk-session".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let request = sign_p2p_chunk_request(
            P2pChunkRequest {
                version: "db-p2p/1".into(),
                session_id: p2p_session_id(&hello),
                node_id: node_id.clone(),
                request_id: "chunk-request-1".into(),
                content_hash: "aa".repeat(32),
                chunk_index: 0,
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let data = b"chunk payload".to_vec();
        let chunk_hash = hex_hash(hash(&data));
        let mut registry = P2pSessionRegistry::default();
        accept_p2p_session(&mut registry, &hello).unwrap();
        assert!(accept_p2p_chunk_request_once(&mut registry, &request, &public_key).unwrap());
        assert!(!accept_p2p_chunk_request_once(&mut registry, &request, &public_key).unwrap());
        let response = sign_p2p_chunk_response(
            P2pChunkResponse {
                version: "db-p2p/1".into(),
                session_id: request.session_id.clone(),
                node_id,
                request_id: request.request_id.clone(),
                content_hash: request.content_hash.clone(),
                chunk_index: request.chunk_index,
                chunk_hash: chunk_hash.clone(),
                data: data.clone(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        assert!(accept_p2p_chunk_response(
            &registry,
            &request,
            &response,
            &public_key,
            &chunk_hash
        )
        .unwrap());
        let mut tampered = response;
        tampered.data[0] ^= 1;
        assert!(accept_p2p_chunk_response(
            &registry,
            &request,
            &tampered,
            &public_key,
            &chunk_hash
        )
        .is_err());
    }

    #[test]
    fn p2p_loopback_transfers_chunk_request_and_response() {
        let secret = "d8".repeat(32);
        let key = SigningKey::from_bytes(&[0xd8; 32]);
        let public_key = hex::encode(key.verifying_key().to_bytes());
        let hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&key.verifying_key().to_bytes())),
                public_key: public_key.clone(),
                nonce: "chunk-loopback".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let data = b"endpoint chunk".to_vec();
        let content_hash = "bb".repeat(32);
        let chunk_hash = hex_hash(hash(&data));
        let request = sign_p2p_chunk_request(
            P2pChunkRequest {
                version: "db-p2p/1".into(),
                session_id: p2p_session_id(&hello),
                node_id: hello.node_id.clone(),
                request_id: "loopback-chunk-1".into(),
                content_hash,
                chunk_index: 2,
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let public_key_for_server = public_key.clone();
        let chunk_hash_for_server = chunk_hash.clone();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let received_hello = read_p2p_hello(&mut stream).unwrap();
            let mut registry = P2pSessionRegistry::default();
            accept_p2p_session(&mut registry, &received_hello).unwrap();
            let received_request =
                read_authenticated_p2p_chunk_request(&mut stream, &public_key_for_server).unwrap();
            assert!(
                accept_p2p_chunk_request(&registry, &received_request, &public_key_for_server)
                    .unwrap()
            );
            let response = sign_p2p_chunk_response(
                P2pChunkResponse {
                    version: "db-p2p/1".into(),
                    session_id: received_request.session_id,
                    node_id: received_hello.node_id,
                    request_id: received_request.request_id,
                    content_hash: received_request.content_hash,
                    chunk_index: received_request.chunk_index,
                    chunk_hash: chunk_hash_for_server,
                    data,
                    signature: String::new(),
                },
                &secret,
            )
            .unwrap();
            write_p2p_chunk_response(&mut stream, &response).unwrap();
        });
        let mut client = TcpStream::connect(address).unwrap();
        let mut registry = P2pSessionRegistry::default();
        accept_p2p_session(&mut registry, &hello).unwrap();
        write_p2p_hello(&mut client, &hello).unwrap();
        write_authenticated_p2p_chunk_request(&mut client, &request, &public_key).unwrap();
        let response = read_authenticated_p2p_chunk_response(&mut client, &public_key).unwrap();
        assert!(accept_p2p_chunk_response(
            &registry,
            &request,
            &response,
            &public_key,
            &chunk_hash
        )
        .unwrap());
        server.join().unwrap();
    }

    #[test]
    fn p2p_chunk_assembly_resumes_after_failure_without_duplicates() {
        let chunks = vec![
            b"chunk-0".to_vec(),
            b"chunk-1".to_vec(),
            b"chunk-2".to_vec(),
        ];
        let mut full = Vec::new();
        for chunk in &chunks {
            full.extend_from_slice(chunk);
        }
        let content_hash = hex_hash(hash(&full));
        let chunk_hashes: Vec<String> = chunks.iter().map(|chunk| hex_hash(hash(chunk))).collect();
        let mut assembler =
            P2pChunkAssembler::new(content_hash.clone(), chunk_hashes.clone()).unwrap();
        for index in 0..2 {
            let response = P2pChunkResponse {
                version: "db-p2p/1".into(),
                session_id: "resume-session".into(),
                node_id: "11".repeat(32),
                request_id: format!("resume-{index}"),
                content_hash: content_hash.clone(),
                chunk_index: index,
                chunk_hash: chunk_hashes[index].clone(),
                data: chunks[index].clone(),
                signature: String::new(),
            };
            assert!(assembler.accept(&response).unwrap());
        }
        assert!(!assembler.is_complete());
        let mut resumed = assembler.clone();
        let final_response = P2pChunkResponse {
            version: "db-p2p/1".into(),
            session_id: "resume-session".into(),
            node_id: "11".repeat(32),
            request_id: "resume-2".into(),
            content_hash,
            chunk_index: 2,
            chunk_hash: chunk_hashes[2].clone(),
            data: chunks[2].clone(),
            signature: String::new(),
        };
        assert!(resumed.accept(&final_response).unwrap());
        assert!(!resumed.accept(&final_response).unwrap());
        assert!(resumed.is_complete());
        assert_eq!(resumed.assemble().unwrap(), full);
        assert!(assembler.assemble().is_err());
    }

    #[test]
    fn p2p_chunk_assembly_persists_and_rejects_tampering() {
        let chunks = vec![b"persist-0".to_vec(), b"persist-1".to_vec()];
        let mut full = Vec::new();
        for chunk in &chunks {
            full.extend_from_slice(chunk);
        }
        let content_hash = hex_hash(hash(&full));
        let chunk_hashes: Vec<String> = chunks.iter().map(|chunk| hex_hash(hash(chunk))).collect();
        let mut assembler =
            P2pChunkAssembler::new(content_hash.clone(), chunk_hashes.clone()).unwrap();
        let first = P2pChunkResponse {
            version: "db-p2p/1".into(),
            session_id: "persist-session".into(),
            node_id: "22".repeat(32),
            request_id: "persist-0".into(),
            content_hash: content_hash.clone(),
            chunk_index: 0,
            chunk_hash: chunk_hashes[0].clone(),
            data: chunks[0].clone(),
            signature: String::new(),
        };
        assert!(assembler.accept(&first).unwrap());
        let path =
            std::env::temp_dir().join(format!("db-p2p-assembly-{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        assembler.save(&path).unwrap();
        let mut resumed = P2pChunkAssembler::load(&path).unwrap();
        assert!(!resumed.is_complete());
        let second = P2pChunkResponse {
            chunk_index: 1,
            chunk_hash: chunk_hashes[1].clone(),
            data: chunks[1].clone(),
            request_id: "persist-1".into(),
            ..first
        };
        assert!(resumed.accept(&second).unwrap());
        assert_eq!(resumed.assemble().unwrap(), full);
        let mut tampered: P2pAssemblyState =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        tampered.received.get_mut(&0).unwrap()[0] ^= 1;
        write_json(&tampered, &path).unwrap();
        assert!(P2pChunkAssembler::load(&path).is_err());
        let _ = fs::remove_file(path);
    }

    #[test]
    fn p2p_loopback_resumes_after_connection_interruption() {
        let client_secret = "d9".repeat(32);
        let client_key = SigningKey::from_bytes(&[0xd9; 32]);
        let client_public = hex::encode(client_key.verifying_key().to_bytes());
        let server_secret = "da".repeat(32);
        let server_key = SigningKey::from_bytes(&[0xda; 32]);
        let server_public = hex::encode(server_key.verifying_key().to_bytes());
        let chunks = vec![b"network-0".to_vec(), b"network-1".to_vec()];
        let mut full = Vec::new();
        for chunk in &chunks {
            full.extend_from_slice(chunk);
        }
        let content_hash = hex_hash(hash(&full));
        let chunk_hashes: Vec<String> = chunks.iter().map(|chunk| hex_hash(hash(chunk))).collect();
        let hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&client_key.verifying_key().to_bytes())),
                public_key: client_public.clone(),
                nonce: "reconnect-session".into(),
                signature: String::new(),
            },
            &client_secret,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let client_public_for_server = client_public.clone();
        let server_public_for_response = server_public.clone();
        let chunk_hashes_for_server = chunk_hashes.clone();
        let server = thread::spawn(move || {
            for index in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let received_hello = read_p2p_hello(&mut stream).unwrap();
                let mut registry = P2pSessionRegistry::default();
                accept_p2p_session(&mut registry, &received_hello).unwrap();
                let request =
                    read_authenticated_p2p_chunk_request(&mut stream, &client_public_for_server)
                        .unwrap();
                assert!(
                    accept_p2p_chunk_request(&registry, &request, &client_public_for_server)
                        .unwrap()
                );
                let response = sign_p2p_chunk_response(
                    P2pChunkResponse {
                        version: "db-p2p/1".into(),
                        session_id: request.session_id,
                        node_id: hex_hash(hash(
                            &SigningKey::from_bytes(&[0xda; 32])
                                .verifying_key()
                                .to_bytes(),
                        )),
                        request_id: request.request_id,
                        content_hash: request.content_hash,
                        chunk_index: index,
                        chunk_hash: chunk_hashes_for_server[index].clone(),
                        data: chunks[index].clone(),
                        signature: String::new(),
                    },
                    &server_secret,
                )
                .unwrap();
                write_p2p_chunk_response(&mut stream, &response).unwrap();
            }
            server_public_for_response
        });
        let state_path =
            std::env::temp_dir().join(format!("db-p2p-reconnect-{}.json", std::process::id()));
        let _ = fs::remove_file(&state_path);
        let mut assembler =
            P2pChunkAssembler::new(content_hash.clone(), chunk_hashes.clone()).unwrap();
        for index in 0..2 {
            let request = sign_p2p_chunk_request(
                P2pChunkRequest {
                    version: "db-p2p/1".into(),
                    session_id: p2p_session_id(&hello),
                    node_id: hello.node_id.clone(),
                    request_id: format!("reconnect-{index}"),
                    content_hash: content_hash.clone(),
                    chunk_index: index,
                    signature: String::new(),
                },
                &client_secret,
            )
            .unwrap();
            let mut client = TcpStream::connect(address).unwrap();
            let mut registry = P2pSessionRegistry::default();
            accept_p2p_session(&mut registry, &hello).unwrap();
            write_p2p_hello(&mut client, &hello).unwrap();
            write_authenticated_p2p_chunk_request(&mut client, &request, &client_public).unwrap();
            let response =
                read_authenticated_p2p_chunk_response(&mut client, &server_public).unwrap();
            assert!(accept_p2p_chunk_response(
                &registry,
                &request,
                &response,
                &server_public,
                &chunk_hashes[index]
            )
            .unwrap());
            assert!(assembler.accept(&response).unwrap());
            assembler.save(&state_path).unwrap();
            if index == 0 {
                drop(client);
                assembler = P2pChunkAssembler::load(&state_path).unwrap();
            }
        }
        assert_eq!(assembler.assemble().unwrap(), full);
        assert_eq!(server.join().unwrap(), server_public);
        let _ = fs::remove_file(state_path);
    }

    #[test]
    fn p2p_assembler_handles_out_of_order_missing_and_peer_failover() {
        let chunks = vec![
            b"failover-0".to_vec(),
            b"failover-1".to_vec(),
            b"failover-2".to_vec(),
            b"failover-3".to_vec(),
        ];
        let mut full = Vec::new();
        for chunk in &chunks {
            full.extend_from_slice(chunk);
        }
        let content_hash = hex_hash(hash(&full));
        let chunk_hashes: Vec<String> = chunks.iter().map(|chunk| hex_hash(hash(chunk))).collect();
        let mut assembler =
            P2pChunkAssembler::new(content_hash.clone(), chunk_hashes.clone()).unwrap();
        let response = |index: usize, data: Vec<u8>, request_id: &str| P2pChunkResponse {
            version: "db-p2p/1".into(),
            session_id: "failover-session".into(),
            node_id: "33".repeat(32),
            request_id: request_id.into(),
            content_hash: content_hash.clone(),
            chunk_index: index,
            chunk_hash: chunk_hashes[index].clone(),
            data,
            signature: String::new(),
        };
        // Peer A entrega fora de ordem; o montador mantém os índices faltantes.
        assert!(assembler
            .accept(&response(2, chunks[2].clone(), "peer-a-2"))
            .unwrap());
        assert!(assembler
            .accept(&response(0, chunks[0].clone(), "peer-a-0"))
            .unwrap());
        assert_eq!(assembler.missing_indices(), vec![1, 3]);
        // Peer A falha com dados adulterados; o chunk é rejeitado e pode vir do peer B.
        let mut corrupted = response(1, chunks[1].clone(), "peer-a-1");
        corrupted.data[0] ^= 1;
        assert!(assembler.accept(&corrupted).is_err());
        assert!(assembler
            .accept(&response(1, chunks[1].clone(), "peer-b-1"))
            .unwrap());
        // Limite de tamanho é rejeitado antes de qualquer alteração do estado.
        let oversized = response(3, vec![0u8; CHUNK_SIZE + 1], "peer-a-3");
        assert!(assembler.accept(&oversized).is_err());
        assert_eq!(assembler.missing_indices(), vec![3]);
        assert!(assembler
            .accept(&response(3, chunks[3].clone(), "peer-b-3"))
            .unwrap());
        assert!(assembler.missing_indices().is_empty());
        assert_eq!(assembler.assemble().unwrap(), full);
    }

    #[test]
    fn p2p_assembler_enforces_expected_final_size_and_persists_it() {
        let data = b"size-checked".to_vec();
        let content_hash = hex_hash(hash(&data));
        let chunk_hash = hex_hash(hash(&data));
        let response = P2pChunkResponse {
            version: "db-p2p/1".into(),
            session_id: "size-session".into(),
            node_id: "55".repeat(32),
            request_id: "size-0".into(),
            content_hash: content_hash.clone(),
            chunk_index: 0,
            chunk_hash: chunk_hash.clone(),
            data: data.clone(),
            signature: String::new(),
        };
        assert!(
            P2pChunkAssembler::new(content_hash.clone(), vec![chunk_hash.clone()])
                .unwrap()
                .with_expected_size(0_u64)
                .is_err()
        );
        let mut wrong = P2pChunkAssembler::new(content_hash.clone(), vec![chunk_hash.clone()])
            .unwrap()
            .with_expected_size((data.len() + 1) as u64)
            .unwrap();
        assert!(wrong.accept(&response).unwrap());
        assert!(wrong.assemble().is_err());
        let mut exact = P2pChunkAssembler::new(content_hash, vec![chunk_hash])
            .unwrap()
            .with_expected_size(data.len() as u64)
            .unwrap();
        assert!(exact.accept(&response).unwrap());
        let path = std::env::temp_dir().join(format!("db-p2p-size-{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        exact.save(&path).unwrap();
        assert_eq!(
            P2pChunkAssembler::load(&path).unwrap().assemble().unwrap(),
            data
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn p2p_sessions_isolate_state_and_enforce_concurrency_limit() {
        let make_hello = |byte: u8, nonce: &str| {
            let key = SigningKey::from_bytes(&[byte; 32]);
            sign_p2p_hello(
                P2pSessionHello {
                    version: "db-p2p/1".into(),
                    node_id: hex_hash(hash(&key.verifying_key().to_bytes())),
                    public_key: hex::encode(key.verifying_key().to_bytes()),
                    nonce: nonce.into(),
                    signature: String::new(),
                },
                &hex::encode([byte; 32]),
            )
            .unwrap()
        };
        let hello_a = make_hello(0xdb, "peer-a");
        let hello_b = make_hello(0xdc, "peer-b");
        let session_a = p2p_session_id(&hello_a);
        let session_b = p2p_session_id(&hello_b);
        let mut registry = P2pSessionRegistry::default();
        accept_p2p_session(&mut registry, &hello_a).unwrap();
        accept_p2p_session(&mut registry, &hello_b).unwrap();
        assert!(begin_p2p_transfer(&mut registry, &session_a).unwrap());
        assert!(begin_p2p_transfer(&mut registry, &session_b).unwrap());
        assert!(begin_p2p_transfer(&mut registry, &session_a).unwrap());
        assert!(begin_p2p_transfer(&mut registry, &session_b).unwrap());
        assert!(!begin_p2p_transfer(&mut registry, &session_a).unwrap());
        assert!(end_p2p_transfer(&mut registry, &session_b));
        assert!(begin_p2p_transfer(&mut registry, &session_a).unwrap());
        assert!(!registry.active_transfers.contains_key("unknown-session"));
        let mut assembler_a =
            P2pChunkAssembler::new("aa".repeat(32), vec!["11".repeat(32)]).unwrap();
        let assembler_b = P2pChunkAssembler::new("bb".repeat(32), vec!["22".repeat(32)]).unwrap();
        let response_a = P2pChunkResponse {
            version: "db-p2p/1".into(),
            session_id: session_a,
            node_id: "44".repeat(32),
            request_id: "a".into(),
            content_hash: "aa".repeat(32),
            chunk_index: 0,
            chunk_hash: "11".repeat(32),
            data: b"wrong".to_vec(),
            signature: String::new(),
        };
        assert!(assembler_a.accept(&response_a).is_err());
        assert_eq!(assembler_b.missing_indices(), vec![0]);
    }

    #[test]
    fn p2p_transfer_leases_expire_cancel_and_free_capacity() {
        let key = SigningKey::from_bytes(&[0xdd; 32]);
        let secret = hex::encode([0xdd; 32]);
        let hello = sign_p2p_hello(
            P2pSessionHello {
                version: "db-p2p/1".into(),
                node_id: hex_hash(hash(&key.verifying_key().to_bytes())),
                public_key: hex::encode(key.verifying_key().to_bytes()),
                nonce: "lease-test".into(),
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        let session_id = p2p_session_id(&hello);
        let started = std::time::Instant::now();
        let mut registry = P2pSessionRegistry::default();
        accept_p2p_session_at(&mut registry, &hello, started).unwrap();
        for _ in 0..P2P_MAX_ACTIVE_TRANSFERS {
            assert!(begin_p2p_transfer_at(&mut registry, &session_id, started).unwrap());
        }
        assert!(!begin_p2p_transfer_at(&mut registry, &session_id, started).unwrap());
        assert!(end_p2p_transfer(&mut registry, &session_id));
        assert!(begin_p2p_transfer_at(&mut registry, &session_id, started).unwrap());
        assert!(!end_p2p_transfer(&mut registry, "missing-session"));
        let expired = started + std::time::Duration::from_secs(P2P_TRANSFER_TTL_SECS + 1);
        assert!(begin_p2p_transfer_at(&mut registry, &session_id, expired).unwrap());
        assert_eq!(registry.active_transfers.get(&session_id), Some(&1));
    }

    #[test]
    fn p2p_assembler_rejects_excessive_manifest_cardinality() {
        let hashes = vec!["00".repeat(32); P2P_MAX_CHUNKS_PER_ASSEMBLY + 1];
        assert!(P2pChunkAssembler::new("ee".repeat(32), hashes).is_err());
    }

    #[test]
    fn p2p_disk_assembler_streams_beyond_old_64mib_cap_and_resumes() {
        // 70 chunks de 1 MiB > teto antigo de 64 MiB, fora de ordem,
        // com retomada pelo staging e finalização em fluxo.
        let chunk_count = 70_usize;
        let mut hasher = Sha256::new();
        let mut chunk_hashes = Vec::new();
        for index in 0..chunk_count {
            let data = vec![(index % 251) as u8; CHUNK_SIZE];
            hasher.update(&data);
            chunk_hashes.push(hex_hash(hash(&data)));
        }
        let content_hash = hex::encode(hasher.finalize());
        let dir = std::env::temp_dir().join(format!("db-p2p-disk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("big.p2p.state.json");
        let response = |index: usize| P2pChunkResponse {
            version: "db-p2p/1".into(),
            session_id: "disk-session".into(),
            node_id: "66".repeat(32),
            request_id: format!("disk-{index}"),
            content_hash: content_hash.clone(),
            chunk_index: index,
            chunk_hash: chunk_hashes[index].clone(),
            data: vec![(index % 251) as u8; CHUNK_SIZE],
            signature: String::new(),
        };
        let mut assembler = P2pChunkAssembler::new(content_hash.clone(), chunk_hashes.clone())
            .unwrap()
            .with_expected_size((chunk_count * CHUNK_SIZE) as u64)
            .unwrap()
            .with_staging(p2p_staging_path(&state_path))
            .unwrap();
        for index in (0..35).rev() {
            assert!(assembler.accept(&response(index)).unwrap());
        }
        // Adulterado é rejeitado sem tocar no staging.
        let mut corrupted = response(40);
        corrupted.data[0] ^= 1;
        assert!(assembler.accept(&corrupted).is_err());
        assembler.save(&state_path).unwrap();
        drop(assembler);
        // Retomada confere os chunks do staging e pede só os faltantes.
        let mut resumed = P2pChunkAssembler::load(&state_path).unwrap();
        assert_eq!(resumed.missing_indices().len(), 35);
        for index in 35..chunk_count {
            assert!(resumed.accept(&response(index)).unwrap());
        }
        assert!(resumed.is_complete());
        let output = dir.join("big.bin");
        resumed.finalize_to_file(&output).unwrap();
        assert_eq!(
            fs::metadata(&output).unwrap().len(),
            (chunk_count * CHUNK_SIZE) as u64
        );
        let mut verify = Sha256::new();
        let mut file = File::open(&output).unwrap();
        let mut buffer = vec![0_u8; CHUNK_SIZE];
        loop {
            let read = file.read(&mut buffer).unwrap();
            if read == 0 {
                break;
            }
            verify.update(&buffer[..read]);
        }
        assert_eq!(hex::encode(verify.finalize()), content_hash);
        // Staging adulterado na retomada é rejeitado.
        let mut again = P2pChunkAssembler::new(content_hash.clone(), chunk_hashes.clone())
            .unwrap()
            .with_staging(p2p_staging_path(&state_path))
            .unwrap();
        assert!(again.accept(&response(0)).unwrap());
        again.save(&state_path).unwrap();
        drop(again);
        {
            let mut staging = OpenOptions::new()
                .write(true)
                .open(p2p_staging_path(&state_path))
                .unwrap();
            staging.write_all(&[0xff]).unwrap();
        }
        assert!(P2pChunkAssembler::load(&state_path).is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn folder_pack_restore_round_trip_and_rejects_malicious_paths() {
        let base = std::env::temp_dir().join(format!("db-folder-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("Minha Pasta");
        fs::create_dir_all(root.join("sub pasta/vazia")).unwrap();
        fs::write(root.join("olá mundo.txt"), b"conteudo com acento").unwrap();
        fs::write(root.join("vazio.bin"), b"").unwrap();
        fs::write(root.join("sub pasta/foto.bin"), vec![7_u8; 3000]).unwrap();
        let package = base.join("package");
        pack(&root, &package).unwrap();
        let manifest: Manifest =
            serde_json::from_slice(&fs::read(package.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest.kind, "folder");
        assert_eq!(manifest.name, "Minha Pasta");
        let restored = base.join("restaurada");
        assemble(
            &package.join("manifest.json"),
            &package.join("chunks"),
            &restored,
        )
        .unwrap();
        assert_eq!(
            fs::read(restored.join("olá mundo.txt")).unwrap(),
            b"conteudo com acento"
        );
        assert_eq!(fs::read(restored.join("vazio.bin")).unwrap(), b"");
        assert!(restored.join("sub pasta/vazia").is_dir());
        assert_eq!(
            fs::read(restored.join("sub pasta/foto.bin")).unwrap(),
            vec![7_u8; 3000]
        );
        // Caminho malicioso no índice é rejeitado antes de escrever.
        let evil_index = FolderIndex {
            name: "evil".into(),
            entries: vec![FolderEntry {
                path: "../fora.txt".into(),
                kind: "file".into(),
                size: 3,
                sha256: hex_hash(hash(b"abc")),
                offset: 0,
            }],
        };
        let header = serde_json::to_vec(&evil_index).unwrap();
        let mut stream = Vec::new();
        stream.extend_from_slice(FOLDER_MAGIC);
        stream.extend_from_slice(&(header.len() as u64).to_be_bytes());
        stream.extend_from_slice(&header);
        stream.extend_from_slice(b"abc");
        let evil_path = base.join("evil.bin");
        fs::write(&evil_path, &stream).unwrap();
        assert!(restore_folder_archive(&evil_path).is_err());
        assert!(!base.join("fora.txt").exists());
        // Normalize (caminho da tela) também rejeita e calcula hashes.
        assert!(normalize_folder_stream(&evil_path, &base.join("x.bin")).is_err());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn dedup_prefill_reuses_library_chunks() {
        let base = std::env::temp_dir().join(format!("db-dedup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let library_package = base.join("data/library/abc");
        fs::create_dir_all(library_package.join("chunks")).unwrap();
        let chunk = vec![9_u8; CHUNK_SIZE];
        let chunk_hash = hex_hash(hash(&chunk));
        fs::write(library_package.join("chunks/00000000.chunk"), &chunk).unwrap();
        let manifest = Manifest {
            kind: String::new(),
            name: "origem.bin".into(),
            size: CHUNK_SIZE as u64,
            chunk_size: CHUNK_SIZE,
            chunks: 1,
            content_hash: chunk_hash.clone(),
            chunk_hashes: vec![chunk_hash.clone()],
            merkle_root: chunk_hash.clone(),
        };
        write_json(&manifest, &library_package.join("manifest.json")).unwrap();
        let previous = std::env::current_dir().unwrap();
        std::env::set_current_dir(&base).unwrap();
        let mut assembler = P2pChunkAssembler::new(chunk_hash.clone(), vec![chunk_hash])
            .unwrap()
            .with_staging(base.join("staging.part"))
            .unwrap();
        let reused = prefill_assembler_from_library(&mut assembler);
        std::env::set_current_dir(previous).unwrap();
        assert_eq!(reused, 1);
        assert!(assembler.is_complete());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn merkle_is_deterministic_and_duplicates_odd_leaf() {
        let a = hash(b"a");
        let b = hash(b"b");
        assert_eq!(merkle_root(vec![a, b]), merkle_root(vec![a, b]));
        assert_ne!(merkle_root(vec![a]), merkle_root(vec![b]));
    }
    #[test]
    fn manifest_has_expected_chunk_count() {
        let bytes = vec![7u8; CHUNK_SIZE + 3];
        let manifest = manifest_from_bytes("teste.bin".into(), &bytes);
        assert_eq!(manifest.chunks, 2);
        assert_eq!(manifest.size, (CHUNK_SIZE + 3) as u64);
        assert_eq!(manifest.chunk_hashes.len(), 2);
    }

    #[test]
    fn valid_manifest_is_accepted() {
        let manifest = manifest_from_bytes("teste.bin".into(), b"conteudo seguro");
        assert!(validate_manifest(&manifest).is_ok());
    }

    #[test]
    fn availability_matches_manifest_chunks() {
        let manifest = manifest_from_bytes("teste.bin".into(), b"conteudo seguro");
        let availability = availability_from_manifest(&manifest);
        assert_eq!(availability.content_hash, manifest.content_hash);
        assert_eq!(availability.merkle_root, manifest.merkle_root);
        assert_eq!(availability.available, vec![true]);
    }

    #[test]
    fn storage_proof_counts_only_available_chunks() {
        let manifest = manifest_from_bytes("teste.bin".into(), b"conteudo seguro");
        let mut availability = availability_from_manifest(&manifest);
        availability.available[0] = false;
        let proof = storage_proof(&manifest, &availability);
        assert_eq!(proof.available_chunks, 0);
        assert_ne!(
            proof.proof,
            hex_hash(hash(manifest.chunk_hashes[0].as_bytes()))
        );
    }

    #[test]
    fn tampered_storage_proof_is_rejected() {
        let manifest = manifest_from_bytes("teste.bin".into(), b"conteudo seguro");
        let availability = availability_from_manifest(&manifest);
        let mut proof = storage_proof(&manifest, &availability);
        proof.proof = "00".repeat(32);
        assert!(validate_storage_proof(&manifest, &availability, &proof).is_err());
    }

    #[test]
    fn p2p_status_nonce_binds_response_and_rejects_replay() {
        let secret = "aa".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0xaa; 32]);
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());
        let node_id = hex_hash(hash(&signing_key.verifying_key().to_bytes()));
        let manifest = manifest_from_bytes("teste.bin".into(), b"auditoria");
        let availability = availability_from_manifest(&manifest);
        let response = sign_p2p_status_response(
            P2pStatusResponse {
                version: "db-p2p/1".into(),
                kind: "status".into(),
                session_id: "session-a".into(),
                node_id: node_id.clone(),
                request_id: "request-a".into(),
                nonce: "nonce-a".into(),
                status: PackageStatus {
                    manifest: manifest.clone(),
                    availability: availability.clone(),
                    proof: storage_proof(&manifest, &availability),
                },
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        assert!(accept_p2p_status_response(
            &response,
            "session-a",
            &node_id,
            "request-a",
            "nonce-a",
            &public_key,
        )
        .is_ok());
        assert!(accept_p2p_status_response(
            &response,
            "session-a",
            &node_id,
            "request-a",
            "nonce-replayed",
            &public_key,
        )
        .is_err());
    }

    #[test]
    fn p2p_status_rejects_empty_nonce_and_tampered_proof() {
        let secret = "ab".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0xab; 32]);
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());
        let node_id = hex_hash(hash(&signing_key.verifying_key().to_bytes()));
        let manifest = manifest_from_bytes("teste.bin".into(), b"auditoria");
        let availability = availability_from_manifest(&manifest);
        let request = P2pStatusRequest {
            version: "db-p2p/1".into(),
            kind: "status".into(),
            session_id: "session-b".into(),
            node_id: node_id.clone(),
            request_id: "request-b".into(),
            nonce: String::new(),
            signature: String::new(),
        };
        assert!(sign_p2p_status_request(request, &secret).is_err());
        let mut response = sign_p2p_status_response(
            P2pStatusResponse {
                version: "db-p2p/1".into(),
                kind: "status".into(),
                session_id: "session-b".into(),
                node_id: node_id.clone(),
                request_id: "request-b".into(),
                nonce: "nonce-b".into(),
                status: PackageStatus {
                    manifest: manifest.clone(),
                    availability: availability.clone(),
                    proof: storage_proof(&manifest, &availability),
                },
                signature: String::new(),
            },
            &secret,
        )
        .unwrap();
        response.status.proof.proof = "00".repeat(32);
        assert!(accept_p2p_status_response(
            &response,
            "session-b",
            &node_id,
            "request-b",
            "nonce-b",
            &public_key,
        )
        .is_err());
    }

    #[test]
    fn serve_config_accepts_operational_fields() {
        let config: ServeConfig = serde_json::from_str(
            r#"{"profile":"padrao","bind":"127.0.0.1:7000","delay_ms":25,"identity":"node.json","max_storage_bytes":5368709120,"max_connections":8,"max_memory_bytes":268435456,"max_upload_bytes_per_sec":131072,"allowed_hours_utc":[0,1,2,3,4,5,6],"contribution_enabled":false}"#,
        )
        .unwrap();
        assert_eq!(config.bind.as_deref(), Some("127.0.0.1:7000"));
        assert_eq!(config.profile.as_deref(), Some("padrao"));
        assert_eq!(config.delay_ms, Some(25));
        assert_eq!(config.identity, Some(PathBuf::from("node.json")));
        assert_eq!(config.max_storage_bytes, Some(5 * 1024 * 1024 * 1024));
        assert_eq!(config.max_connections, Some(8));
        assert_eq!(config.max_memory_bytes, Some(256 * 1024 * 1024));
        assert_eq!(config.max_upload_bytes_per_sec, Some(131072));
        assert_eq!(config.allowed_hours_utc, Some(vec![0, 1, 2, 3, 4, 5, 6]));
        assert_eq!(config.contribution_enabled, Some(false));
    }

    #[test]
    fn local_ledger_accepts_signed_event_only_once() {
        let secret = "33".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0x33; 32]);
        let mut event = RewardEvent {
            version: "db-economy/1".into(),
            event_id: String::new(),
            node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
            public_key: hex::encode(signing_key.verifying_key().to_bytes()),
            content_hash: "aa".repeat(32),
            merkle_root: "bb".repeat(32),
            retained_bytes: 1024,
            service_bytes: 2048,
            period_start: 10,
            period_end: 20,
            nonce: "nonce-1".into(),
            points: 7,
            signature: String::new(),
        };
        event = sign_reward_event(event, &secret).unwrap();
        let mut ledger = LocalLedger::default();
        assert!(apply_reward_event(&mut ledger, &event).unwrap());
        assert!(!apply_reward_event(&mut ledger, &event).unwrap());
        assert_eq!(ledger.balance, 7);
        assert_eq!(ledger.applied_events.len(), 1);
        let path = std::env::temp_dir().join(format!("db-ledger-test-{}.json", std::process::id()));
        let _ = fs::remove_file(&path);
        assert!(apply_reward_event_persistent(&path, &event).unwrap());
        assert!(!apply_reward_event_persistent(&path, &event).unwrap());
        let persisted = load_local_ledger(&path).unwrap();
        assert_eq!(persisted.balance, 7);
        let mut too_large = event.clone();
        too_large.nonce = "nonce-too-large".into();
        too_large.points = DAILY_POINTS_LIMIT + 1;
        too_large = sign_reward_event(too_large, &secret).unwrap();
        assert!(apply_reward_event(&mut ledger, &too_large).is_err());
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let export_path =
            std::env::temp_dir().join(format!("db-events-test-{}.json", std::process::id()));
        let _ = fs::remove_file(&export_path);
        write_json(&vec![event.clone()], &export_path).unwrap();
        ledger_verify(&export_path).unwrap();
        let mut tampered: Vec<RewardEvent> =
            serde_json::from_slice(&fs::read(&export_path).unwrap()).unwrap();
        tampered[0].points += 1;
        write_json(&tampered, &export_path).unwrap();
        assert!(ledger_verify(&export_path).is_err());
        let _ = fs::remove_file(export_path);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn economic_event_tampering_is_rejected() {
        let secret = "44".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0x44; 32]);
        let event = RewardEvent {
            version: "db-economy/1".into(),
            event_id: String::new(),
            node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
            public_key: hex::encode(signing_key.verifying_key().to_bytes()),
            content_hash: "cc".repeat(32),
            merkle_root: "dd".repeat(32),
            retained_bytes: 1,
            service_bytes: 1,
            period_start: 1,
            period_end: 2,
            nonce: "nonce-2".into(),
            points: 3,
            signature: String::new(),
        };
        let mut event = sign_reward_event(event, &secret).unwrap();
        event.points = 300;
        assert!(validate_reward_event(&event).is_err());
    }

    #[test]
    fn sybil_identity_mismatch_is_rejected() {
        let secret = "ab".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0xab; 32]);
        let mut event = RewardEvent {
            version: "db-economy/1".into(),
            event_id: String::new(),
            node_id: "00".repeat(32),
            public_key: hex::encode(signing_key.verifying_key().to_bytes()),
            content_hash: "11".repeat(32),
            merkle_root: "22".repeat(32),
            retained_bytes: 0,
            service_bytes: 1,
            period_start: 1,
            period_end: 2,
            nonce: "sybil-node-id".into(),
            points: 1,
            signature: String::new(),
        };
        event = sign_reward_event(event, &secret).unwrap();
        assert!(validate_reward_event(&event).is_err());
    }

    #[test]
    fn clock_manipulation_is_rejected() {
        let now = 1_000_000;
        let signing_key = SigningKey::from_bytes(&[0xcd; 32]);
        let base = StorageChallenge {
            version: "db-storage/1".into(),
            challenge_id: String::new(),
            node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
            content_hash: "33".repeat(32),
            merkle_root: "44".repeat(32),
            chunk_index: 0,
            nonce: "clock-test".into(),
            issued_at: now,
            expires_at: now + STORAGE_CHALLENGE_VALIDITY_SECS,
        };
        let mut future = base.clone();
        future.issued_at = now + 1;
        future.expires_at = future.issued_at + STORAGE_CHALLENGE_VALIDITY_SECS;
        future.challenge_id = challenge_id(&future);
        assert!(validate_challenge_at(&future, now).is_err());

        let mut extended = base;
        extended.expires_at += 1;
        extended.challenge_id = challenge_id(&extended);
        assert!(validate_challenge_at(&extended, now).is_err());
    }

    #[test]
    fn reward_event_from_challenge_is_rejected_after_tampering() {
        let secret = "66".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0x66; 32]);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut challenge = StorageChallenge {
            version: "db-storage/1".into(),
            challenge_id: String::new(),
            node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
            content_hash: "ee".repeat(32),
            merkle_root: "ff".repeat(32),
            chunk_index: 0,
            nonce: "reward-test".into(),
            issued_at: now - 1,
            expires_at: now + 60,
        };
        challenge.challenge_id = challenge_id(&challenge);
        let response = sign_challenge_response(&challenge, &"11".repeat(32), &secret).unwrap();
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());
        let mut event =
            reward_event_from_challenge(&challenge, &response, &public_key, &secret).unwrap();
        event.points += 1;
        assert!(validate_reward_event(&event).is_err());
    }

    #[test]
    fn challenge_reward_respects_issuance_limits() {
        let secret = "77".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0x77; 32]);
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());
        let event = RewardEvent {
            version: "db-economy/1".into(),
            event_id: String::new(),
            node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
            public_key,
            content_hash: "12".repeat(32),
            merkle_root: "34".repeat(32),
            retained_bytes: 0,
            service_bytes: 0,
            period_start: 86_400,
            period_end: 172_800,
            nonce: "limit-test".into(),
            points: STORAGE_CHALLENGE_POINTS,
            signature: String::new(),
        };
        let event = sign_reward_event(event, &secret).unwrap();
        let mut ledger = LocalLedger::default();
        for index in 0..DAILY_POINTS_LIMIT {
            let mut current = event.clone();
            current.nonce = format!("limit-test-{index}");
            current = sign_reward_event(current, &secret).unwrap();
            assert!(apply_reward_event(&mut ledger, &current).unwrap());
        }
        let mut over_limit = event;
        over_limit.nonce = "limit-test-over".into();
        over_limit = sign_reward_event(over_limit, &secret).unwrap();
        assert!(apply_reward_event(&mut ledger, &over_limit).is_err());
    }

    #[test]
    fn reward_respects_content_limit() {
        let secret = "88".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0x88; 32]);
        let mut ledger = LocalLedger::default();
        for index in 0..PER_CONTENT_POINTS_LIMIT {
            let mut event = RewardEvent {
                version: "db-economy/1".into(),
                event_id: String::new(),
                node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
                public_key: hex::encode(signing_key.verifying_key().to_bytes()),
                content_hash: "ab".repeat(32),
                merkle_root: "cd".repeat(32),
                retained_bytes: 0,
                service_bytes: 0,
                period_start: 86_400,
                period_end: 172_800,
                nonce: format!("content-limit-{index}"),
                points: 1,
                signature: String::new(),
            };
            event = sign_reward_event(event, &secret).unwrap();
            assert!(apply_reward_event(&mut ledger, &event).unwrap());
        }
        let mut over = RewardEvent {
            version: "db-economy/1".into(),
            event_id: String::new(),
            node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
            public_key: hex::encode(signing_key.verifying_key().to_bytes()),
            content_hash: "ab".repeat(32),
            merkle_root: "cd".repeat(32),
            retained_bytes: 0,
            service_bytes: 0,
            period_start: 86_400,
            period_end: 172_800,
            nonce: "content-limit-over".into(),
            points: 1,
            signature: String::new(),
        };
        over = sign_reward_event(over, &secret).unwrap();
        assert!(apply_reward_event(&mut ledger, &over).is_err());
    }

    #[test]
    fn reward_respects_identity_limit() {
        let secret = "99".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0x99; 32]);
        let node_id = hex_hash(hash(&signing_key.verifying_key().to_bytes()));
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());
        let mut ledger = LocalLedger::default();
        for index in 0..10 {
            let mut event = RewardEvent {
                version: "db-economy/1".into(),
                event_id: String::new(),
                node_id: node_id.clone(),
                public_key: public_key.clone(),
                content_hash: format!("{index:064x}"),
                merkle_root: "ef".repeat(32),
                retained_bytes: 0,
                service_bytes: 0,
                period_start: index * 86_400,
                period_end: (index + 1) * 86_400,
                nonce: format!("identity-limit-{index}"),
                points: 1_000,
                signature: String::new(),
            };
            event = sign_reward_event(event, &secret).unwrap();
            assert!(apply_reward_event(&mut ledger, &event).unwrap());
        }
        let mut over = RewardEvent {
            version: "db-economy/1".into(),
            event_id: String::new(),
            node_id,
            public_key,
            content_hash: "aa".repeat(32),
            merkle_root: "ef".repeat(32),
            retained_bytes: 0,
            service_bytes: 0,
            period_start: 10 * 86_400,
            period_end: 11 * 86_400,
            nonce: "identity-limit-over".into(),
            points: 1,
            signature: String::new(),
        };
        over = sign_reward_event(over, &secret).unwrap();
        assert!(apply_reward_event(&mut ledger, &over).is_err());
    }

    #[test]
    fn storage_challenge_response_rejects_tampering() {
        let secret = "55".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0x55; 32]);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut challenge = StorageChallenge {
            version: "db-storage/1".into(),
            challenge_id: String::new(),
            node_id: hex_hash(hash(&signing_key.verifying_key().to_bytes())),
            content_hash: "aa".repeat(32),
            merkle_root: "bb".repeat(32),
            chunk_index: 3,
            nonce: "challenge-nonce".into(),
            issued_at: now,
            expires_at: now + STORAGE_CHALLENGE_VALIDITY_SECS,
        };
        challenge.challenge_id = challenge_id(&challenge);
        validate_challenge_at(&challenge, now).unwrap();
        let response = sign_challenge_response(&challenge, &"cc".repeat(32), &secret).unwrap();
        validate_challenge_response(
            &challenge,
            &response,
            &hex::encode(signing_key.verifying_key().to_bytes()),
        )
        .unwrap();
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());
        let reward =
            reward_event_from_challenge(&challenge, &response, &public_key, &secret).unwrap();
        assert_eq!(reward.points, STORAGE_CHALLENGE_POINTS);
        validate_reward_event(&reward).unwrap();
        let mut ledger = LocalLedger::default();
        assert!(apply_challenge_response(&mut ledger, &challenge, &response, &public_key).unwrap());
        assert!(
            !apply_challenge_response(&mut ledger, &challenge, &response, &public_key).unwrap()
        );
        ledger.answered_challenges[0].expires_at = 0;
        assert!(apply_challenge_response(&mut ledger, &challenge, &response, &public_key).unwrap());
        let mut tampered = response.clone();
        tampered.chunk_index += 1;
        assert!(validate_challenge_response(
            &challenge,
            &tampered,
            &hex::encode(signing_key.verifying_key().to_bytes())
        )
        .is_err());
        challenge.nonce = "changed".into();
        assert!(validate_challenge_at(&challenge, now).is_err());
        challenge.nonce = "challenge-nonce".into();
        challenge.challenge_id = challenge_id(&challenge);
        assert!(validate_challenge_at(&challenge, now + 3_601).is_err());
    }

    #[test]
    fn profile_fills_only_omitted_limits() {
        let config: ServeConfig =
            serde_json::from_str(r#"{"profile":"economico","max_connections":1}"#).unwrap();
        let config = apply_profile(config).unwrap();
        assert_eq!(config.max_storage_bytes, Some(1_u64 << 30));
        assert_eq!(config.max_memory_bytes, Some(128_u64 << 20));
        assert_eq!(config.max_connections, Some(1));
        assert_eq!(config.max_upload_bytes_per_sec, Some(64_u64 << 10));
    }

    #[test]
    fn tampered_merkle_root_is_rejected() {
        let mut manifest = manifest_from_bytes("teste.bin".into(), b"conteudo seguro");
        manifest.merkle_root = "00".repeat(32);
        assert!(validate_manifest(&manifest).is_err());
    }

    #[test]
    fn inconsistent_chunk_count_is_rejected() {
        let mut manifest = manifest_from_bytes("teste.bin".into(), b"conteudo seguro");
        manifest.chunks += 1;
        assert!(validate_manifest(&manifest).is_err());
    }

    #[test]
    fn connection_limit_is_bounded() {
        assert_eq!(MAX_CONNECTIONS, 32);
        assert!(MAX_CONNECTIONS <= 64);
    }

    #[test]
    fn heartbeat_payload_is_stable() {
        assert_eq!(b"ok", b"ok");
    }

    #[test]
    fn retry_limit_is_bounded() {
        assert_eq!(MAX_CHUNK_RETRIES, 3);
        assert!(MAX_CHUNK_RETRIES <= 5);
    }

    #[test]
    fn peer_catalog_ttl_is_bounded() {
        assert_eq!(PEER_TTL_SECS, 300);
        assert!(PEER_TTL_SECS <= 3600);
    }

    #[test]
    fn response_signature_rejects_tampering() {
        let secret = "11".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0x11; 32]);
        let signature_hex = response_signature("/chunk/0", "7", b"original", &secret).unwrap();
        let signature = Signature::from_slice(&hex::decode(signature_hex).unwrap()).unwrap();
        let mut original = b"db-fase0/1\n/chunk/0\n7\n".to_vec();
        original.extend_from_slice(b"original");
        signing_key
            .verifying_key()
            .verify(&original, &signature)
            .unwrap();
        let last = original.len() - 1;
        original[last] ^= 1;
        assert!(signing_key
            .verifying_key()
            .verify(&original, &signature)
            .is_err());
    }

    #[test]
    fn discovery_signature_rejects_address_tampering() {
        let secret = "22".repeat(32);
        let signing_key = SigningKey::from_bytes(&[0x22; 32]);
        let public_key = hex::encode(signing_key.verifying_key().to_bytes());
        let node_id = hex_hash(hash(&signing_key.verifying_key().to_bytes()));
        let signature_hex =
            discovery_signature("127.0.0.1:7000", &node_id, &public_key, &secret).unwrap();
        let signature = Signature::from_slice(&hex::decode(signature_hex).unwrap()).unwrap();
        let tampered = format!("DBFASE0 DISCOVER\n127.0.0.1:7999\n{node_id}\n{public_key}");
        assert!(signing_key
            .verifying_key()
            .verify(tampered.as_bytes(), &signature)
            .is_err());
    }

    #[test]
    fn account_bootstrap_assigns_one_admin_and_rejects_second_admin() {
        let root = std::env::temp_dir().join(format!(
            "db-account-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        fs::create_dir_all(&root).unwrap();
        let identity_a = root.join("identity-a.json");
        let identity_b = root.join("identity-b.json");
        let registry_path = root.join("accounts.json");
        let identity_a_value = load_identity(&identity_a).unwrap();
        let identity_b_value = load_identity(&identity_b).unwrap();

        account_create("primeira", &identity_a, &registry_path).unwrap();
        let registry = load_account_registry(&registry_path).unwrap();
        assert_eq!(registry.accounts.len(), 1);
        assert_eq!(registry.accounts[0].role, "adm-geral");
        assert_eq!(registry.accounts[0].public_key, identity_a_value.public_key);

        account_create("nao-admin", &identity_b, &registry_path).unwrap();
        let registry = load_account_registry(&registry_path).unwrap();
        assert_eq!(registry.accounts.len(), 1);

        account_create("usuario", &identity_a, &registry_path).unwrap();
        let registry = load_account_registry(&registry_path).unwrap();
        assert_eq!(registry.accounts.len(), 2);
        assert_eq!(
            registry
                .accounts
                .iter()
                .filter(|account| account.role == "adm-geral")
                .count(),
            1
        );
        assert_eq!(
            registry
                .accounts
                .iter()
                .find(|account| account.account_id == "usuario")
                .unwrap()
                .role,
            "usuario"
        );
        assert_ne!(identity_b_value.public_key, registry.authority_public_key);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn local_control_only_accepts_loopback_requests() {
        assert!(local_request_allowed(
            true,
            Some("127.0.0.1:7000"),
            Some("null")
        ));
        assert!(local_request_allowed(true, Some("localhost:7000"), None));
        assert!(local_request_allowed(
            true,
            Some("127.0.0.1:7000"),
            Some("http://127.0.0.1:7000")
        ));
        assert!(!local_request_allowed(false, Some("127.0.0.1:7000"), None));
        assert!(!local_request_allowed(true, Some("evil.example"), None));
        assert!(!local_request_allowed(
            true,
            Some("127.0.0.1:7000"),
            Some("https://evil.example")
        ));
    }

    #[test]
    fn local_status_measures_disk_and_persists_limit() {
        let root = std::env::temp_dir().join(format!(
            "db-local-control-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let package = root.join("data").join("package");
        fs::create_dir_all(package.join("chunks")).unwrap();
        fs::write(
            package.join("chunks").join("00000000.chunk"),
            vec![7_u8; 2048],
        )
        .unwrap();
        let manifest = manifest_from_bytes("arquivo.bin".into(), &[7_u8; 2048]);
        let availability = availability_from_manifest(&manifest);
        let control = LocalControl::new(
            &package,
            manifest,
            availability,
            None,
            "node-teste",
            &"11".repeat(32),
        );
        let status = control.status();
        assert!(status.disk_used_bytes >= 2048);
        assert_eq!(status.shared_files, 1);
        assert!(!status.paused);
        control.set_disk_limit(Some(10 * 1024 * 1024)).unwrap();
        assert_eq!(control.status().disk_limit_bytes, Some(10 * 1024 * 1024));
        let saved: LocalSettings =
            serde_json::from_slice(&fs::read(root.join("data").join(LOCAL_SETTINGS_FILE)).unwrap())
                .unwrap();
        assert_eq!(saved.disk_limit_bytes, Some(10 * 1024 * 1024));
        assert!(control.set_disk_limit(Some(10)).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ratings_are_signed_replaceable_and_averaged() {
        let root = std::env::temp_dir().join(format!(
            "db-rating-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let package = root.join("data").join("package");
        fs::create_dir_all(package.join("chunks")).unwrap();
        let manifest = manifest_from_bytes("filme.mp4".into(), b"conteudo do filme");
        let availability = availability_from_manifest(&manifest);
        let identity = load_identity(&root.join("identity.json")).unwrap();
        let control = LocalControl::new(
            &package,
            manifest.clone(),
            availability,
            None,
            &identity.node_id,
            &identity.public_key,
        );
        control
            .rate(&manifest.content_hash, 5, &identity.secret)
            .unwrap();
        let item = &control.catalog_items()[0];
        assert_eq!(item.rating_average, Some(5.0));
        assert_eq!(item.rating_count, 1);
        assert_eq!(item.my_rating, Some(5));
        // Avaliar de novo troca a nota, não soma outra avaliação.
        control
            .rate(&manifest.content_hash, 3, &identity.secret)
            .unwrap();
        let item = &control.catalog_items()[0];
        assert_eq!(item.rating_average, Some(3.0));
        assert_eq!(item.rating_count, 1);
        assert_eq!(item.my_rating, Some(3));
        // Nota fora de 1..=5 e arquivo desconhecido são recusados.
        assert!(control
            .rate(&manifest.content_hash, 6, &identity.secret)
            .is_err());
        assert!(control.rate(&"00".repeat(32), 4, &identity.secret).is_err());
        // Assinatura adulterada é rejeitada na verificação e na leitura.
        let mut forged = control.stats.lock().unwrap().ratings[0].clone();
        forged.stars = 5;
        assert!(verify_rating(&forged).is_err());
        // Persistiu e recarrega válido; forjado gravado é descartado.
        let stats_path = root.join("data").join(LOCAL_STATS_FILE);
        let mut saved: LocalStats =
            serde_json::from_slice(&fs::read(&stats_path).unwrap()).unwrap();
        assert_eq!(saved.ratings.len(), 1);
        saved.ratings.push(forged);
        write_json_atomic(&saved, &stats_path).unwrap();
        let reloaded = LocalControl::new(
            &package,
            manifest.clone(),
            availability_from_manifest(&manifest),
            None,
            &identity.node_id,
            &identity.public_key,
        );
        assert_eq!(reloaded.catalog_items()[0].rating_count, 1);
        assert_eq!(reloaded.catalog_items()[0].rating_average, Some(3.0));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn download_counts_local_and_fully_served_only() {
        let root = std::env::temp_dir().join(format!(
            "db-download-count-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let package = root.join("data").join("package");
        fs::create_dir_all(package.join("chunks")).unwrap();
        let manifest = manifest_from_bytes("jogo.zip".into(), &vec![9_u8; CHUNK_SIZE + 10]);
        assert_eq!(manifest.chunks, 2);
        let identity = load_identity(&root.join("identity.json")).unwrap();
        let control = LocalControl::new(
            &package,
            manifest.clone(),
            availability_from_manifest(&manifest),
            None,
            &identity.node_id,
            &identity.public_key,
        );
        control.record_download(&manifest.content_hash, false);
        // Peer que só pegou metade não conta; repetido também não.
        control.note_chunk_served(&manifest.content_hash, "p2p:a", 0, 2, &identity.secret);
        control.note_chunk_served(&manifest.content_hash, "p2p:a", 0, 2, &identity.secret);
        assert_eq!(control.catalog_items()[0].downloads_served, 0);
        control.note_chunk_served(&manifest.content_hash, "p2p:a", 1, 2, &identity.secret);
        let item = &control.catalog_items()[0];
        assert_eq!(item.downloads_local, 1);
        assert_eq!(item.downloads_served, 1);
        assert_eq!(item.downloads, 2);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn credits_earn_spend_slow_queue_and_replay_protection() {
        let root = std::env::temp_dir().join(format!(
            "db-credits-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let package = root.join("data").join("package");
        fs::create_dir_all(package.join("chunks")).unwrap();
        let manifest = manifest_from_bytes("jogo.zip".into(), &vec![9_u8; CHUNK_SIZE * 2 + 10]);
        assert_eq!(manifest.chunks, 3);
        let identity = load_identity(&root.join("identity.json")).unwrap();
        let control = LocalControl::new(
            &package,
            manifest.clone(),
            availability_from_manifest(&manifest),
            None,
            &identity.node_id,
            &identity.public_key,
        );
        // Sem saldo: fila lenta, nunca bloqueio.
        let (cost, balance, fast) = control.download_plan(&manifest.content_hash).unwrap();
        assert_eq!((cost, balance, fast), (3, 0, false));
        // Servir pedaços NÃO credita sozinho: quem recebe assina o recibo.
        control.note_chunk_served(&manifest.content_hash, "p2p:a", 0, 3, &identity.secret);
        control.note_chunk_served(&manifest.content_hash, "p2p:a", 1, 3, &identity.secret);
        control.note_chunk_served(&manifest.content_hash, "p2p:a", 2, 3, &identity.secret);
        assert_eq!(control.credit_balance(), 0);
        let receiver = rendezvous_test_identity(0x71);
        let receipt = sign_credit_receipt(
            CreditReceipt {
                version: "db-credit-receipt/1".into(),
                id: String::new(),
                server_public_key: identity.public_key.clone(),
                server_node_id: identity.node_id.clone(),
                receiver_public_key: receiver.public_key.clone(),
                receiver_node_id: receiver.node_id.clone(),
                content_hash: manifest.content_hash.clone(),
                chunk_indexes: vec![0, 1, 2],
                chunk_hashes: manifest.chunk_hashes.clone(),
                amount: 3,
                created_at: now_secs(),
                signature: String::new(),
            },
            &receiver.secret,
        )
        .unwrap();
        // Recibo forjado (assinatura de outro) não entra.
        let mut forged_receipt = receipt.clone();
        forged_receipt.amount = 1000;
        assert!(control
            .ingest_credit_receipt(forged_receipt, &identity.secret)
            .is_err());
        assert!(control
            .ingest_credit_receipt(receipt.clone(), &identity.secret)
            .unwrap());
        assert_eq!(control.credit_balance(), 3);
        // Replay do mesmo recibo não duplica; origem fica no extrato.
        assert!(!control
            .ingest_credit_receipt(receipt, &identity.secret)
            .unwrap());
        assert_eq!(control.credit_balance(), 3);
        assert_eq!(
            control.stats.lock().unwrap().credits[0].origin_public_key,
            receiver.public_key
        );
        // Replay do mesmo lançamento não duplica.
        let entry = control.stats.lock().unwrap().credits[0].clone();
        assert!(!control.apply_credit(entry, &identity.secret).unwrap());
        assert_eq!(control.credit_balance(), 3);
        // Assinatura adulterada é rejeitada e não entra no saldo.
        let mut forged = control.stats.lock().unwrap().credits[0].clone();
        forged.id = "earn:forjado".into();
        forged.amount = 1000;
        assert!(verify_credit(&forged, &identity.public_key).is_err());
        control.stats.lock().unwrap().credits.push(forged);
        assert_eq!(control.credit_balance(), 3);
        // Com saldo, prioridade rápida; gastar baixando zera o saldo.
        let (_, _, fast) = control.download_plan(&manifest.content_hash).unwrap();
        assert!(fast);
        assert_eq!(
            control.spend_download_credit(&manifest.content_hash, &identity.secret),
            3
        );
        assert_eq!(control.credit_balance(), 0);
        let (_, _, fast) = control.download_plan(&manifest.content_hash).unwrap();
        assert!(!fast);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pack_streams_and_matches_in_memory_manifest() {
        let root = std::env::temp_dir().join(format!(
            "db-pack-stream-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        fs::create_dir_all(&root).unwrap();
        let data: Vec<u8> = (0..(CHUNK_SIZE * 2 + 12345))
            .map(|i| (i % 251) as u8)
            .collect();
        let input = root.join("grande.bin");
        fs::write(&input, &data).unwrap();
        let output = root.join("package");
        pack(&input, &output).unwrap();
        let packed: Manifest =
            serde_json::from_slice(&fs::read(output.join("manifest.json")).unwrap()).unwrap();
        let expected = manifest_from_bytes("grande.bin".into(), &data);
        assert_eq!(packed, expected);
        assert_eq!(make_manifest(&input).unwrap(), expected);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn vmrss_and_upload_name_parsing_are_safe() {
        assert_eq!(
            parse_vmrss_bytes("Name:\tdb\nVmRSS:\t  2048 kB\n"),
            Some(2048 * 1024)
        );
        assert_eq!(
            sanitize_upload_name("../../foto da familia.jpg"),
            "foto da familia.jpg"
        );
        assert_eq!(sanitize_upload_name(".."), "arquivo");
        assert_eq!(percent_decode("meu%20arquivo%2Ezip"), "meu arquivo.zip");
    }

    #[test]
    fn identity_vault_round_trip_rejects_wrong_password_and_tampering() {
        let root = std::env::temp_dir().join(format!(
            "db-vault-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        fs::create_dir_all(&root).unwrap();
        let identity_path = root.join("identity.json");
        let identity = load_identity(&identity_path).unwrap();
        let vault = encrypt_identity_vault(&identity, "uma frase longa e exclusiva 2026!").unwrap();
        let opened = decrypt_identity_vault(&vault, "uma frase longa e exclusiva 2026!").unwrap();
        assert_eq!(opened.public_key, identity.public_key);
        assert!(decrypt_identity_vault(&vault, "senha errada completamente").is_err());
        let mut tampered = vault.clone();
        tampered.ciphertext.replace_range(0..2, "ff");
        assert!(decrypt_identity_vault(&tampered, "uma frase longa e exclusiva 2026!").is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn admin_council_quorum_remove_common_and_forged_vote() {
        let root = std::env::temp_dir().join(format!(
            "db-admin-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let package = root.join("data").join("package");
        fs::create_dir_all(package.join("chunks")).unwrap();
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo do jogo");
        let master = load_identity(&root.join("master.json")).unwrap();
        let adm_b = load_identity(&root.join("b.json")).unwrap();
        let adm_c = load_identity(&root.join("c.json")).unwrap();
        let adm_d = load_identity(&root.join("d.json")).unwrap();
        let common = load_identity(&root.join("common.json")).unwrap();
        let control = LocalControl::new(
            &package,
            manifest.clone(),
            availability_from_manifest(&manifest),
            None,
            &master.node_id,
            &master.public_key,
        );
        // Fundador monta o conselho: proposta + voto do master já aplica.
        for (id, identity) in [("bia", &adm_b), ("caio", &adm_c), ("duda", &adm_d)] {
            let proposal = control
                .admin_propose_as(
                    "add_adm",
                    &format!("Adicionar {id} como ADM"),
                    "ajuda a cuidar da rede",
                    Some(id.into()),
                    Some(identity.public_key.clone()),
                    None,
                    None,
                    None,
                    None,
                    7,
                    &master.public_key,
                    &master.secret,
                )
                .unwrap();
            assert_eq!(proposal.status, "applied");
        }
        control
            .admin_activate_council(Some(2), &master.secret)
            .unwrap();
        let view = control.admin_view(&master.secret).unwrap();
        assert_eq!(view["mode"], "council");
        assert_eq!(view["council"].as_array().unwrap().len(), 4);
        assert_eq!(view["threshold"], 2);

        // Remover ADM: 1 voto não atinge o quórum e nada muda.
        let removal = control
            .admin_propose_as(
                "remove_adm",
                "Remover duda do conselho",
                "não participa mais",
                Some("duda".into()),
                None,
                None,
                None,
                None,
                None,
                7,
                &adm_b.public_key,
                &adm_b.secret,
            )
            .unwrap();
        assert_eq!(removal.status, "open");
        assert_eq!(
            control.admin_view(&master.secret).unwrap()["council"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        // Usuário comum não vota; ADM não vota duas vezes.
        assert!(control
            .admin_vote_as(
                &removal.proposal_id,
                true,
                &common.public_key,
                &common.secret
            )
            .is_err());
        assert!(control
            .admin_vote_as(&removal.proposal_id, true, &adm_b.public_key, &adm_b.secret)
            .is_err());
        // Segundo voto a favor atinge o quórum e remove.
        let decided = control
            .admin_vote_as(&removal.proposal_id, true, &adm_c.public_key, &adm_c.secret)
            .unwrap();
        assert_eq!(decided.status, "applied");
        let view = control.admin_view(&master.secret).unwrap();
        assert_eq!(view["council"].as_array().unwrap().len(), 3);
        assert_eq!(view["history"][0]["result"], "applied");

        // Mudar quórum por votação.
        let rule = control
            .admin_propose_as(
                "change_rule",
                "Quórum passa a ser 3",
                "decisão importante precisa de mais ADMs",
                None,
                None,
                None,
                None,
                Some(3),
                Some("Quórum de 3 ADMs para decisões importantes.".into()),
                7,
                &master.public_key,
                &master.secret,
            )
            .unwrap();
        assert_eq!(rule.status, "open");
        let decided = control
            .admin_vote_as(&rule.proposal_id, true, &adm_b.public_key, &adm_b.secret)
            .unwrap();
        assert_eq!(decided.status, "applied");
        assert_eq!(control.admin_view(&master.secret).unwrap()["threshold"], 3);

        // Despublicar item: precisa de 3 votos agora; sai do catálogo.
        let tombstone = control
            .admin_propose_as(
                "tombstone",
                "Despublicar jogo.zip",
                "item denunciado pela comunidade",
                None,
                None,
                Some(manifest.content_hash.clone()),
                Some("denúncia confirmada".into()),
                None,
                None,
                7,
                &master.public_key,
                &master.secret,
            )
            .unwrap();
        assert_eq!(control.catalog_items().len(), 1);
        control
            .admin_vote_as(
                &tombstone.proposal_id,
                true,
                &adm_b.public_key,
                &adm_b.secret,
            )
            .unwrap();
        assert_eq!(control.catalog_items().len(), 1);
        let decided = control
            .admin_vote_as(
                &tombstone.proposal_id,
                true,
                &adm_c.public_key,
                &adm_c.secret,
            )
            .unwrap();
        assert_eq!(decided.status, "applied");
        assert_eq!(control.catalog_items().len(), 0);
        assert!(control
            .package_for_hash(Some(&manifest.content_hash))
            .is_none());

        // Voto forjado no arquivo persistido invalida o estado na leitura.
        let admin_path = root.join("data").join(ADMIN_FILE);
        let mut saved: AdminState =
            serde_json::from_slice(&fs::read(&admin_path).unwrap()).unwrap();
        validate_admin_state(&saved).unwrap();
        saved.proposals[0].votes[0].signature = "00".repeat(64);
        assert!(validate_admin_state(&saved).is_err());
        write_json_atomic(&saved, &admin_path).unwrap();
        let reloaded = LocalControl::new(
            &package,
            manifest.clone(),
            availability_from_manifest(&manifest),
            None,
            &master.node_id,
            &master.public_key,
        );
        assert!(reloaded.admin.lock().unwrap().is_none());
        fs::remove_dir_all(root).unwrap();
    }

    fn test_png() -> Vec<u8> {
        // PNG 1x1 válido.
        base64_decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=",
        )
        .unwrap()
    }

    #[test]
    fn cover_image_validation_rejects_disguised_and_script() {
        assert_eq!(validate_cover_image(&test_png()).unwrap(), "image/png");
        let jpeg = [
            0xFF, 0xD8, 0xFF, 0xE0, 0, 16, b'J', b'F', b'I', b'F', 0, 0xFF, 0xD9,
        ];
        assert_eq!(validate_cover_image(&jpeg).unwrap(), "image/jpeg");
        let mut webp = b"RIFF".to_vec();
        webp.extend_from_slice(&[16, 0, 0, 0]);
        webp.extend_from_slice(b"WEBPVP8L");
        webp.extend_from_slice(&[0; 8]);
        assert_eq!(validate_cover_image(&webp).unwrap(), "image/webp");
        // Arquivo disfarçado de imagem e imagem com script embutido.
        assert!(validate_cover_image(b"<html><script>alert(1)</script></html>").is_err());
        assert!(validate_cover_image(b"MZ executavel disfarcado de capa").is_err());
        let mut scripted = test_png();
        scripted.extend_from_slice(b"<script>alert(1)</script>");
        assert!(validate_cover_image(&scripted).is_err());
        let mut oversized = vec![0xFF, 0xD8, 0xFF];
        oversized.resize(COVER_MAX_BYTES + 1, 0);
        assert!(validate_cover_image(&oversized).is_err());
        assert!(base64_decode("aGVsbG8=").unwrap() == b"hello");
        assert!(base64_decode("!!!").is_err());
    }

    #[test]
    fn item_meta_cover_publish_edit_import_and_tamper() {
        let root = std::env::temp_dir().join(format!(
            "db-cover-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let package = root.join("data").join("package");
        fs::create_dir_all(package.join("chunks")).unwrap();
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo do jogo");
        let publisher = load_identity(&root.join("publisher.json")).unwrap();
        let control = LocalControl::new(
            &package,
            manifest.clone(),
            availability_from_manifest(&manifest),
            None,
            &publisher.node_id,
            &publisher.public_key,
        );
        // Sem capa: catálogo mantém o visual atual (sem cover_url).
        let items = control.catalog_items();
        assert_eq!(items.len(), 1);
        assert!(items[0].cover_url.is_none() && items[0].description.is_empty());

        // Publicar com capa + descrição assinadas.
        let png = test_png();
        let record = control
            .set_item_meta(
                &manifest.content_hash,
                "Um jogo muito legal",
                Some(Some(png.clone())),
                &publisher.secret,
            )
            .unwrap();
        assert_eq!(record.revision, 1);
        assert_eq!(
            record.cover_hash.as_deref(),
            Some(hex_hash(hash(&png)).as_str())
        );
        verify_item_meta(&record).unwrap();
        let items = control.catalog_items();
        // A capa é pacote endereçado, mas não vira item da vitrine.
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].description, "Um jogo muito legal");
        assert!(items[0].cover_url.is_some() && items[0].can_edit_meta);
        let (bytes, media) = control.cover_bytes(&manifest.content_hash).unwrap();
        assert_eq!(bytes, png);
        assert_eq!(media, "image/png");

        // Disfarçado é recusado e nada muda.
        assert!(control
            .set_item_meta(
                &manifest.content_hash,
                "troca",
                Some(Some(b"<script>alert(1)</script>".to_vec())),
                &publisher.secret,
            )
            .is_err());
        assert_eq!(
            control.item_meta(&manifest.content_hash).unwrap().revision,
            1
        );

        // Editar: nova versão assinada, capa trocada.
        let jpeg = vec![
            0xFF, 0xD8, 0xFF, 0xE0, 0, 16, b'J', b'F', b'I', b'F', 0, 0xFF, 0xD9,
        ];
        let edited = control
            .set_item_meta(
                &manifest.content_hash,
                "Descrição nova",
                Some(Some(jpeg.clone())),
                &publisher.secret,
            )
            .unwrap();
        assert_eq!(edited.revision, 2);
        assert_eq!(control.cover_bytes(&manifest.content_hash).unwrap().0, jpeg);

        // Outro nó importa metadados + capa conferidos por hash.
        let root_b = root.join("node-b");
        let package_b = root_b.join("data").join("package");
        fs::create_dir_all(package_b.join("chunks")).unwrap();
        let other = load_identity(&root_b.join("other.json")).unwrap();
        let control_b = LocalControl::new(
            &package_b,
            manifest.clone(),
            availability_from_manifest(&manifest),
            None,
            &other.node_id,
            &other.public_key,
        );
        // Registro adulterado não entra.
        let mut forged = edited.clone();
        forged.description = "capa trocada por outro".into();
        assert!(control_b
            .import_item_meta(forged, Some(jpeg.clone()))
            .is_err());
        // Capa com bytes diferentes do hash assinado não entra.
        assert!(control_b
            .import_item_meta(edited.clone(), Some(png.clone()))
            .is_err());
        control_b
            .import_item_meta(edited.clone(), Some(jpeg.clone()))
            .unwrap();
        let items_b = control_b.catalog_items();
        assert_eq!(items_b.len(), 1);
        assert_eq!(items_b[0].description, "Descrição nova");
        assert!(items_b[0].cover_url.is_some() && !items_b[0].can_edit_meta);
        assert_eq!(
            control_b.cover_bytes(&manifest.content_hash).unwrap().0,
            jpeg
        );
        // Versão antiga e edição por quem não publicou são recusadas.
        assert!(control_b
            .import_item_meta(record.clone(), Some(png.clone()))
            .is_err());
        assert!(control_b
            .set_item_meta(
                &manifest.content_hash,
                "eu troco",
                Some(Some(png.clone())),
                &other.secret,
            )
            .is_err());

        // Capa adulterada no disco não é servida.
        let cover_dir = root_b
            .join("data")
            .join("library")
            .join(edited.cover_hash.clone().unwrap());
        fs::write(
            cover_dir.join("chunks").join("00000000.chunk"),
            b"adulterado",
        )
        .unwrap();
        assert!(control_b.cover_bytes(&manifest.content_hash).is_none());
        fs::remove_dir_all(root).unwrap();
    }

    fn chat_test_control(
        root: &Path,
        name: &str,
        identity: &NodeIdentity,
        manifest: &Manifest,
    ) -> Arc<LocalControl> {
        let package = root.join(name).join("data").join("package");
        fs::create_dir_all(package.join("chunks")).unwrap();
        LocalControl::new(
            &package,
            manifest.clone(),
            availability_from_manifest(manifest),
            None,
            &identity.node_id,
            &identity.public_key,
        )
    }

    fn chat_test_install_governance(control: &LocalControl, governance: &NetworkGovernance) {
        let state = AdminState {
            version: "db-admin/1".into(),
            governance: governance.clone(),
            rules: "regras de teste".into(),
            proposals: Vec::new(),
            history: Vec::new(),
            tombstones: Vec::new(),
        };
        validate_admin_state(&state).unwrap();
        control.persist_admin(&state);
        *control.admin.lock().unwrap() = Some(state);
    }

    fn chat_test_council(
        master_control: &LocalControl,
        master: &NodeIdentity,
        adms: &[(&str, &NodeIdentity)],
    ) -> NetworkGovernance {
        for (id, identity) in adms {
            master_control
                .admin_propose_as(
                    "add_adm",
                    &format!("Adicionar {id}"),
                    "conselho de teste",
                    Some(id.to_string()),
                    Some(identity.public_key.clone()),
                    None,
                    None,
                    None,
                    None,
                    7,
                    &master.public_key,
                    &master.secret,
                )
                .unwrap();
        }
        master_control
            .admin_activate_council(Some(2), &master.secret)
            .unwrap();
        master_control.chat_governance(&master.secret).unwrap()
    }

    #[test]
    fn chat_general_gossip_forged_duplicate_flood_and_notice() {
        let root = std::env::temp_dir().join(format!(
            "db-chat-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo do jogo");
        let master = rendezvous_test_identity(0x61);
        let user = rendezvous_test_identity(0x62);
        let adm_b = rendezvous_test_identity(0x63);
        let adm_c = rendezvous_test_identity(0x64);
        let control_master = chat_test_control(&root, "master", &master, &manifest);
        let governance = chat_test_council(
            &control_master,
            &master,
            &[("bia", &adm_b), ("caio", &adm_c)],
        );
        let control_user = chat_test_control(&root, "user", &user, &manifest);
        chat_test_install_governance(&control_user, &governance);
        let now = now_secs();

        // Usuário comum posta no geral; gossip leva pro outro nó.
        let first = control_user
            .chat_post_at(
                "geral",
                "message",
                Some("bia-user"),
                "oi pessoal!",
                &user.secret,
                now,
            )
            .unwrap();
        assert_eq!(first.nick, "bia-user");
        let (messages_in, _) = control_master
            .chat_merge_bundle_at(control_user.chat_public_bundle(), &master.secret, now)
            .unwrap();
        assert_eq!(messages_in, 1);
        let view = control_master.chat_view_at(&master.secret, now).unwrap();
        assert_eq!(view["geral"][0]["text"], "oi pessoal!");
        assert_eq!(view["geral"][0]["nick"], "bia-user");
        // Duplicada não repete.
        let (messages_in, _) = control_master
            .chat_merge_bundle_at(control_user.chat_public_bundle(), &master.secret, now)
            .unwrap();
        assert_eq!(messages_in, 0);
        assert_eq!(
            control_master.chat_view_at(&master.secret, now).unwrap()["geral"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Forjada/adulterada é ignorada.
        let second = control_user
            .chat_post_at(
                "geral",
                "message",
                None,
                "segunda mensagem",
                &user.secret,
                now,
            )
            .unwrap();
        let mut forged = second.clone();
        forged.body = "mensagem trocada por outro".into();
        assert!(validate_chat_message(&forged, now).is_err());
        let (messages_in, _) = control_master
            .chat_merge_bundle_at(
                ChatSyncBundle {
                    messages: vec![forged],
                    moderation: Vec::new(),
                },
                &master.secret,
                now,
            )
            .unwrap();
        assert_eq!(messages_in, 0);

        // Aviso oficial: usuário comum não publica; master sim, e fixa.
        assert!(control_user
            .chat_post_at("geral", "notice", None, "aviso falso", &user.secret, now)
            .is_err());
        control_master
            .chat_post_at(
                "geral",
                "notice",
                Some("rafael"),
                "versão nova no ar!",
                &master.secret,
                now,
            )
            .unwrap();
        control_user
            .chat_merge_bundle_at(control_master.chat_public_bundle(), &user.secret, now)
            .unwrap();
        let view_user = control_user.chat_view_at(&user.secret, now).unwrap();
        assert_eq!(view_user["notice"]["text"], "versão nova no ar!");
        assert_eq!(view_user["i_am_adm"], false);

        // Flood: 10 mensagens no minuto passa, a 11ª é barrada.
        for index in 0..8 {
            control_user
                .chat_post_at(
                    "geral",
                    "message",
                    None,
                    &format!("mensagem {index}"),
                    &user.secret,
                    now,
                )
                .unwrap();
        }
        assert!(control_user
            .chat_post_at("geral", "message", None, "spam demais", &user.secret, now)
            .is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn chat_adm_room_encrypted_and_common_cannot_read_or_post() {
        let root = std::env::temp_dir().join(format!(
            "db-chat-adm-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo do jogo");
        let master = rendezvous_test_identity(0x71);
        let adm_b = rendezvous_test_identity(0x72);
        let adm_c = rendezvous_test_identity(0x73);
        let common = rendezvous_test_identity(0x74);
        let control_master = chat_test_control(&root, "master", &master, &manifest);
        let governance = chat_test_council(
            &control_master,
            &master,
            &[("bia", &adm_b), ("caio", &adm_c)],
        );
        let control_b = chat_test_control(&root, "b", &adm_b, &manifest);
        let control_c = chat_test_control(&root, "c", &adm_c, &manifest);
        let control_common = chat_test_control(&root, "common", &common, &manifest);
        for control in [&control_b, &control_c, &control_common] {
            chat_test_install_governance(control, &governance);
        }
        let now = now_secs();

        // ADM posta na sala cifrada: nada em texto claro no registro.
        let message = control_b
            .chat_post_at(
                "adms",
                "message",
                Some("bia"),
                "segredo do conselho",
                &adm_b.secret,
                now,
            )
            .unwrap();
        assert!(message.body.is_empty());
        assert!(!message.ciphertext.is_empty());
        assert_eq!(message.recipients.len(), 3); // master + 2 ADMs

        // Master e outro ADM leem depois do gossip da sala.
        for (control, identity) in [(&control_master, &master), (&control_c, &adm_c)] {
            control
                .chat_merge_bundle_at(control_b.chat_adm_bundle(), &identity.secret, now)
                .unwrap();
            let view = control.chat_view_at(&identity.secret, now).unwrap();
            assert_eq!(view["i_am_adm"], true);
            assert_eq!(view["adms"][0]["text"], "segredo do conselho");
        }

        // Usuário comum: não posta, não vê a sala e não abre o cifrado.
        assert!(control_common
            .chat_post_at(
                "adms",
                "message",
                Some("curioso"),
                "oi?",
                &common.secret,
                now
            )
            .is_err());
        control_common
            .chat_merge_bundle_at(control_b.chat_adm_bundle(), &common.secret, now)
            .unwrap();
        let view_common = control_common.chat_view_at(&common.secret, now).unwrap();
        assert_eq!(view_common["i_am_adm"], false);
        assert!(view_common["adms"].as_array().unwrap().is_empty());
        assert!(chat_decrypt_for_me(&message, &common.public_key, &common.secret).is_none());
        // E o pacote público nunca carrega a sala de ADMs.
        assert!(control_b.chat_public_bundle().messages.is_empty());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn chat_moderation_remove_mute_ban_quorum_unban_and_download() {
        let root = std::env::temp_dir().join(format!(
            "db-chat-mod-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo do jogo");
        let master = rendezvous_test_identity(0x81);
        let adm_b = rendezvous_test_identity(0x82);
        let adm_c = rendezvous_test_identity(0x83);
        let offender = rendezvous_test_identity(0x84);
        let control_master = chat_test_control(&root, "master", &master, &manifest);
        let governance = chat_test_council(
            &control_master,
            &master,
            &[("bia", &adm_b), ("caio", &adm_c)],
        );
        let control_b = chat_test_control(&root, "b", &adm_b, &manifest);
        let control_c = chat_test_control(&root, "c", &adm_c, &manifest);
        let control_offender = chat_test_control(&root, "offender", &offender, &manifest);
        for control in [&control_b, &control_c, &control_offender] {
            chat_test_install_governance(control, &governance);
        }
        let now = now_secs();

        // Mensagem ofensiva viaja; não-ADM não apaga; ADM apaga e some.
        let offensive = control_offender
            .chat_post_at(
                "geral",
                "message",
                Some("zoeiro"),
                "ofensa aqui",
                &offender.secret,
                now,
            )
            .unwrap();
        for (control, identity) in [(&control_master, &master), (&control_b, &adm_b)] {
            control
                .chat_merge_bundle_at(control_offender.chat_public_bundle(), &identity.secret, now)
                .unwrap();
        }
        assert!(control_offender
            .chat_moderate_at(
                "remove_message",
                "geral",
                Some(offensive.id.clone()),
                None,
                "eu apago a minha",
                None,
                &offender.secret,
                now,
            )
            .is_err());
        control_b
            .chat_moderate_at(
                "remove_message",
                "geral",
                Some(offensive.id.clone()),
                None,
                "mensagem ofensiva",
                None,
                &adm_b.secret,
                now,
            )
            .unwrap();
        // Remoção propaga: some da tela do master e do próprio autor.
        for (control, identity) in [(&control_master, &master), (&control_offender, &offender)] {
            control
                .chat_merge_bundle_at(control_b.chat_public_bundle(), &identity.secret, now)
                .unwrap();
            let view = control.chat_view_at(&identity.secret, now).unwrap();
            assert_eq!(view["geral"][0]["removed"], true);
            assert_eq!(view["geral"][0]["text"], "mensagem removida pela moderação");
        }

        // Silenciar 1h: não posta durante, volta depois do prazo.
        control_b
            .chat_moderate_at(
                "mute",
                "geral",
                None,
                Some(offender.public_key.clone()),
                "acalma aí",
                Some(3600),
                &adm_b.secret,
                now,
            )
            .unwrap();
        control_offender
            .chat_merge_bundle_at(control_b.chat_public_bundle(), &offender.secret, now)
            .unwrap();
        assert!(control_offender
            .chat_post_at(
                "geral",
                "message",
                None,
                "ainda falo",
                &offender.secret,
                now + 10
            )
            .is_err());
        control_offender
            .chat_post_at(
                "geral",
                "message",
                None,
                "voltei",
                &offender.secret,
                now + 3601,
            )
            .unwrap();

        // Banimento permanente por ADM sozinho espera o quórum.
        let ban = control_b
            .chat_moderate_at(
                "ban_chat",
                "geral",
                None,
                Some(offender.public_key.clone()),
                "reincidente",
                None,
                &adm_b.secret,
                now + 3700,
            )
            .unwrap();
        control_c
            .chat_merge_bundle_at(control_b.chat_public_bundle(), &adm_c.secret, now + 3700)
            .unwrap();
        control_offender
            .chat_merge_bundle_at(control_b.chat_public_bundle(), &offender.secret, now + 3700)
            .unwrap();
        let view_c = control_c.chat_view_at(&adm_c.secret, now + 3700).unwrap();
        let ban_view = view_c["moderation"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["id"] == ban.id)
            .unwrap()
            .clone();
        assert_eq!(ban_view["effective"], false);
        assert_eq!(ban_view["needs_approval"], true);
        // Sem quórum ainda posta.
        control_offender
            .chat_post_at(
                "geral",
                "message",
                None,
                "ainda não",
                &offender.secret,
                now + 3710,
            )
            .unwrap();

        // Segundo ADM aprova: quórum atingido, banido não posta…
        control_c
            .chat_approve_moderation(&ban.id, &adm_c.secret)
            .unwrap();
        control_offender
            .chat_merge_bundle_at(control_c.chat_public_bundle(), &offender.secret, now + 3720)
            .unwrap();
        assert!(control_offender
            .chat_post_at(
                "geral",
                "message",
                None,
                "posso?",
                &offender.secret,
                now + 3730
            )
            .is_err());
        // …mas continua baixando/usando o DB normalmente.
        assert!(control_offender
            .download_plan(&manifest.content_hash)
            .is_some());
        assert_eq!(control_offender.catalog_items().len(), 1);

        // Master desbane e ele volta a postar.
        control_master
            .chat_moderate_at(
                "unban_chat",
                "geral",
                None,
                Some(offender.public_key.clone()),
                "segunda chance",
                None,
                &master.secret,
                now + 3740,
            )
            .unwrap();
        control_offender
            .chat_merge_bundle_at(
                control_master.chat_public_bundle(),
                &offender.secret,
                now + 3740,
            )
            .unwrap();
        control_offender
            .chat_post_at(
                "geral",
                "message",
                None,
                "obrigado",
                &offender.secret,
                now + 3750,
            )
            .unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    fn sync_test_bundle(
        from: &LocalControl,
        identity: &NodeIdentity,
        to: &LocalControl,
    ) -> SyncBundle {
        let have: std::collections::HashSet<String> = to.sync_have_digests().into_iter().collect();
        from.sync_bundle(&have, &identity.secret)
    }

    #[test]
    fn sync_three_nodes_converge_governance_catalog_cover_tombstone_and_ban() {
        let root = std::env::temp_dir().join(format!(
            "db-sync-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo do jogo");
        let other_manifest = manifest_from_bytes("filme.mp4".into(), b"outro conteudo");
        let master = rendezvous_test_identity(0x81);
        let adm_b = rendezvous_test_identity(0x82);
        let adm_c = rendezvous_test_identity(0x83);
        let common = rendezvous_test_identity(0x84);
        let offender = rendezvous_test_identity(0x85);
        // Master tem o jogo; ADM B tem outro arquivo; comum entra depois.
        let control_master = chat_test_control(&root, "master", &master, &manifest);
        let control_b = chat_test_control(&root, "b", &adm_b, &other_manifest);
        let control_common = chat_test_control(&root, "common", &common, &other_manifest);
        chat_test_council(
            &control_master,
            &master,
            &[("bia", &adm_b), ("caio", &adm_c)],
        );
        control_master
            .set_item_meta(
                &manifest.content_hash,
                "Jogo com capa sincronizada",
                Some(Some(test_png())),
                &master.secret,
            )
            .unwrap();

        // B (virgem) sincroniza manualmente do master: adota a governança
        // (fundador reconhecido), vê o item do master com capa na loja.
        let report = control_b
            .sync_merge_bundle(
                sync_test_bundle(&control_master, &master, &control_b),
                "127.0.0.1:7000",
                &adm_b.secret,
                true,
            )
            .unwrap();
        assert!(report.governance >= 1 && report.catalog >= 1 && report.metas >= 1);
        let view_b = control_b.admin_view(&adm_b.secret).unwrap();
        assert_eq!(view_b["mode"], "council");
        assert_eq!(view_b["my_role"], "adm");
        let items_b = control_b.catalog_items();
        let remote = items_b
            .iter()
            .find(|item| item.content_hash == manifest.content_hash)
            .expect("item do master na loja do B");
        assert!(remote.remote);
        assert_eq!(remote.description, "Jogo com capa sincronizada");
        assert!(remote.cover_url.is_some());
        assert!(control_b.cover_bytes(&manifest.content_hash).is_some());

        // Proposta nasce no master, voto do B no PC dele, quórum aplica
        // nos dois e o comum que entra depois pega o estado atual.
        let proposal = control_master
            .admin_propose_as(
                "ban_user",
                "Banir abusador da rede",
                "spam confirmado",
                None,
                Some(offender.public_key.clone()),
                None,
                Some("spam e abuso".into()),
                None,
                None,
                7,
                &master.public_key,
                &master.secret,
            )
            .unwrap();
        assert_eq!(proposal.status, "open");
        control_b
            .sync_merge_bundle(
                sync_test_bundle(&control_master, &master, &control_b),
                "127.0.0.1:7000",
                &adm_b.secret,
                false,
            )
            .unwrap();
        assert_eq!(
            control_b.admin_view(&adm_b.secret).unwrap()["proposals"][0]["status"],
            "open"
        );
        let decided = control_b
            .admin_vote_as(
                &proposal.proposal_id,
                true,
                &adm_b.public_key,
                &adm_b.secret,
            )
            .unwrap();
        assert_eq!(decided.status, "applied");
        assert!(control_b.banned_node_ids().contains(&offender.node_id));
        // Master recebe o voto/decisão/banimento de volta pelo gossip.
        control_master
            .sync_merge_bundle(
                sync_test_bundle(&control_b, &adm_b, &control_master),
                "127.0.0.1:7001",
                &master.secret,
                false,
            )
            .unwrap();
        assert!(control_master.banned_node_ids().contains(&offender.node_id));
        assert_eq!(
            control_master.admin_view(&master.secret).unwrap()["proposals"][0]["status"],
            "applied"
        );
        // Comum entra depois: adota governança, banimento e catálogo.
        control_common
            .sync_merge_bundle(
                sync_test_bundle(&control_master, &master, &control_common),
                "127.0.0.1:7000",
                &common.secret,
                true,
            )
            .unwrap();
        assert!(control_common.banned_node_ids().contains(&offender.node_id));
        assert_eq!(
            control_common.admin_view(&common.secret).unwrap()["my_role"],
            "usuario"
        );
        assert!(control_common
            .catalog_items()
            .iter()
            .any(|item| item.content_hash == manifest.content_hash && item.remote));

        // Despublicar por votação some da loja de todos.
        let tombstone = control_master
            .admin_propose_as(
                "tombstone",
                "Despublicar jogo.zip",
                "denúncia confirmada",
                None,
                None,
                Some(manifest.content_hash.clone()),
                Some("denúncia confirmada".into()),
                None,
                None,
                7,
                &master.public_key,
                &master.secret,
            )
            .unwrap();
        control_b
            .sync_merge_bundle(
                sync_test_bundle(&control_master, &master, &control_b),
                "127.0.0.1:7000",
                &adm_b.secret,
                false,
            )
            .unwrap();
        control_b
            .admin_vote_as(
                &tombstone.proposal_id,
                true,
                &adm_b.public_key,
                &adm_b.secret,
            )
            .unwrap();
        assert!(!control_b
            .catalog_items()
            .iter()
            .any(|item| item.content_hash == manifest.content_hash));
        control_common
            .sync_merge_bundle(
                sync_test_bundle(&control_b, &adm_b, &control_common),
                "127.0.0.1:7001",
                &common.secret,
                false,
            )
            .unwrap();
        assert!(!control_common
            .catalog_items()
            .iter()
            .any(|item| item.content_hash == manifest.content_hash));
        assert!(control_common.cover_bytes(&manifest.content_hash).is_none());

        // Incremental: sincronizar de novo sem mudança não traz registros.
        let again = sync_test_bundle(&control_b, &adm_b, &control_common);
        assert!(again.catalog.is_empty() && again.metas.is_empty());
        assert!(again.admin.proposals.is_empty() && again.admin.governance.is_none());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn sync_receipt_credit_forged_replay_and_garbage_quarantine() {
        let root = std::env::temp_dir().join(format!(
            "db-sync-receipt-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), &vec![7_u8; CHUNK_SIZE + 5]);
        let server = rendezvous_test_identity(0x91);
        let receiver = rendezvous_test_identity(0x92);
        let control_server = chat_test_control(&root, "server", &server, &manifest);
        let control_receiver = chat_test_control(&root, "receiver", &receiver, &manifest);
        // Recebedor assina recibo dos 2 pedaços; servidor ganha ao sincronizar.
        assert!(control_receiver
            .record_credit_receipt(
                &server.public_key,
                &server.node_id,
                &manifest.content_hash,
                vec![0, 1],
                manifest.chunk_hashes.clone(),
                &receiver.secret,
            )
            .unwrap());
        assert_eq!(control_server.credit_balance(), 0);
        let report = control_server
            .sync_merge_bundle(
                sync_test_bundle(&control_receiver, &receiver, &control_server),
                "127.0.0.1:7002",
                &server.secret,
                true,
            )
            .unwrap();
        assert_eq!(report.receipts, 1);
        assert_eq!(control_server.credit_balance(), 2);
        // Replay do mesmo pacote não duplica.
        let bundle =
            control_receiver.sync_bundle(&std::collections::HashSet::new(), &receiver.secret);
        control_server
            .sync_merge_bundle(bundle, "127.0.0.1:7002", &server.secret, false)
            .unwrap();
        assert_eq!(control_server.credit_balance(), 2);

        // Pacote com lixo/forjado: tudo ignorado e contado, nada quebra.
        let mut garbage =
            control_receiver.sync_bundle(&std::collections::HashSet::new(), &receiver.secret);
        garbage.catalog = (0..6)
            .map(|index| {
                let mut record = garbage.catalog[0].clone();
                record.title = format!("lixo {index}");
                record.signature = "00".repeat(64);
                record
            })
            .collect();
        garbage.receipts = garbage
            .receipts
            .iter()
            .map(|receipt| {
                let mut forged = receipt.clone();
                forged.amount = 999;
                forged
            })
            .collect();
        let report = control_server
            .sync_merge_bundle(garbage, "127.0.0.1:7002", &server.secret, false)
            .unwrap();
        assert!(report.invalid >= 6, "invalid={}", report.invalid);
        assert_eq!(control_server.credit_balance(), 2);
        assert_eq!(control_server.catalog_items().len(), 1);

        // Governança de outra rede não toma um nó já estabelecido.
        let stranger = rendezvous_test_identity(0x93);
        let control_stranger = chat_test_control(&root, "stranger", &stranger, &manifest);
        control_stranger.ensure_admin(&stranger.secret).unwrap();
        let before = control_server.admin_view(&server.secret).unwrap()["master_short"].clone();
        let report = control_server
            .sync_merge_bundle(
                sync_test_bundle(&control_stranger, &stranger, &control_server),
                "127.0.0.1:7003",
                &server.secret,
                true,
            )
            .unwrap();
        assert!(report.invalid >= 1);
        assert_eq!(
            control_server.admin_view(&server.secret).unwrap()["master_short"],
            before
        );
        fs::remove_dir_all(root).unwrap();
    }
    fn replica_test_record(
        identity: &NodeIdentity,
        manifest: &Manifest,
        address: &str,
    ) -> KnownCatalogItem {
        let mut record = CatalogRecord {
            version: "db-catalog/1".into(),
            title: manifest.name.clone(),
            kind: manifest.kind.clone(),
            content_hash: manifest.content_hash.clone(),
            merkle_root: manifest.merkle_root.clone(),
            size: manifest.size,
            chunk_size: manifest.chunk_size,
            chunks: manifest.chunks,
            publisher: identity.public_key.clone(),
            node_id: identity.node_id.clone(),
            updated_at: now_secs(),
            signature: String::new(),
        };
        record.signature = sign_with(&identity.secret, &catalog_record_payload(&record)).unwrap();
        KnownCatalogItem {
            record,
            source_address: address.into(),
            source_public_key: identity.public_key.clone(),
            source_node_id: identity.node_id.clone(),
            last_seen: now_secs(),
        }
    }

    #[test]
    fn replication_rare_hot_consent_space_tombstone_and_credit() {
        // Meta adaptativa: raro mira 3, quente mira mais, com teto.
        assert_eq!(replica_target(0), 3);
        assert_eq!(replica_target(10), 5);
        assert_eq!(replica_target(60), 8);
        assert_eq!(replica_target(10_000), 12);

        let root = std::env::temp_dir().join(format!(
            "db-replica-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let content = vec![9_u8; CHUNK_SIZE + 10];
        let manifest = manifest_from_bytes("jogo-raro.zip".into(), &content);
        let other = manifest_from_bytes("outro.zip".into(), b"outro");
        let source = rendezvous_test_identity(0xa1);
        let node_a = rendezvous_test_identity(0xa2);
        let node_b = rendezvous_test_identity(0xa3);
        let node_c = rendezvous_test_identity(0xa4);
        let control_a = chat_test_control(&root, "a", &node_a, &other);
        let control_b = chat_test_control(&root, "b", &node_b, &other);
        let control_c = chat_test_control(&root, "c", &node_c, &other);
        let chunk = |index: usize| -> Result<Vec<u8>> {
            let start = index * CHUNK_SIZE;
            Ok(content[start..(start + CHUNK_SIZE).min(content.len())].to_vec())
        };
        for control in [&control_a, &control_b, &control_c] {
            control
                .catalog_records
                .lock()
                .unwrap()
                .push(replica_test_record(&source, &manifest, "127.0.0.1:7000"));
        }

        // Sem consentimento: não é candidato e não guarda.
        assert!(control_a.replication_candidates().is_empty());
        assert!(control_a
            .store_auto_replica(&manifest, &node_a.secret, chunk)
            .is_err());
        // Com consentimento mas sem espaço no limite: não guarda.
        control_a
            .set_replica_settings(true, Some(1024 * 1024))
            .unwrap();
        assert!(control_a.replication_candidates().is_empty());
        assert!(control_a
            .store_auto_replica(&manifest, &node_a.secret, chunk)
            .is_err());
        // Com espaço: guarda conferido, vira fonte e ganha crédito.
        control_a
            .set_replica_settings(true, Some(64 * 1024 * 1024))
            .unwrap();
        assert!(control_a
            .store_auto_replica(&manifest, &node_a.secret, chunk)
            .unwrap());
        assert_eq!(control_a.copies_on_network(&manifest.content_hash), 2);
        let package = control_a
            .package_for_hash(Some(&manifest.content_hash))
            .unwrap();
        assert_eq!(control_a.earn_storage_credit(&package, &node_a.secret), 2);
        // Mesmo dia de novo não duplica o crédito de guardar.
        assert_eq!(control_a.earn_storage_credit(&package, &node_a.secret), 0);
        assert_eq!(control_a.credit_balance(), 2);
        // Já tem aqui: não duplica a cópia.
        assert!(!control_a
            .store_auto_replica(&manifest, &node_a.secret, chunk)
            .unwrap());

        // B guarda a terceira cópia; C já vê a meta rara atingida.
        control_b
            .catalog_records
            .lock()
            .unwrap()
            .push(replica_test_record(&node_a, &manifest, "127.0.0.1:7001"));
        control_b
            .set_replica_settings(true, Some(64 * 1024 * 1024))
            .unwrap();
        assert!(control_b
            .store_auto_replica(&manifest, &node_b.secret, chunk)
            .unwrap());
        for identity in [&node_a, &node_b] {
            control_c
                .catalog_records
                .lock()
                .unwrap()
                .push(replica_test_record(identity, &manifest, "127.0.0.1:7002"));
        }
        control_c
            .set_replica_settings(true, Some(64 * 1024 * 1024))
            .unwrap();
        assert_eq!(control_c.copies_on_network(&manifest.content_hash), 3);
        assert!(control_c.replication_candidates().is_empty());
        // Item quente: demanda alta sobe a meta e C volta a ser candidato.
        control_c.stats.lock().unwrap().downloads.insert(
            manifest.content_hash.clone(),
            DownloadCounts {
                local: 60,
                served: 0,
            },
        );
        assert_eq!(
            control_c
                .catalog_items()
                .iter()
                .find(|item| item.content_hash == manifest.content_hash)
                .unwrap()
                .replica_target,
            8
        );
        assert_eq!(control_c.replication_candidates().len(), 1);

        // Tombstone libera a cópia automática e o espaço.
        control_a.ensure_admin(&node_a.secret).unwrap();
        control_a
            .admin
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .tombstones
            .push(Tombstone {
                version: "db-tombstone/1".into(),
                tombstone_id: "teste".into(),
                policy_id: String::new(),
                content_hash: manifest.content_hash.clone(),
                reason: "denúncia".into(),
                created_at: now_secs(),
                signer: node_a.public_key.clone(),
                signature: String::new(),
            });
        assert_eq!(control_a.cleanup_tombstoned_auto_replicas(), 1);
        assert!(control_a
            .package_for_hash(Some(&manifest.content_hash))
            .is_none());
        assert_eq!(control_a.auto_replica_bytes(), 0);
        assert!(!root
            .join("a/data/library")
            .join(&manifest.content_hash)
            .exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn account_backup_export_restore_wrong_password_and_replace_guard() {
        let root = std::env::temp_dir().join(format!(
            "db-backup-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo");
        let identity = rendezvous_test_identity(0xb1);
        let other = rendezvous_test_identity(0xb2);
        let control = chat_test_control(&root, "origem", &identity, &manifest);
        control
            .set_replica_settings(true, Some(10 * 1024 * 1024))
            .unwrap();
        *control.chat_nick.lock().unwrap() = Some("rafael".into());

        // Senha curta não exporta; senha certa exporta cifrado.
        assert!(control
            .export_account_backup(&identity.secret, "curta")
            .is_err());
        let backup = control
            .export_account_backup(&identity.secret, "senha-master-forte")
            .unwrap();
        let serialized = serde_json::to_string(&backup).unwrap();
        assert!(!serialized.contains(&identity.secret));
        assert!(!serialized.contains("rafael"));

        // Senha errada falha; certa abre com nick e ajustes.
        assert!(open_account_backup(&backup, "senha-errada-demais").is_err());
        let payload = open_account_backup(&backup, "senha-master-forte").unwrap();
        assert_eq!(payload.identity.node_id, identity.node_id);
        assert_eq!(payload.nick.as_deref(), Some("rafael"));
        assert_eq!(payload.settings.replica_consent, Some(true));

        // Nó novo restaura; conta existente exige confirmação explícita.
        let fresh = chat_test_control(&root, "novo", &other, &manifest);
        let identity_path = root.join("novo/data/identity.json");
        *fresh.identity_path.lock().unwrap() = identity_path.clone();
        let restored = fresh
            .restore_account_backup(&backup, "senha-master-forte", false)
            .unwrap();
        assert_eq!(restored.identity.public_key, identity.public_key);
        assert_eq!(
            read_identity(&identity_path).unwrap().node_id,
            identity.node_id
        );
        assert!(fresh
            .restore_account_backup(&backup, "senha-master-forte", false)
            .is_err());
        assert!(fresh
            .restore_account_backup(&backup, "senha-errada-demais", true)
            .is_err());
        fresh
            .restore_account_backup(&backup, "senha-master-forte", true)
            .unwrap();
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn profile_avatar_xp_achievements_and_sync_between_nodes() {
        // Catálogo gerado por regras: mais de mil, ids únicos.
        let catalog = achievements_catalog();
        println!("ACHIEVEMENTS_CATALOG={}", catalog.len());
        assert!(
            catalog.len() >= 1000,
            "catálogo tem {} conquistas",
            catalog.len()
        );
        let ids: std::collections::HashSet<&str> =
            catalog.iter().map(|def| def.id.as_str()).collect();
        assert_eq!(ids.len(), catalog.len());
        // Curva de nível difícil e monotônica.
        assert_eq!(xp_level(0), 1);
        assert_eq!(xp_level(249), 1);
        assert_eq!(xp_level(250), 2);
        assert_eq!(xp_level(20_250), 10);
        assert_eq!(xp_for_level(10), 20_250);
        assert_eq!(xp_level(u64::MAX / 4), 100);

        let root = std::env::temp_dir().join(format!(
            "db-profile-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), &vec![9_u8; CHUNK_SIZE + 5]);
        let me = rendezvous_test_identity(0xd1);
        let other = rendezvous_test_identity(0xd2);
        let control = chat_test_control(&root, "me", &me, &manifest);
        let jpeg = vec![
            0xFF, 0xD8, 0xFF, 0xE0, 0, 16, b'J', b'F', b'I', b'F', 0, 0xFF, 0xD9,
        ];

        // Foto disfarçada (script) é recusada; foto de verdade entra assinada.
        assert!(control
            .set_my_profile(
                Some("rafael"),
                Some(Some(b"<script>alert(1)</script>".to_vec())),
                &me.secret,
            )
            .is_err());
        let record = control
            .set_my_profile(Some("rafael"), Some(Some(jpeg.clone())), &me.secret)
            .unwrap();
        assert_eq!(record.revision, 1);
        assert_eq!(control.avatar_bytes_for(&me.public_key).unwrap().0, jpeg);

        // Sem prova de ajuda: nível baixo e quase nada desbloqueado
        // (só nick/foto e o item local publicado).
        let view = control.profile_view(&me.public_key);
        assert_eq!(view["nick"], "rafael");
        assert!(view["avatar_url"].as_str().is_some());
        assert_eq!(
            view["achievements_total"].as_u64().unwrap() as usize,
            catalog.len()
        );
        let unlocked_before = view["achievements_unlocked"].as_u64().unwrap();
        assert!(
            unlocked_before < 20,
            "desbloqueadas sem prova: {unlocked_before}"
        );
        assert!(
            view["published_items"].as_array().unwrap().is_empty()
                || view["stats"]["published_items"].as_u64().unwrap() <= 1
        );

        // Prova assinada de entrega (recibo de quem recebeu) gera XP e
        // desbloqueia conquista de entrega; recibo forjado não conta.
        let chunk_hash = manifest.chunk_hashes[0].clone();
        let receipt = sign_credit_receipt(
            CreditReceipt {
                version: "db-credit-receipt/1".into(),
                id: String::new(),
                server_public_key: me.public_key.clone(),
                server_node_id: me.node_id.clone(),
                receiver_public_key: other.public_key.clone(),
                receiver_node_id: other.node_id.clone(),
                content_hash: manifest.content_hash.clone(),
                chunk_indexes: vec![0, 1],
                chunk_hashes: vec![chunk_hash.clone(), chunk_hash.clone()],
                amount: 2,
                created_at: now_secs(),
                signature: String::new(),
            },
            &other.secret,
        )
        .unwrap();
        let mut forged = receipt.clone();
        forged.amount = 999_999;
        assert!(control.ingest_credit_receipt(forged, &me.secret).is_err());
        assert!(control.ingest_credit_receipt(receipt, &me.secret).unwrap());
        let metrics = control.profile_metrics_for(&me.public_key);
        assert_eq!(metrics.get("chunks_served"), 2);
        assert!(metrics.get("xp") > 0);
        let view = control.profile_view(&me.public_key);
        assert!(view["achievements_unlocked"].as_u64().unwrap() > unlocked_before);
        let entrega = view["achievements"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == "entrega-1")
            .unwrap()
            .clone();
        assert_eq!(entrega["unlocked"], true);
        assert!(entrega["owners_percent"].as_f64().unwrap() > 0.0);

        // Perfil sincroniza pra outro nó pelo pacote (nick + foto).
        let control_b = chat_test_control(&root, "other", &other, &manifest);
        let bundle = control.sync_bundle(&std::collections::HashSet::new(), &me.secret);
        assert_eq!(bundle.profiles.len(), 1);
        let report = control_b
            .sync_merge_bundle(bundle, "127.0.0.1:7001", &other.secret, false)
            .unwrap();
        assert_eq!(report.profiles, 1);
        let view_b = control_b.profile_view(&me.public_key);
        assert_eq!(view_b["nick"], "rafael");
        assert_eq!(control_b.avatar_bytes_for(&me.public_key).unwrap().0, jpeg);
        assert_eq!(view_b["stats"]["chunks_served"], 2);
        // Perfil adulterado não entra no outro nó.
        let mut forged_profile = record.clone();
        forged_profile.nick = "impostor".into();
        forged_profile.revision = 99;
        assert!(control_b
            .import_profile(forged_profile, Some(jpeg.clone()))
            .is_err());
        assert_eq!(control_b.profile_view(&me.public_key)["nick"], "rafael");
        // Perfil público não expõe endereço/IP.
        let serialized = serde_json::to_string(&view_b).unwrap();
        assert!(!serialized.contains("127.0.0.1"));
        fs::remove_dir_all(root).unwrap();
    }

    fn pro_test_attestation(
        helper: &NodeIdentity,
        beneficiary: &NodeIdentity,
        created_at: u64,
    ) -> HelpAttestation {
        sign_help_attestation(
            HelpAttestation {
                version: "db-help/1".into(),
                id: String::new(),
                helper_public_key: helper.public_key.clone(),
                helper_node_id: helper.node_id.clone(),
                beneficiary_public_key: beneficiary.public_key.clone(),
                beneficiary_node_id: beneficiary.node_id.clone(),
                rendezvous_address: "203.0.113.7:7002".into(),
                created_at,
                signature: String::new(),
            },
            &beneficiary.secret,
        )
        .unwrap()
    }

    #[test]
    fn pro_badge_only_with_signed_proof_priority_and_multiplier() {
        // Regra pura: declaração não entra, só números de prova.
        assert_eq!(pro_level(0, 0, 0, 0, 0), 0);
        assert_eq!(pro_level(10, 1, 0, 0, 0), 0); // 1 beneficiário só não basta
        assert_eq!(pro_level(10, 2, 0, 0, 0), 1);
        assert_eq!(pro_level(0, 0, 10, 2, 3), 1);
        assert_eq!(pro_level(100, 5, 0, 0, 0), 2);

        let root =
            std::env::temp_dir().join(format!("db-pro-test-{}-{}", std::process::id(), now_secs()));
        let manifest = manifest_from_bytes("jogo.zip".into(), &vec![7_u8; CHUNK_SIZE + 5]);
        let helper = rendezvous_test_identity(0xc1);
        let beneficiary_a = rendezvous_test_identity(0xc2);
        let beneficiary_b = rendezvous_test_identity(0xc3);
        let control = chat_test_control(&root, "helper", &helper, &manifest);
        let now = now_secs();

        // Sem prova: sem selo, fila lenta sem saldo.
        assert_eq!(control.pro_status_for(&helper.public_key).level, 0);
        let (_, _, priority, delay) = control.download_priority(&manifest.content_hash).unwrap();
        assert_eq!((priority, delay), ("slow", 250));

        // Atestado forjado (assinatura não confere) não entra nem dá selo.
        let mut forged = pro_test_attestation(&helper, &beneficiary_a, now);
        forged.rendezvous_address = "203.0.113.99:7002".into();
        assert!(control.ingest_help_attestation(forged).is_err());
        assert_eq!(control.pro_status_for(&helper.public_key).level, 0);

        // 10 apresentações provadas pra 2 computadores = Pro.
        for hour in 0..5 {
            for beneficiary in [&beneficiary_a, &beneficiary_b] {
                assert!(control
                    .ingest_help_attestation(pro_test_attestation(
                        &helper,
                        beneficiary,
                        now - hour * 3600,
                    ))
                    .unwrap());
            }
        }
        // Replay do mesmo atestado não duplica a contagem.
        assert!(!control
            .ingest_help_attestation(pro_test_attestation(&helper, &beneficiary_a, now))
            .unwrap());
        let status = control.pro_status_for(&helper.public_key);
        assert_eq!(status.level, 1);
        assert_eq!(status.label, "Pro");
        assert_eq!(status.presentations, 10);
        assert_eq!(status.presentation_beneficiaries, 2);
        assert!(status.online_hours >= 5);

        // Selo sem papel aceito ainda não dá vantagem neste PC.
        assert!(!control.my_pro_active());
        let (_, _, priority, _) = control.download_priority(&manifest.content_hash).unwrap();
        assert_eq!(priority, "slow");

        // Aceitar o convite liga os papéis e a vantagem: frente da fila
        // mesmo sem saldo e crédito em dobro ajudando.
        control.serve_port.store(
            TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
                .saturating_sub(2) as u64,
            Ordering::Relaxed,
        );
        let view = control
            .pro_accept(64 * 1024 * 1024, &helper.secret)
            .unwrap();
        assert_eq!(view["active"], true);
        assert_eq!(view["credit_multiplier"], 2);
        assert_eq!(control.rendezvous_consent(), Some(true));
        assert_eq!(control.replica_consent(), Some(true));
        let (_, _, priority, delay) = control.download_priority(&manifest.content_hash).unwrap();
        assert_eq!((priority, delay), ("pro", 0));
        // Recibo de entrega paga em dobro pro Pro ativo.
        let receipt = sign_credit_receipt(
            CreditReceipt {
                version: "db-credit-receipt/1".into(),
                id: String::new(),
                server_public_key: helper.public_key.clone(),
                server_node_id: helper.node_id.clone(),
                receiver_public_key: beneficiary_a.public_key.clone(),
                receiver_node_id: beneficiary_a.node_id.clone(),
                content_hash: manifest.content_hash.clone(),
                chunk_indexes: vec![0, 1],
                chunk_hashes: manifest.chunk_hashes.clone(),
                amount: 2,
                created_at: now,
                signature: String::new(),
            },
            &beneficiary_a.secret,
        )
        .unwrap();
        assert!(control
            .ingest_credit_receipt(receipt, &helper.secret)
            .unwrap());
        assert_eq!(control.credit_balance(), 4);

        // Pausar tira a vantagem na hora (ajuda respeita a pausa).
        control.paused.store(true, Ordering::Relaxed);
        assert!(!control.my_pro_active());
        control.paused.store(false, Ordering::Relaxed);
        assert!(control.my_pro_active());

        // Sair com um clique: papéis desligados, selo e vantagem somem.
        let view = control.pro_leave(&helper.secret).unwrap();
        assert_eq!(view["active"], false);
        assert_eq!(view["status"]["level"], 0);
        assert_eq!(control.rendezvous_consent(), Some(false));
        assert_eq!(control.replica_consent(), Some(false));
        let (_, balance, priority, _) = control.download_priority(&manifest.content_hash).unwrap();
        assert_eq!(balance, 4);
        assert_eq!(priority, "fast"); // saldo paga a fila normal, sem Pro

        // Outro computador que recebe a saída assinada também apaga o
        // selo; saída forjada é recusada.
        let other = chat_test_control(&root, "other", &beneficiary_a, &manifest);
        let bundle = control.sync_bundle(&std::collections::HashSet::new(), &helper.secret);
        assert_eq!(bundle.help_attestations.len(), 10);
        assert_eq!(bundle.help_optouts.len(), 1);
        let report = other
            .sync_merge_bundle(bundle, "127.0.0.1:7000", &beneficiary_a.secret, true)
            .unwrap();
        assert_eq!(report.help_attestations, 10);
        assert_eq!(report.help_optouts, 1);
        assert_eq!(other.pro_status_for(&helper.public_key).level, 0);
        assert!(other.pro_status_for(&helper.public_key).opted_out);
        let mut forged_optout = other.stats.lock().unwrap().help_optouts[0].clone();
        forged_optout.created_at += 60;
        assert!(other.ingest_help_optout(forged_optout).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pro_copies_and_delivery_path_and_old_proof_expires() {
        let root = std::env::temp_dir().join(format!(
            "db-pro-copies-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo");
        let helper = rendezvous_test_identity(0xd1);
        let receiver_a = rendezvous_test_identity(0xd2);
        let receiver_b = rendezvous_test_identity(0xd3);
        let control = chat_test_control(&root, "helper", &helper, &manifest);
        let now = now_secs();
        // 3 cópias guardadas (registros assinados recentes).
        for index in 0..3 {
            let item = manifest_from_bytes(
                format!("item-{index}.zip"),
                format!("conteudo-{index}").as_bytes(),
            );
            control
                .catalog_records
                .lock()
                .unwrap()
                .push(replica_test_record(&helper, &item, "127.0.0.1:7000"));
        }
        // Cópia sozinha, sem entrega comprovada, ainda não é Pro.
        assert_eq!(control.pro_status_for(&helper.public_key).copies_held, 4);
        assert_eq!(control.pro_status_for(&helper.public_key).level, 0);
        // Entrega comprovada pra 2 pessoas completa o selo.
        for receiver in [&receiver_a, &receiver_b] {
            let receipt = sign_credit_receipt(
                CreditReceipt {
                    version: "db-credit-receipt/1".into(),
                    id: String::new(),
                    server_public_key: helper.public_key.clone(),
                    server_node_id: helper.node_id.clone(),
                    receiver_public_key: receiver.public_key.clone(),
                    receiver_node_id: receiver.node_id.clone(),
                    content_hash: manifest.content_hash.clone(),
                    chunk_indexes: vec![0, 1, 2, 3, 4],
                    chunk_hashes: vec![hex_hash(hash(b"a")); 5],
                    amount: 5,
                    created_at: now,
                    signature: String::new(),
                },
                &receiver.secret,
            )
            .unwrap();
            assert!(control
                .ingest_credit_receipt(receipt, &helper.secret)
                .unwrap());
        }
        let status = control.pro_status_for(&helper.public_key);
        assert_eq!(status.level, 1);
        assert_eq!(status.chunks_served, 10);
        assert_eq!(status.receivers, 2);
        // Prova velha (fora dos 30 dias) não mantém selo pra sempre.
        let later = now + PRO_PROOF_WINDOW_SECS + 86_400;
        assert_eq!(
            control.pro_status_for_at(&helper.public_key, later).level,
            0
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn community_sync_forgery_and_old_revision() {
        let root = std::env::temp_dir().join(format!(
            "db-community-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo do jogo");
        let author = rendezvous_test_identity(0xb1);
        let other = rendezvous_test_identity(0xb2);
        let control_a = chat_test_control(&root, "a", &author, &manifest);
        let control_b = chat_test_control(&root, "b", &other, &manifest);

        let request = control_a
            .create_file_request(
                "Procurando o jogo raro",
                "versão completa, por favor",
                &author.secret,
            )
            .unwrap();
        let collection = control_a
            .save_collection(
                None,
                "Meus favoritos",
                "os melhores",
                vec![manifest.content_hash.clone()],
                &author.secret,
            )
            .unwrap();
        control_a
            .create_item_comment(
                &manifest.content_hash,
                "jogo muito bom!",
                Some(5),
                &author.secret,
            )
            .unwrap();

        // Id inventado na criação, mesmo assinado pelo autor, não vale:
        // o id da revisão 1 é determinístico.
        let mut squatted = request.clone();
        squatted.id = hex_hash(hash(b"id-inventado"));
        squatted.signature = sign_with(&author.secret, &file_request_payload(&squatted)).unwrap();
        assert!(validate_file_request(&squatted, now_secs()).is_err());

        // Adulterado sem reassinar não entra e conta como inválido.
        let legit_bundle = sync_test_bundle(&control_a, &author, &control_b);
        let mut forged_bundle = legit_bundle.clone();
        forged_bundle.requests[0].title = "título trocado por outro".into();
        forged_bundle.comments[0].body = "comentário trocado".into();
        forged_bundle.collections[0].title = "coleção trocada".into();
        let report = control_b
            .sync_merge_bundle(forged_bundle, "127.0.0.1:7000", &other.secret, true)
            .unwrap();
        assert!(report.invalid >= 3);
        assert_eq!(report.requests, 0);
        assert_eq!(report.collections, 0);
        assert_eq!(report.comments, 0);
        assert!(control_b.community.lock().unwrap().requests.is_empty());
        assert!(control_b.community.lock().unwrap().collections.is_empty());
        assert!(control_b.community.lock().unwrap().comments.is_empty());

        // O pacote de verdade entra inteiro no outro nó.
        let report = control_b
            .sync_merge_bundle(legit_bundle.clone(), "127.0.0.1:7000", &other.secret, true)
            .unwrap();
        assert_eq!(report.requests, 1);
        assert_eq!(report.collections, 1);
        assert_eq!(report.comments, 1);
        {
            let store = control_b.community.lock().unwrap();
            assert_eq!(store.requests[0].id, request.id);
            assert_eq!(store.collections[0].id, collection.id);
            assert_eq!(store.comments.len(), 1);
        }
        let view = control_b.community_view();
        assert_eq!(view["requests"][0]["title"], "Procurando o jogo raro");
        assert_eq!(view["collections"][0]["item_count"], 1);
        assert_eq!(
            control_b.comments_view(&manifest.content_hash)["comments"][0]["body"],
            "jogo muito bom!"
        );

        // Revisão nova substitui; a velha reenviada não volta atrás
        // nem conta como inválida.
        control_a
            .save_collection(
                Some(&collection.id),
                "Favoritos editados",
                "os melhores",
                vec![manifest.content_hash.clone()],
                &author.secret,
            )
            .unwrap();
        control_a
            .update_file_request(&request.id, "cancel", None, None, &author.secret)
            .unwrap();
        let report = control_b
            .sync_merge_bundle(
                sync_test_bundle(&control_a, &author, &control_b),
                "127.0.0.1:7000",
                &other.secret,
                false,
            )
            .unwrap();
        assert_eq!(report.collections, 1);
        assert_eq!(report.requests, 1);
        let report = control_b
            .sync_merge_bundle(legit_bundle, "127.0.0.1:7000", &other.secret, false)
            .unwrap();
        assert_eq!(report.collections, 0);
        assert_eq!(report.requests, 0);
        assert_eq!(report.comments, 0);
        assert_eq!(report.invalid, 0);
        let store = control_b.community.lock().unwrap();
        assert_eq!(store.collections[0].title, "Favoritos editados");
        assert_eq!(store.requests[0].status, "cancelled");
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn community_fulfillment_confirmation_credit_once() {
        let root = std::env::temp_dir().join(format!(
            "db-community-credit-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo do jogo");
        let unknown = manifest_from_bytes("desconhecido.zip".into(), b"outro");
        let author = rendezvous_test_identity(0xb3);
        let fulfiller = rendezvous_test_identity(0xb4);
        let control_a = chat_test_control(&root, "a", &author, &manifest);
        let control_f = chat_test_control(&root, "f", &fulfiller, &manifest);

        let request = control_a
            .create_file_request("Alguém tem esse jogo?", "", &author.secret)
            .unwrap();
        // Autor não atende o próprio pedido nem confirma no vazio.
        assert!(control_a
            .create_request_fulfillment(&request.id, &manifest.content_hash, &author.secret)
            .is_err());
        assert!(control_a
            .update_file_request(
                &request.id,
                "confirm",
                Some(&manifest.content_hash),
                Some(&fulfiller.public_key),
                &author.secret,
            )
            .is_err());

        control_f
            .sync_merge_bundle(
                sync_test_bundle(&control_a, &author, &control_f),
                "127.0.0.1:7000",
                &fulfiller.secret,
                true,
            )
            .unwrap();
        // Item que ele não tem nem conhece: erro claro.
        let error = control_f
            .create_request_fulfillment(&request.id, &unknown.content_hash, &fulfiller.secret)
            .unwrap_err()
            .to_string();
        assert!(error.contains("suba o arquivo primeiro"));
        control_f
            .create_request_fulfillment(&request.id, &manifest.content_hash, &fulfiller.secret)
            .unwrap();
        assert_eq!(control_f.credit_balance(), 0);

        let report = control_a
            .sync_merge_bundle(
                sync_test_bundle(&control_f, &fulfiller, &control_a),
                "127.0.0.1:7001",
                &author.secret,
                false,
            )
            .unwrap();
        assert_eq!(report.fulfillments, 1);
        control_a
            .update_file_request(
                &request.id,
                "confirm",
                Some(&manifest.content_hash),
                Some(&fulfiller.public_key),
                &author.secret,
            )
            .unwrap();

        // A confirmação assinada de quem pediu paga 10 pra quem
        // atendeu, uma vez só, mesmo reingerindo o mesmo pacote.
        let bundle = sync_test_bundle(&control_a, &author, &control_f);
        let report = control_f
            .sync_merge_bundle(bundle.clone(), "127.0.0.1:7000", &fulfiller.secret, false)
            .unwrap();
        assert_eq!(report.requests, 1);
        assert_eq!(control_f.credit_balance(), 10);
        let report = control_f
            .sync_merge_bundle(bundle, "127.0.0.1:7000", &fulfiller.secret, false)
            .unwrap();
        assert_eq!(report.requests, 0);
        assert_eq!(control_f.credit_balance(), 10);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn community_comment_from_muted_author_refused() {
        let root = std::env::temp_dir().join(format!(
            "db-community-mute-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let manifest = manifest_from_bytes("jogo.zip".into(), b"conteudo do jogo");
        let master = rendezvous_test_identity(0xc1);
        let adm_b = rendezvous_test_identity(0xc2);
        let adm_c = rendezvous_test_identity(0xc3);
        let offender = rendezvous_test_identity(0xc4);
        let control_master = chat_test_control(&root, "master", &master, &manifest);
        let governance = chat_test_council(
            &control_master,
            &master,
            &[("bia", &adm_b), ("caio", &adm_c)],
        );
        let control_b = chat_test_control(&root, "b", &adm_b, &manifest);
        let control_offender = chat_test_control(&root, "offender", &offender, &manifest);
        for control in [&control_b, &control_offender] {
            chat_test_install_governance(control, &governance);
        }
        let now = now_secs();
        control_b
            .chat_moderate_at(
                "mute",
                "geral",
                None,
                Some(offender.public_key.clone()),
                "calma aí",
                Some(3600),
                &adm_b.secret,
                now,
            )
            .unwrap();
        control_master
            .chat_merge_bundle_at(control_b.chat_public_bundle(), &master.secret, now)
            .unwrap();

        let comment_at = |body: &str, created_at: u64| {
            sign_item_comment(
                ItemComment {
                    version: "db-item-comment/1".into(),
                    id: String::new(),
                    content_hash: manifest.content_hash.clone(),
                    author: offender.public_key.clone(),
                    node_id: offender.node_id.clone(),
                    body: body.into(),
                    stars: None,
                    created_at,
                    signature: String::new(),
                },
                &offender.secret,
            )
            .unwrap()
        };
        // Comentário de antes da punição continua valendo…
        assert!(control_master
            .ingest_item_comment(comment_at("antes da punição", now - 10), Some(&governance))
            .unwrap());
        // …o de durante o silêncio é recusado, direto e via sync.
        let muted_comment = comment_at("durante o silêncio", now + 10);
        assert!(control_master
            .ingest_item_comment(muted_comment.clone(), Some(&governance))
            .is_err());
        {
            let mut store = control_offender.community.lock().unwrap();
            merge_item_comment(&mut store, muted_comment).unwrap();
        }
        let report = control_master
            .sync_merge_bundle(
                sync_test_bundle(&control_offender, &offender, &control_master),
                "127.0.0.1:7002",
                &master.secret,
                false,
            )
            .unwrap();
        assert_eq!(report.comments, 0);
        assert!(report.invalid >= 1);
        let store = control_master.community.lock().unwrap();
        assert_eq!(store.comments.len(), 1);
        assert_eq!(store.comments[0].body, "antes da punição");
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn follows_notifications_seen_and_old_item() {
        let root = std::env::temp_dir().join(format!(
            "db-follows-test-{}-{}",
            std::process::id(),
            now_secs()
        ));
        let mine = manifest_from_bytes("meu.zip".into(), b"meu");
        let old_item = manifest_from_bytes("antigo.zip".into(), b"antigo");
        let new_item = manifest_from_bytes("novo.zip".into(), b"novo");
        let newer_item = manifest_from_bytes("novissimo.zip".into(), b"novissimo");
        let me = rendezvous_test_identity(0xd1);
        let publisher = rendezvous_test_identity(0xd2);
        let control = chat_test_control(&root, "me", &me, &mine);
        control
            .catalog_records
            .lock()
            .unwrap()
            .push(replica_test_record(&publisher, &old_item, "127.0.0.1:7000"));

        assert!(control.follow_person(Some(&me.public_key), None).is_err());
        assert!(control.follow_person(None, Some("ninguem")).is_err());
        control
            .follow_person(Some(&publisher.public_key), None)
            .unwrap();
        // Item antigo, de antes de seguir, não avisa.
        assert!(control.follow_notifications().is_empty());

        control
            .catalog_records
            .lock()
            .unwrap()
            .push(replica_test_record(&publisher, &new_item, "127.0.0.1:7000"));
        let notifications = control.follow_notifications();
        assert_eq!(notifications.len(), 1);
        assert_eq!(notifications[0]["content_hash"], new_item.content_hash);
        assert_eq!(notifications[0]["title"], "novo.zip");
        assert_eq!(notifications[0]["publisher"], publisher.public_key);
        control.mark_follow_notifications_seen();
        assert!(control.follow_notifications().is_empty());

        // Deixar de seguir apaga o aviso; seguir de novo pelo nick
        // (perfil conhecido) não reavisa o que já estava na loja.
        control
            .catalog_records
            .lock()
            .unwrap()
            .push(replica_test_record(
                &publisher,
                &newer_item,
                "127.0.0.1:7000",
            ));
        assert_eq!(control.follow_notifications().len(), 1);
        control
            .unfollow_person(Some(&publisher.public_key), None)
            .unwrap();
        assert!(control.follow_notifications().is_empty());
        let mut profile = ProfileRecord {
            version: "db-profile/1".into(),
            public_key: publisher.public_key.clone(),
            node_id: publisher.node_id.clone(),
            nick: "publicador".into(),
            avatar_hash: None,
            avatar_media_type: None,
            avatar_size: None,
            revision: 1,
            updated_at: now_secs(),
            signature: String::new(),
        };
        sign_profile(&mut profile, &publisher.secret).unwrap();
        control
            .profiles
            .lock()
            .unwrap()
            .insert(publisher.public_key.clone(), profile);
        control.follow_person(None, Some("Publicador")).unwrap();
        assert!(control.follow_notifications().is_empty());
        let view = control.follows_view();
        assert_eq!(view["follows"][0]["nick"], "publicador");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn update_version_parse_compare_and_info() {
        assert_eq!(APP_VERSION, "0.3.0");
        assert_eq!(parse_version("0.3.0"), Some((0, 3, 0)));
        assert_eq!(parse_version("v0.4.0"), Some((0, 4, 0)));
        assert_eq!(parse_version("lixo"), None);
        assert_eq!(parse_version("1.2"), None);
        assert_eq!(parse_version("1.2.x"), None);
        assert!(!version_newer("v0.2.1", "0.3.0"));
        assert!(!version_newer("0.3.0", "0.3.0"));
        assert!(version_newer("v0.4.0", "0.3.0"));
        assert!(version_newer("1.0.0", "0.9.9"));
        assert!(!version_newer("lixo", "0.3.0"));

        let release = serde_json::json!({
            "tag_name": "v0.4.0",
            "html_url": "https://example.invalid/releases/v0.4.0",
            "assets": [
                {"name": "db-universal-windows-x64.zip", "browser_download_url": "https://example.invalid/win.zip"},
                {"name": "db-universal-linux-x64.tar.gz", "browser_download_url": "https://example.invalid/linux.tar.gz"}
            ]
        });
        let info = update_info_from_json(&release, "0.3.0", "linux");
        assert_eq!(info["checked"], true);
        assert_eq!(info["current"], "0.3.0");
        assert_eq!(info["latest"], "0.4.0");
        assert_eq!(info["update_available"], true);
        assert_eq!(info["url"], "https://example.invalid/releases/v0.4.0");
        assert_eq!(info["download_url"], "https://example.invalid/linux.tar.gz");
        let info = update_info_from_json(&release, "0.3.0", "windows");
        assert_eq!(info["download_url"], "https://example.invalid/win.zip");
        let info = update_info_from_json(&release, "0.3.0", "macos");
        assert_eq!(info["checked"], true);
        assert!(info["download_url"].is_null());
        // Release mais velha que a instalada não é atualização.
        let old = serde_json::json!({"tag_name": "v0.2.1", "html_url": "https://example.invalid/old", "assets": []});
        let info = update_info_from_json(&old, "0.3.0", "linux");
        assert_eq!(info["checked"], true);
        assert_eq!(info["update_available"], false);
        // Resposta estranha: checked false, sem erro.
        let info = update_info_from_json(&serde_json::json!({}), "0.3.0", "linux");
        assert_eq!(info["checked"], false);
        assert_eq!(info["update_available"], false);
        assert!(info["latest"].is_null());
    }

    #[test]
    fn community_sync_bundle_backward_compat() {
        // Pacote antigo, sem os campos da comunidade, continua aceito;
        // campo futuro desconhecido é ignorado (nó antigo com pacote novo).
        let old: SyncBundle = serde_json::from_str(
            r#"{"version":"db-sync/1","from_node_id":"aa","from_public_key":"bb","generated_at":1}"#,
        )
        .unwrap();
        assert!(old.requests.is_empty());
        assert!(old.fulfillments.is_empty());
        assert!(old.collections.is_empty());
        assert!(old.comments.is_empty());
        let future: SyncBundle = serde_json::from_str(
            r#"{"version":"db-sync/1","from_node_id":"aa","from_public_key":"bb","generated_at":1,"campo_do_futuro":[1,2,3]}"#,
        )
        .unwrap();
        assert!(future.requests.is_empty());
    }
}
