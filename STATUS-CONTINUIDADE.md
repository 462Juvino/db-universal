# DB Universal — Status de Continuidade

## 2026-12-19 — v0.5.27 (não publicada) — auditoria adversarial vazamento/brechas
- Pedido do Rafael 2026-12-18 23:10. Três frentes somente leitura
  (vazamento, invasão, abuso) + correções com prova.
- FECHADO: token por execução em todo /local/v1 (entregue só na
  tela com Host loopback exato; avatar GET exceção), Host/Origin
  com porta numérica exata; pendente de atualização só aplica com
  prova SHA-256 gravada na criação e sem symlink (plantado sem
  prova é apagado, teste novo); pausado barra toda a API pública
  exceto health; catálogo público sem downloads_served/original_*;
  painel de erros com sanitização robusta (caminho com espaço,
  UNC, e-mail, IP), RAM/disco arredondados, anti-spam 1/min e
  mesmo erro 1/h; regras Firebase: chaves candidates/contents só
  numéricas com teto real (não-numérica furava), punch delete só
  expirado, hex/formato e tetos em /erros; teto padrão de upload
  8 MiB/s por resposta no app; capa/avatar respeitam limite de
  disco e teto de 512 MiB de metadados; mensagem removida do chat
  não viaja mais com corpo; relay com ritmo 16 MiB/s + teto 4 GiB;
  cota de 100 tombstones por assinante estranho (ADM isento).
- RESÍDUO honesto: quadro Firebase público liga node_id a IP/
  inventário/horários e escrita sem autenticação permite
  sobrescrever anúncio alheio (DoS até reanunciar) e spam em
  /erros no mesmo banco da presença — regra RTDB não verifica
  assinatura nem faz rate limit; separar projeto de erros e/ou
  escrita verificada é o próximo passo. Um ADM sozinho ainda forja
  governança/banlist (quórum real pendente), fundador TOFU sem
  chave pinada, quarentena só por hash exato, sybil infla
  crédito/Pro/rating, originalidade por data declarada pode ser
  retrodatada, atualização sem assinatura própria (hash da mesma
  release), API de pares sem autenticação do solicitante.
- Rafael precisa colar as regras novas no console do Firebase.

## 2026-12-18 — v0.5.25 (não publicada) — loja utilizável, capa em todos, catálogo converge
- Fileiras da loja: atualização de 4s redesenhava e resetava a
  rolagem (último jogo impossível de ver). Agora captureScroll/
  restoreScroll preservam rolagem da tela, das fileiras e da
  biblioteca entre redesenhos (draw e refresh). Fileira mostra só
  os cards que cabem na largura; título e "Ver tudo ›" abrem a
  página da fileira com a lista completa (Em alta, Melhor
  avaliados, Recentes; Coleções abre a tela de coleções). Barra de
  rolagem horizontal visível.
- Capa do Mario ausente no Positivo: publicador original era
  decidido pela ordem de CHEGADA dos registros; quem baixou cria
  registro próprio e o vê primeiro, o registro do dono chegava
  depois e a capa assinada por ele era recusada pra sempre.
  Agora original_key = (data de publicação assinada, chegada),
  nos três pontos (loja, lápides, original_publishers).
- Catálogo 4 no ADM x 6 nos outros: (1) governança divergente
  (cada PC nasce fundador) fazia sync_merge_admin retornar antes
  das lápides — catálogo convergia, exclusão não. Lápides agora
  entram primeiro, assinadas uma a uma, autorização na hora de
  usar; report.tombstones + flush persiste. (2) Gêmeo que chega
  depois da exclusão escapava: tombstoned_hashes agora esconde
  gêmeo de mesmo título/publicador publicado antes da lápide, em
  todos os nós; republicação posterior volta a aparecer.
- Testes: cargo 142/142 (novos cover_arrives_on_node_that_
  downloaded_before_owner_record e three_nodes_diverge_then_
  converge_same_catalog: três nós com fundadores próprios
  divergem e convergem pra mesma lista), JS node --check limpo,
  cargo fmt limpo. Visual real só nos PCs do Rafael.

## 2026-12-18 — v0.5.24 (não publicada) — relógio errado não barra mais o anúncio
- Samsung Win7 v0.5.22 seguia com HTTP 401 mesmo após regras novas
  coladas. Prova AO VIVO no quadro real: anúncio sem contents
  (candidates CGNAT+hotspot) = 200, region/rendezvous_address/
  IPv6/relay/8 candidates = 200; relógio 2 min adiantado = 401,
  3h atrasado (fuso errado) = 401, 2 min atrasado = 200. Regras
  ao vivo JÁ são as novas; o único campo que explica o 401 do
  Samsung é issued_at/expires_at fora da janela (-600s/+60s) —
  relógio/fuso do notebook ainda fora, mesmo com a data certa.
- Correção no programa: aprende a hora certa do cabeçalho Date
  das respostas do Firebase (inclusive da resposta 401) e assina
  anúncios/recados com now_secs() corrigido (desvio >30s e
  <=30 dias). Primeira tentativa pode falhar, a de 20s depois já
  sai com hora certa. Tela diz o desvio exato ("relógio X min
  atrasado/adiantado, já corrigi por dentro"). Mensagem de
  contents vazio, que era inalcançável (ureq devolve Status como
  erro), agora sai no caminho certo.
- Testes: cargo 140/140 (novo clock_offset_learned_from_server_date),
  cargo fmt limpo. Não publicada.

## 2026-12-18 — v0.5.23 (não publicada) — "Baixado ✓" sobrevive a refresh
- Defeito do Rafael 21:22: baixava, aparecia "baixar de novo", mas
  ao atualizar a tela voltava como se nunca tivesse baixado.
- Causa provada: o programa JÁ gravava o download concluído no
  disco (downloads_local em data/local-stats.json), mas a tela
  decidia o botão só pela memória da aba (Map downloads) e
  ignorava o estado salvo; a biblioteca ainda escondia item
  baixado da rede (só listava !remote).
- Correção: campo downloaded_here no catálogo (download local
  concluído ou item completo neste PC; API pública zera), loja e
  detalhe mostram "Baixado neste computador ✓" e botão
  "Baixado ✓ — baixar de novo", biblioteca inclui baixados da
  rede. Nada é apagado nem rebaixado à toa.
- Testes: cargo 139/139 (download_counts estendido: controle novo
  no mesmo disco continua downloaded_here), JS node --check OK,
  cargo fmt limpo.

## 2026-12-18 — v0.5.22 (não publicada) — download não pausa sozinho + exclusão propaga
- Progresso real do Rafael: regras novas coladas, PC da casa achou a
  loja e baixou o 3 Ninjas, mas download pausava sozinho; no PC da
  rede móvel (Win7) não baixava; GTA excluído continuava na loja.
- Causas provadas: (1) tela transformava QUALQUER erro de pedaço em
  "pausado" sem retentar e o aviso sumia no redesenho; (2) programa
  buscava manifesto/pedaço num ÚNICO endereço (o público inalcançável
  do NAT simétrico), sem tentar casa/ajudante/outras fontes, e o erro
  virava 404 mudo; (3) lápide de exclusão viaja no mesmo pacote do
  catálogo, mas governança junta antes do catálogo e a autorização
  era conferida só na chegada — dono ainda desconhecido, lápide
  recusada e item excluído ficava pra sempre. Gêmeo do mesmo item
  com outro tamanho/hash também ficava.
- Correções: download tenta de novo sozinho com backoff e motivo
  visível no card ("Tentando de novo sozinho… <motivo>"), só pausa
  se a pessoa pausar; programa tenta TODAS as fontes/endereços do
  item (catálogo + quadro, casa→direto→ajudante→reserva, furo
  avisado) e erro final diz quantos tentou, último motivo e se há
  ajudante online (502 com texto pra tela, nunca 404 mudo); lápide
  verificada fica guardada e a autorização é conferida na hora de
  usar (ADM/dono), lápide de estranho inerte; apagar remove junto
  gêmeos de mesmo título e mesmo publicador original.
- Testes: cargo 139/139 (novo
  tombstone_arriving_with_catalog_and_twin_delete: lápide+catálogo
  juntos num PC novo somem os dois hashes, estranho não apaga),
  NAT_RELAY_OK (sync+download direto e via relay com hash), JS
  node --check OK, cargo fmt limpo.
- Limite honesto: NAT simétrico dos dois lados sem ajudante
  alcançável online continua sem caminho — agora o download fica
  tentando e dizendo isso, em vez de pausar calado. Prova final é
  no PC da rede móvel do Rafael com a v0.5.22 nos três PCs.

## 2026-12-18 — v0.5.21 (não publicada) — contents vazio + casa primeiro
- Causa provada do 401 do notebook Win7 "pc teste" (data já certa):
  nó novo sem arquivos anuncia contents=[]; o Firebase apaga lista
  vazia e as regras exigiam o campo em hasChildren. PUT descartável
  no quadro real: contents=[] -> 401, contents=[hash] -> 200,
  candidates CGNAT/privado aceitos. Correção: contents opcional em
  firebase/database.rules.json (Rafael cola no console, 1 passo; com
  isso o notebook anuncia mesmo na v0.5.20), leitura do quadro sem
  contents = lista vazia, erro 401 nomeia o campo contents.
- Mesma casa não sincronizava: candidates de casa existiam no
  quadro (mesma /24), mas a sync tentava os públicos primeiro
  (~11s de furo por tentativa inalcançável) e o catálogo velho
  vinha antes do quadro. Agora endereço de casa primeiro
  (sync_address_rank), quadro/casa antes do catálogo local, dedup
  por endereço+node. Regra de firewall só conta se apontar pro exe
  e porta atuais (regra velha virava "Permitido" mentiroso).
- Testes: cargo 138/138, fmt limpo, PRESENCE_OK, NAT_RELAY_OK.
  test_sync.sh falha numa corrida pré-existente (auto-sync adota
  catálogo antes do sync manual; pending_founder_adoption).

## 2026-12-18 — v0.5.20 (não publicada) — anúncio com motivo + ajudante + casa
- Notebook Win7 abriu a v0.5.19 mas não anunciava no quadro; a tela
  só dizia "confira a internet" e o detalhe morria no eprintln
  (GUI sem console). Agora presence_error traz o motivo exato em
  português simples (HTTP recusado = relógio provável, DNS, TLS,
  timeout, proxy) e, com proxy de ambiente, tenta de novo direto.
- Rede é MUNDIAL e descentralizada (Rafael rejeitou relay de
  empresa): PC alcançável sem consentimento ganha convite visível
  na tela Meu PC pra virar ajudante (super peer) — é o caminho do
  PC atrás de NAT simétrico: ele registra no ajudante pra fora e
  o mundo chega por ele. Sem ajudante alcançável online, não há
  caminho — depende de usuários alcançáveis aceitando ajudar.
- Bônus casa: descoberta local estava quebrada (anunciava
  127.0.0.1:7000 e a sincronização automática nunca chamava a
  descoberta). Agora anuncia IP de casa + porta de pares assinado,
  multicast+broadcast na porta 7009 (legado 7001), pacote forjado
  ignorado e sync automática inclui vizinhos de casa.

## 2026-12-18 — v0.5.19 (não publicada) — pacote Windows 7
- Rafael abriu a v0.5.18 num notebook Windows 7: "ponto de entrada
  ProcessPrng não encontrado em bcryptprimitives.dll" — a std
  atual do Rust exige Windows 10+, o programa nem inicia.
- Solução: target x86_64-win7-windows-msvc (tier 3) com nightly +
  `-Z build-std=std` SÓ nesse pacote; workflow portable.yml ganha
  a entrada "Windows 7 x64" gerando db-universal-windows7-x64.zip
  na mesma release. Pacotes Windows comum e Linux seguem no
  stable, intocados. Toolchain antiga (1.77) descartada: as
  dependências atuais pedem rustc novo.
- Atualização: build Win7 (cfg target_vendor="win7") procura o
  asset windows7 na release — nunca troca pelo pacote que não
  abre no PC da pessoa.
- Auditoria pós-Win7: GUI usa só APIs antigas (DwmSetWindowAttribute
  attrs 20/33 falham em silêncio no Win7, retorno ignorado);
  firewall netsh advfirewall e autostart reg.exe existem no Win7;
  TLS é rustls+ring+webpki-roots (sem SChannel); getrandom 0.4.4
  tem backend legado pro target win7 (RtlGenRandom) e o 0.2 usa
  BCryptGenRandom (Vista+); socket2 WSASendMsg é Vista+.
  Único problema real: Get-CimInstance é PowerShell 3+ (Win8+) e o
  Win7 tem PowerShell 2 — script de encerrar cópias extras ganhou
  reserva Get-WmiObject. Seletor/firewall/disco já eram PS2.
- LEIA-ME avisa qual pacote baixar no Windows 7.
- Testes: cargo test --release 136/136; cargo fmt limpo; YAML do
  workflow válido. Local: nightly + build-std compilou a std do
  target win7 até onde deu (core ok); build completo local não
  fechou porque o ring precisa do compilador/headers MSVC, que só
  o runner Windows do GitHub tem — pacote Win7 se prova na
  primeira release/tag (ou workflow_dispatch). Navegador da loja
  no Win7 precisa ser razoavelmente atual (ex.: Firefox ESR).

## 2026-12-18 — v0.5.18 (não publicada) — card Rede largo na tela Meu PC
- Pedido do Rafael com foto: o card REDE era o 5º da grade de
  métricas e caía sozinho numa coluna estreita e alta, texto
  espremido e vazio enorme do lado.
- Grade de métricas fica com 4 cards (RAM, disco, enviando,
  baixando); Rede vira card de largura total logo abaixo, com
  estado, detalhe/endereço/diagnóstico do roteador/caminho
  reserva em linhas confortáveis (máx. 82ch, quebra sem rolagem
  horizontal) e o botão de firewall no topo do card.
- Bloco duplicado "Alcançável da internet" do rodapé da tela
  removido (mesmo estado/detalhe já estavam no card); resultado
  do firewall mora dentro do card. IDs syncValue/syncHint/
  firewallButton/firewallResult preservados.
- Testes: cargo test --release 136/136; node --check no JS da
  UI; conferência estrutural (4 métricas na grade, card Rede
  largo fora dela, IDs únicos). Visual real só no PC do Rafael.

## 2026-12-18 — v0.5.17 (não publicada) — rede real: porta verdadeira, furo, relay WSS, IPv6, versão na tela
- Inclui a v0.5.16 que estava pendente (varredura de importação com
  status/erro na caixa; código curto junto do nick).
- Causa provada da prova real: firewall já permitido, candidate
  público anunciado, mas sonda TCP do CI deu timeout e 28 syncs
  zeraram; STUN/UDP barrado. Hipótese: roteador não preserva a
  porta 7001 e o candidate anunciado (IP via HTTPS + porta chutada)
  estava errado, ou NAT filtra por endereço.
- Porta real: STUN sobre TCP (Cloudflare/Nextcloud/Twilio/Google,
  override DB_UNIVERSAL_TCP_STUN_SERVERS, off desliga) saindo da
  MESMA porta de pares; classifica o NAT (preservada/fixa/
  simétrico/desconhecido, detecta sequencial) e anuncia a porta
  mapeada real. Ordem de confiança: mapeado TCP > STUN UDP > chute
  HTTPS. Tela Meu PC mostra "Diagnóstico do seu roteador: ..." em
  português simples.
- Furo simultâneo: connect da porta de pares, punch_back com
  candidates + portas previstas (+1..+4, só IPv4 público), 4
  rodadas em ~10 s segurando a conversa 4 s; sincronização tenta
  previsão só quando não há relay (com reserva, previsão só atrasa).
- IPv6: candidate global [v6]:porta (sem NAT), listener dual-stack,
  link-local/ULA/documentação fora; override/off por ambiente.
- Relay WSS/443 (reserva que atravessa qualquer NAT): cliente com
  auth assinada (wss-register/connect/accept), teto 512 MiB/sessão,
  frames 64 KiB, candidate wss:<host> só de lista conhecida
  (anti-SSRF; DEFAULT_WSS_RELAYS vazia), ordem direto > super peer
  > WSS. Servidor em relay-cloudflare/ (Worker + Durable Object,
  Ed25519, tetos de bytes/tempo/sessões) com LEIA-ME do dono:
  Cloudflare Free sem cartão, teto diário para até o dia seguinte,
  nunca vira cobrança. Rafael ainda não criou conta/publicou —
  único passo dele pra ativar; sem isso direto/furo/IPv6/super
  peer continuam.
- Versão visível: rodapé "DB Universal v0.5.17" e ao lado do logo
  (app_version no status), além de Minha conta.
- Testes: cargo test 136/136; novo scripts/test_nat_real.sh
  NAT_REAL_OK (porta mapeada 54321 anunciada sem chute, tela
  explica; sync+download só via relay WSS local com hash; IPv6
  [::1] anunciado/usado); regressões PUNCH_OK, PORTMAP_RELAY_OK,
  PRESENCE_OK, NAT_RELAY_OK; node --check worker.js e JS da UI.
  Bugs achados no caminho: frame WS sem flush + fechar sem
  handshake fazia o outro lado ver reset e descartar a resposta;
  relay mudo travava sync (timeout 30 s; registro pinga a cada
  60 s). Erros de sync agora vão pro log (sync_peer_failed).
- Limites honestos: NAT real da operadora, Windows/Defender e IPv6
  real só no PC do Rafael; NAT simétrico não sequencial sem relay
  WSS publicado nem super peer alcançável continua sem caminho
  (erro claro); relay nunca testado contra Cloudflare de verdade;
  cfg(windows) não compilado aqui. NÃO publicada: publicar só com
  aprovação, conferir zip Windows, Rafael atualiza e deixa aberto
  pra prova via CI rodar de novo.

## 2026-12-18 — v0.5.14 (não publicada) — conectar com o mundo + 3 adendos
- Abertura de caminho: UPnP IGD automático (SSDP, descrição só de IP
  privado da rede de casa, sem redirect, SOAP GetExternalIPAddress/
  AddPortMapping/GetSpecificPortMappingEntry/DeletePortMapping;
  mapeia porta de pares TCP+UDP e a do super peer se servindo, só pro
  IP deste PC, confere no roteador antes de anunciar, renova antes de
  vencer, remove ao pausar); NAT-PMP (RFC 6886) e PCP (RFC 6887) como
  reserva, validação de opcode/resultado/porta ecoada/nonce.
  Candidate mapeado confirmado entra primeiro no anúncio; CGNAT
  (100.64/10) nunca é anunciado como público. STUN com diagnóstico
  (motivo quando não descobre). Tela Meu PC/card Rede/rodapé mostram
  veredito: alcançável da internet / provavelmente / só via relay /
  só rede de casa — com motivo (CGNAT explicado: relay é o caminho).
  Botão "Permitir no firewall do Windows" (POST /local/v1/firewall):
  elevação UAC + regra inbound TCP+UDP só pro exe do DB e porta de
  pares. Relay provado ponta a ponta: dois nós atrás de NAT simulado
  (redes de casa diferentes, sem público) sincronizam e baixam só
  pelo super peer. Adversarial: LOCATION/controlURL forjado (internet,
  metadados, hostname, userinfo, HTTPS, outro aparelho) recusado
  antes de conectar; mapeamento só próprio PC/porta do DB.
- Adendo tamanho GTA VI (Windows 208 GB x DB 197 GB): tela agora
  separa tamanho do CONTEÚDO (pasta = soma dos arquivos, repetido
  conta de novo igual Windows) de download_size (fluxo interno);
  detalhe mostra "download de X" quando difere; describe mostra
  contagem arquivos/pastas; erro de leitura de item da pasta não é
  mais ignorado em silêncio (arquivo pulado encolhia a pasta sem
  aviso). Hipótese do caso dele: pasta cresceu/mudou após publicar
  (197 era o publicado) — o apontar de novo agora explica isso.
- Adendo "Apontar de novo": pré-checagem rápida nomes+tamanhos sem
  hashear a pasta inteira; recusa lista o que mudou (cresceu/novo/
  sumiu, com exemplos) e orienta apagar+subir de novo se quer a
  versão nova; mesmo tamanho conteúdo trocado aponta os arquivos;
  arquivo solto confere tamanho antes do hash com os dois tamanhos
  na mensagem; tela avisa que pasta grande demora na conferência.
- Adendo faixa de atualização: update_available só quando o pacote
  DESTA plataforma existe na release; release gerando o zip Windows
  não mostra faixa/botão (update_pending_package; verificação manual
  diz "versão nova a caminho").
- Testes: cargo test 129/129 (novos: UPnP forjado, NAT-PMP/PCP
  gateway simulado + forjados, veredito/CGNAT, regra firewall,
  pasta repetidos+repoint explica mudança, update sem asset
  Windows); novo scripts/test_portmap_relay.sh PORTMAP_RELAY_OK
  (roteador UPnP simulado confere só próprio PC TCP+UDP; dois NAT
  baixam via relay com hash); regressões NAT_RELAY_OK, ORIGINAL_OK,
  ADD_FLOW_OK, PRESENCE_OK, UPDATE_STORAGE_OK; JS node --check OK;
  cargo fmt limpo. NÃO publicado.
- Limites honestos: sandbox bloqueia resposta UDP (NAT-PMP/PCP e
  SSDP provados com gateway simulado em processo, não via socket);
  roteador real, CGNAT da operadora, firewall/UAC e Defender só se
  provam no PC do Rafael; se a operadora dele for CGNAT e não houver
  ajudante alcançável online, continua sem caminho até um super peer
  alcançável entrar (quadro Firebase apresenta, não transporta).

## 2026-12-18 — v0.5.13 (não publicada) — importar em lote + ver dentro/baixar só parte
- Importar em lote (sistema de ROMs do Rafael): bloco na tela
  Adicionar aponta a pasta principal; prévia varre sem publicar
  (itens, bytes, capas casadas/achadas/inválidas, catalogados,
  duplicados prováveis, ignorados) e importar roda em segundo plano
  com progresso/relatório (publicados, já existiam, capas aplicadas,
  erros por item). Capa casa por nome igual (com/sem extensão, caixa
  ignorada), prefere mesma pasta > pasta de capas (capas/cover/boxart/
  images...) > qualquer lugar; categoria pela pasta do caminho, depois
  nome/extensão; modo original padrão, duplicar opcional; duplicado é
  pelo hash (already_existed no add_original) e só completa
  capa/categoria se faltar. Endpoints locais import/preview|run|status.
- Ver dentro e baixar só parte (igual torrent): detalhe de pasta tem
  "Ver arquivos dentro" (POST /local/v1/folder-index): índice vem do
  cabeçalho do fluxo, pedaço a pedaço conferido contra o manifesto
  (local lê daqui; remoto busca só os pedaços do cabeçalho na origem
  via remote_chunk). Tela marca arquivos, mostra total selecionado e
  baixa só os pedaços que encostam nos marcados (hash de cada pedaço
  conferido), gravando na pasta escolhida com pausar/continuar na
  sessão; estado fora do redesenho da tela.
- Bateria anti-invasão focada: varredura nunca segue symlink/junction
  e confere caminho real dentro da raiz canônica; capa disfarçada
  (script renomeado) recusada por magic bytes na prévia e de novo ao
  aplicar; nome ADS/reservado Windows recusado no lote;
  validate_folder_index endurecido (colisão de caixa A.txt/a.txt,
  arquivo/pasta conflitante a + a/b, caminho >1024, total com
  checked_add e teto 16 TiB) e assign_folder_offsets saturando
  (tamanho forjado gigante não estoura/dá a volta); parse_folder_header
  recusa ../, ADS, reservado, absoluto, offset inconsistente e índice
  que não combina com o tamanho do manifesto; tela revalida caminho
  antes de escrever. serve_connection passou a receber &Arc<LocalControl>
  (thread de importação vive além do pedido).
- Testes: cargo test 123/123 (2 novos: lote casa capa/categoria e
  recusa armadilhas + reimportar só duplicado; índice da pasta e
  forjados recusados), novo scripts/test_import_partial.sh
  IMPORT_PARTIAL_OK (HTTP: prévia não publica, importa com capa,
  índice + fatia do arquivo escolhido com hash), regressões
  FOLDER_TRANSFER_DEDUP=OK, ORIGINAL_OK, ADD_FLOW_OK, COVER_OK
  (asserção velha do script corrigida: API pública não expõe
  can_edit_meta desde a auditoria), CATEGORY_OK, PROFILE_OK, JS
  node --check OK, cargo fmt limpo. NÃO publicado; próxima release
  precisa ser v0.5.13 (sai junto com a v0.5.12).
- Limites honestos: baixar só parte exige Chrome/Edge (escolher pasta
  de destino) e a retomada é na sessão (fechar a aba perde o ponto,
  igual ao download comum); lista mostra os primeiros 500 arquivos;
  visual real só no PC do Rafael; junction do Windows não testada
  aqui (symlink Unix testado, canonicalize é a segunda trava).

## 2026-12-18 — v0.5.12 (não publicada) — conquistas paginadas + perfil enxerga o que publicou
- Conquistas: paginação de 48 por página com "Página anterior"/
  "Próxima página" e "Página X de Y · mostrando A–B de N" (antes
  despejava 240 cards de uma vez); busca/filtro/família voltam pra
  página 1; trocar de página rola até o topo da grade.
- Cards "Publicou originalmente"/"Ajuda a guardar" vazios mesmo com
  itens publicados: o registro de catálogo assinado do próprio item
  só nascia ao sincronizar com outro PC (sync_bundle) — quem publicou
  e ainda não sincronizou (NAT do Rafael) tinha perfil vazio.
  Correção em três frentes: registro nasce ao publicar (upload finish
  e original/add) e ao abrir o perfil (GET /local/v1/profile);
  profile_view e métricas mesclam pacotes locais do próprio perfil
  mesmo sem registro (dono original conhecido de outra pessoa, via
  registro mais antigo ou capa assinada, = ajudando a guardar; senão
  publicado por mim), sem duplicar quando o registro existe.
  ensure_local_catalog_records com HashSet (não varre registros por
  pacote).
- Testes: cargo test 121/121 (perfil: publicado sem registro, sem
  duplicar com registro, capa de outro vira ajudando), test_profile.sh
  PROFILE_OK (arquivo-a.zip no perfil sem sincronizar + marcadores da
  paginação), test_original.sh ORIGINAL_OK, JS ok, fmt ok.
  NÃO publicado; próxima release precisa ser v0.5.12.

## 2026-12-18 — v0.5.11 (não publicada) — performance + defesa 2 + troca de exe + ADM
- Performance (números no relatório da bateria, harness em
  target/perf/): catálogo 5.000 itens 104s→142ms, chat 13,4s→29ms,
  sync travado em 401→5.001 itens em 1,3s, download P2P 13→46 MiB/s.
- Defesa 2ª rodada: ver entrada abaixo.
- Atualização com acesso negado (os error 5 no PC do Rafael): retry
  com espera, encerra cópia extra do mesmo exe, pendente aplicado na
  próxima abertura antes da loja, rollback mantido, mensagem de pasta
  protegida. Testes staged_swap_*/apply_pending_*/extra_copy_*.
- ADM não reconhecido: causa era a tela buscar /api/v1/catalog, que
  zera can_delete/can_edit_meta; nova rota local /local/v1/catalog com
  flags (pública continua zerada), selo "Você é o ADM fundador" na
  Biblioteca, posse do registro próprio pela data do manifesto,
  master elegível também em modo conselho. Blindagem: nó com
  atividade (publicou/guardou/chat) nunca adota outro fundador em
  silêncio — fica pending_founder_adoption até confirmação explícita
  da impressão digital (POST /local/v1/sync confirm_founder_adoption).
  Teste impostor_founder_not_adopted_by_node_with_activity.
- cargo test 121/121 esperado (120 + impostor), JS ok, fmt ok.
  NÃO publicado; próxima release precisa ser v0.5.11.

## 2026-12-18 — DEFESA 2ª rodada adversarial (sem subir versão, não publicado)
- Vetores novos: fuzz das portas, replay, relógio torto, disco cheio,
  queda no meio da escrita, edição simultânea, inundação, Firebase.
- GRAVE provado ao vivo e corrigido: `GET ...?content_hash=%1é` entrava
  em panic (fatia de string multibyte) e cada panic vazava o contador
  de conexões — 32 pedidos remotos matavam o nó até reiniciar.
  percent_decode só em bytes + vaga de conexão RAII nos dois listeners
  e no rendezvous; threads de sync/replicação sobrevivem a panic.
- Queda/corrupção: escrita atômica de verdade (tmp único — o fixo fazia
  threads se atropelarem —, fsync arquivo+diretório, reserva ".bak" por
  link duro); leitura de estado recupera do ".bak" e guarda o
  corrompido em ".corrompido-<hora>" em vez de descartar em silêncio
  (créditos/catálogo/chat/governança). Identidade: erro de leitura não
  cria identidade nova por cima; cofre truncado avisa "arquivo
  danificado", não "senha incorreta". Download: pedaço ruim descartado
  sem derrubar a retomada; estado morto reaproveita pedaços bons do
  staging conferindo hash. Upload: disco cheio na parte/finalização
  mantém a sessão pra retomar (UI para e avisa). Temporário de
  réplica/capa morto limpo na abertura.
- Relógio/revisão: capa/perfil/pedido/coleção com revisão absurda
  (u64::MAX travava o dono) ou hora futura extrema recusados;
  tombstone do futuro e banlist com validade infinita recusados.
  Edição simultânea na mesma revisão converge por desempate
  determinístico (revisão, hora, assinatura) em capa/perfil/pedido/
  coleção/catálogo/nota. Replay conferido: chat/recibo/voto/tombstone/
  banlist/governança já eram idempotentes ou por última decisão.
- Inundação: propostas com teto total (2000), cota de categoria por
  proponente (5 abertas), votos ≤256, validade ≤31 dias; histórico/
  tombstones/categorias/perfis com teto; aprovações de moderação ≤64;
  recibo ≤1024 pedaços; persistência da sincronização em lote (1
  gravação por arquivo/rodada, não por registro com trava segurada);
  catálogo inundado não clona tudo por item na vitrine; quadro Firebase
  varrido inteiro (forjado não esconde legítimo atrás dos 1000).
- Testes: 2 novos (audit2_*). Bateria completa no meio de outra frente
  mexendo no mesmo arquivo: 118 passaram, 2 falharam fora desta frente
  (sync_page_paginates_past_the_have_window e
  original_mode_..._duplicate, cache de presença de 5s da outra
  frente). NÃO publicado, versão intacta (0.5.10).
- Residuais: Sybil ainda enche a sala de chat (cota por autor + PoW
  leve) e infla crédito/Pro; banlist antiga ainda vale em nó que nunca
  viu o desbanimento (validade de 10 anos por desenho); tombstone é
  permanente (republicar o mesmo conteúdo continua escondido, sem
  "desapagar"); voto equivocado de ADM (assina sim e não) diverge por
  primeiro-visto; erro de tipo na API local fecha a conexão sem JSON.

## 2026-12-18 — v0.5.10 (não publicada) — conserto do build Windows
- Releases v0.5.8/v0.5.9 saíram só com pacote Linux: job Windows x64
  falhava na etapa Build (v0.5.7 último sucesso). Causa: em
  `gui::spawn_tray` (bandeja do autostart, v0.5.8) a closure da thread
  capturava `waiting` por referência — erro E0373 só no cfg(windows),
  invisível nos testes Linux. Correção: `thread::spawn(move || ...)`.
- Prova local: `cargo check --target x86_64-pc-windows-gnu` numa cópia
  sem o TLS do ureq (ring exige compilador C Windows, ausente aqui;
  no Actions ele existe) — antes reproduzia o E0373, depois passa.
  `cargo test` Linux 111/111 (teste de versão cravava "0.5.8", trocado
  por `env!("CARGO_PKG_VERSION")`). Versão 0.5.10; próxima release
  precisa ser v0.5.10. NÃO publicado.

## 2026-12-18 — v0.5.9 (não publicada) — AUDITORIA adversarial
- Rafael pediu fuçar erros/brechas e se participante malicioso consegue
  acessar o PC de quem está na rede. Três varreduras (HTTP/update,
  assinaturas/governança, créditos/P2P) + correções dos graves/médios.
- INVASÃO DO PC: (1) CSRF no controle local fechado — Origin loopback
  EXATO (127.0.0.1.evil.com não passa), Origin "null" recusado,
  Sec-Fetch-Site cross-site recusado, sem refletir Origin, headers
  nosniff/frame-ancestors; site/arquivo html malicioso não controla
  mais o nó nem publica arquivo do disco. (2) Pasta maliciosa estilo
  Windows ("C:/.../Startup/evil.exe", ".. ", ADS ":", CON/COM1)
  recusada no núcleo e na tela — baixar pasta não grava fora do
  destino. (3) Relay chega como externo (não loopback confiável):
  pausa/rate-limit valem, teto de threads de relay e volume/sessão.
  (4) SSRF: candidate só IP literal, sem loopback/link-local/hostname,
  privado só na mesma /24 de casa. (5) API pública não vaza mais
  caminho local do original nem estado da tela; sem CORS aberto.
- GOVERNANÇA: governança forjada por não-ADM não é mais adotada
  (transição só assinada por master/conselho atual, sem salto de
  sequence); status de proposta (não assinado) não aprova categoria/
  regra nem fecha votação — recontagem de votos elegíveis; posse de
  publicador original por primeira observação local (updated_at=0 não
  rouba capa/categoria/apagar); hex maiúsculo não é outra identidade;
  banlist não bane o master nem vence com issued_at futuro.
- CONTA/CRÉDITOS: restore grava cofre RECIFRADO (antes: segredo em
  claro no arquivo do cofre e conta quebrava na reabertura) e não
  importa consentimentos do backup; recibo de item inventado/fora do
  manifesto não paga; pedido "atendido" exige atendimento assinado +
  item conhecido; crédito de rendezvous não re-paga acumulado por
  hora; poda do extrato consolida saldo e ids pagos (replay não paga).
- ROBUSTEZ/DoS: chunk de réplica com comprimento exato (disco não
  enche além do limite), chunk_size fixo 1 MiB em manifesto/catálogo,
  leituras de peer/Firebase com teto antes de alocar (OOM), upload
  com teto de sessões/expiração/reserva, slowloris com deadline,
  rendezvous com teto de conexões, P2P respeita pausa/horário/teto de
  upload e banido, tetos totais de catálogo/ratings, chat sem
  retrodatação de banido e cota por autor, idade máx. 7 dias.
- ATUALIZAÇÃO: só HTTPS do GitHub (allowlist), hash sha256
  OBRIGATÓRIO, asset por nome exato. RESIDUAL: hash vem da mesma
  release — conta do GitHub comprometida ainda troca o binário;
  assinatura própria com chave embutida é o próximo passo (precisa
  chave do Rafael). Firebase: regras ganharam tetos
  (candidates<=8, contents<=128) — RAFAEL precisa republicar as
  regras no console; sem auth, overwrite de anúncio alheio continua
  possível no quadro (cliente não quarentena mais a vítima).
  RESIDUAIS conhecidos: Sybil ainda infla crédito/Pro/rating (custo
  de identidade é desenho futuro), ADM individual ainda tem poderes
  diretos (banlist/tombstone/chat), primeiro contato adota fundador
  do peer (pin DB_MASTER_PUBLIC_KEY existe), processo local de outro
  usuário do mesmo PC ainda chama /local/v1 (token futuro).
- Testes: cargo 111/111 (novo audit_adversarial_regressions).
  Próxima release: v0.5.9 (aguarda aprovação).

## 2026-12-18 — v0.5.7 (não publicada)
- Categorias (Rafael: faltam muitas): lista inicial de 13 -> 35
  (NES, Game Boy, GBA, GameCube, Wii, Switch, Saturn, Dreamcast,
  PS3/PS5/PSP/PS Vita, Xbox clássico/360/One/Series, fliperama,
  Android, série, anime, curso, documento, foto...). Campo "Pedir
  categoria nova" na tela Adicionar: usuário comum propõe e os ADMs
  votam na Administração (governança existente, proposta assinada
  add_category); ADM/fundador cria direto. Categoria aprovada
  sincroniza assinada pra rede e aparece no seletor/filtro/coleção
  automática; categoria forjada sem aprovação é recusada.
- Pasta gigante de 200 GB não subia (modo duplicar): finalizar
  juntava o fluxo + normalizado + reempacotado (~3x o tamanho em
  disco). Agora finaliza nos próprios pedaços: hash de cada arquivo
  lendo em fluxo, cabeçalho reescrito no lugar (tela reserva o espaço
  do hash), sem cópia extra e memória constante. Erro de espaço em
  GB com saída simples (outro disco ou modo original); progresso
  mostra arquivos e GB. Modo original já era sem cópia.
- "Apagar da rede" (Rafael: onde remove o que publicou?): botão
  vermelho no detalhe do item e na Biblioteca, só pra quem publicou
  ou ADM, com confirmação simples. Tombstone assinado sincroniza:
  some do catálogo pra todo mundo e cópias param de ser servidas;
  arquivo original no PC não é apagado. Dono não-ADM agora também é
  aceito como assinante válido do tombstone na rede.
- Testes: cargo 109/109 (novos: categoria usuário/ADM/sync/forjada,
  apagar dono/ADM/não-dono/sync, pasta esparsa ~300 MB finaliza sem
  cópia extra), JS OK, regressões CATEGORY_OK, FOLDER_TRANSFER_DEDUP,
  ADD_FLOW_OK, ORIGINAL_OK, ADMIN_UI_OK, TOMBSTONE_REGRESSION=OK,
  SYNC_OK, COVER_OK. Não testado no Windows/PC do Rafael nem com
  200 GB reais. Próxima release: v0.5.7 (aguarda aprovação).

## 2026-12-18 — v0.5.6 (não publicada)
- Adicionar em 3 passos (Rafael: "não encontro botão de submeter"):
  escolher/arrastar/colar caminho só PREPARA o item (nome, tamanho,
  modo, "ainda não subiu", Trocar/Remover); passo 2 categoria/capa/
  descrição opcionais; rodapé fixo com botão grande "Subir pra rede"
  desabilitado com o motivo ao lado. Publicar só no botão final, nos
  dois modos (duplicar e original), com trava de clique duplo,
  progresso/pausar/cancelar e sucesso "Arquivo publicado na rede"
  + Ver na loja / Adicionar outro. Novo POST /local/v1/original/prepare
  só descreve (seletor ou caminho), não publica.
- Testes: cargo 106/106 (novo: prepare descreve arquivo/pasta e
  recusa inexistente/vazio), JS OK, test_add_flow.sh ADD_FLOW_OK
  (UI + preparar não publica + botão final publica), ORIGINAL_OK,
  CATEGORY_OK, COVER_OK. Próxima release: v0.5.6.

## 2026-12-18 — v0.5.5 (não publicada)
- Seletor nativo ("Usar o arquivo onde ele está", Meu PC, Apontar de
  novo) não abria na frente no Windows do Rafael: diálogo sem janela
  dona abria atrás do navegador e erro era silencioso ("nenhum arquivo
  escolhido" pra tudo). Correção: dona invisível TopMost + Activate,
  ShowDialog(dona), -EncodedCommand (sem acento/aspa na linha de
  comando), cancelar ≠ não abriu com erro claro na tela, e reserva
  manual sempre visível: campo pra colar caminho (aceita aspas do
  "Copiar como caminho") no Adicionar e no Apontar de novo.
- Filtro de hospedagem por categoria (pedido do Rafael): em Cópias na
  rede, liga/desliga por categoria (todas ligadas por padrão, incl.
  "Sem categoria"), salvo em data/replica-categories.json. Vale pras
  cópias automáticas novas dentro do limite de GB; cópia já guardada
  fora do filtro só é liberada na rodada quando outra cópia conhecida
  existir — cópia única nunca é apagada, tela avisa quantas esperam.
- Testes: cargo 105/105 (novos: script do seletor com dona no topo +
  encoded roundtrip + caminho colado; filtro recusa fora/aceita
  dentro/cópia única preservada/libera com outra cópia), JS OK,
  ORIGINAL_OK, test_replication.sh OK. Próxima release: v0.5.5.
  Seletor na frente no Windows real só se prova no PC do Rafael.

## 2026-12-18 — v0.5.4 (não publicada)
- URGENTE corrigido: atualização v0.5.2→v0.5.3 quebrou no PC do Rafael
  (CMD "Não é possível encontrar o arquivo em lotes", loja fora do ar).
  Causa: ajudante .bat chamado via cmd /C com caminho com espaço
  ("DB Universal") — aspas quebradas, ajudante nunca rodou e o programa
  fechou mesmo assim. Correção: troca síncrona sem .bat/.sh (renomeia o
  exe em uso pra reserva, novo entra, abre esperando a porta liberar);
  qualquer falha desfaz a troca e o programa NÃO fecha. Reserva e
  ajudantes esquecidos são limpos na abertura. Teste com caminho com
  espaços + rollback.
- Opção ao subir item: "Duplicar pro DB" ou "Usar o arquivo onde ele
  está" (sem cópia, estilo torrent; seletor nativo porque o navegador
  não entrega caminho; arrastar continua duplicando). Original registra
  caminho+manifesto (original.json, nunca viaja pra rede), serve
  pedaços lendo da fonte conferindo hash; pasta idem (índice guardado).
  Movido/apagado → indisponível com aviso na Biblioteca + "Apontar de
  novo" (confere hash) + "Duplicar pro DB agora". Biblioteca/Meu PC
  mostram originais e espaço economizado; limite de disco não conta
  originais. Testes: cargo 103/103, test_original.sh ORIGINAL_OK,
  UPDATE_STORAGE_OK, APP_OPEN_OK.
- Próxima release precisa ser v0.5.4. Windows real (renomear exe em
  uso, seletor nativo) só se prova no PC do Rafael. Pra ele AGORA:
  reabrir o DB Universal.exe que já está na pasta (a conta está intacta
  em AppData\Local\DB Universal) e atualizar quando a v0.5.4 sair.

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

## Interface leiga, controle local e instalação fácil (2026-12-17)

Continuação assumida após o fim dos créditos da Manus, a pedido do Rafael: interface natural para leigos, sem publicar nada ainda.

- **Nova tela (`ui/index.html`, arquivo único)**: loja estilo Epic/Steam com cartões por tipo de arquivo e botão grande Baixar (download pela tela, conferido pedaço a pedaço, com pausa/continuação), Minha biblioteca, adicionar arquivo por arrastar-e-soltar ou escolher (com progresso; teto de 512 MB removido na etapa seguinte), barra “Meu PC” (RAM, disco usado/limite, velocidades, Pausar tudo/Continuar, limite de disco com controle deslizante), mini tutorial de 5 passos na primeira abertura (pular/rever), área “Avançado” recolhida, responsivo e offline honesto sem dados fictícios. A tela também é servida pelo núcleo em `http://127.0.0.1:7000/`.
- **Controle local no núcleo (`/local/v1/*`)**: status de recursos (RAM do processo via `/proc` no Linux; `null` honesto onde o sistema não informa, disco da pasta `data/`, total enviado), pausa/retomada reais (bloqueia pedaços HTTP e P2P e a descoberta), limite de disco persistido em `data/local-settings.json` e upload local que prepara o arquivo em `data/library/<hash>/`, entra no catálogo na hora e volta nas próximas aberturas. Proteções: só loopback, `Host` local e origem local/arquivo. A API pública `/api/v1/*` segue somente leitura e assinada (escrita = 405); catálogo/manifest/pedaços aceitam `?content_hash=` para os arquivos adicionados.
- **Instalação leiga**: fluxo “baixar → abrir → criar senha → pronto” (primeiro arquivo de boas-vindas automático, sem precisar escolher arquivo), instaladores de um clique que criam atalho (`portable/Instalar-DB-Universal.bat` no Windows, `portable/Instalar-DB-Universal.sh` no Linux), mensagens simples em português e loja abrindo sozinha no navegador. README e `portable/LEIA-ME.md` reescritos em linguagem simples.
- **Guardiões**: `data/`, `*.vault` e `local-settings.json` entraram nas listas de arquivos sensíveis/exportação.
- **Testes**: novos testes unitários de controle local e `scripts/test_local_control.sh` (tela embutida, status, origem externa recusada, pausa bloqueia pedaço, limite persiste, upload entra no catálogo e baixa pelo hash, API pública segue 405). Contagens exatas na entrega ao Rafael.
- **Não testado**: Windows e macOS reais (instalador/atalho e RAM), navegador real do usuário final, rede com vários computadores.
- **Pendências conscientes**: juntar catálogos de vários peers, pacote macOS.

## Sem limite de tamanho pela tela + notas e downloads (2026-12-17)

Pedido do Rafael ao ver o teto de 512 MB ("se eu quiser colocar um arquivo de 1 tera não dá?") e acréscimo de notas/contagem estilo Epic/Steam. Nada publicado ainda.

- **Upload em partes, sem teto artificial**: `POST /local/v1/upload/begin|part|finish|cancel` + `GET /local/v1/upload/status`. A tela envia partes de 8 MiB (`file.slice`), com progresso real, pausar/continuar/cancelar; parte interrompida não é aplicada e a retomada usa o `received` do núcleo. Os pedaços já nascem como arquivos de chunk no staging (`data/inbox/<id>/package/chunks/`), com hash de conteúdo incremental: pico de disco = tamanho do arquivo (1x) e memória constante nos dois lados. Cancelar limpa o staging; staging de execução anterior é limpo na abertura (retomada entre reinícios do programa não é prometida). O limite real é o espaço livre em disco (medido via `statvfs` no Unix e `GetDiskFreeSpaceExW` no Windows) e o limite escolhido em "Meu PC" — a tela e o núcleo avisam antes, em linguagem simples. Envio antigo em uma requisição continua aceito, também sem teto, mas usa o dobro de disco no processo.
- **Preparo em fluxo**: `pack`, `make_manifest` e `verify_file` não leem mais o arquivo inteiro na memória (antes um arquivo de 1 TB estouraria a RAM no preparo). Manifesto de 1 TB tem ~1 milhão de hashes de chunk — funciona, mas é um JSON grande (dezenas de MB).
- **Download pela tela**: Chrome/Edge gravam direto no disco pedaço a pedaço (File System Access, `showSaveFilePicker`), com pausa mantendo o arquivo aberto; navegadores sem o recurso juntam na memória e a tela avisa antes em arquivo grande, sugerindo Chrome/Edge. Conferência de hash por pedaço mantida nos dois caminhos.
- **Notas estilo loja**: média em estrelas, quantas pessoas avaliaram e "Sua nota" clicável no cartão; ordenação por melhor avaliados e mais baixados. Uma avaliação por identidade e arquivo, trocável, assinada com Ed25519 pela identidade do nó (`db-rating/1`), persistida em `data/local-stats.json` e exposta no catálogo (`rating_average`, `rating_count`, `my_rating`). Assinatura inválida é descartada na leitura — nota forjada não entra na média. Compartilhar avaliações entre peers ainda não existe; o formato assinado já permite.
- **Contagem de downloads honesta**: `downloads` = `downloads_local` (concluídos nesta tela, via `POST /local/v1/download-complete`) + `downloads_served` (servidos por completo a um peer, HTTP não-loopback ou P2P, contados só quando o peer recebeu todos os pedaços; repetidos/retomada não duplicam). Rotulado na tela como "downloads neste computador", com o detalhamento no título do cartão. Não é total global da rede.
- **Guardiões**: `local-stats.json` entrou nas listas de exportação/auditoria.
- **Testes**: `cargo test` 62/62 (3 novos: nota assinada/trocável/média/forjada rejeitada, contagem local+servida, `pack` em fluxo igual ao manifesto em memória). `scripts/test_local_control.sh` agora usa o binário release (o de debug é lento demais no SHA-256 para arquivo grande) e cobre de ponta a ponta: avaliar/mudar nota, download local contado, cancelamento limpando staging, arquivo de **600 MiB** enviado em partes com queda simulada no meio de uma parte e retomada, hash final conferido, download de volta pedaço a pedaço com hash conferido e RAM do servidor abaixo de 256 MB — `BIG_UPLOAD_RATING_DOWNLOADS=OK`, `LOCAL_CONTROL_REGRESSION=OK`.
- **Limites reais restantes**: espaço livre em disco (e o limite escolhido); navegador sem File System Access junta o download na memória; o montador P2P entre peers continua com teto de 64 MiB/1.000.000 de chunks por montagem (arquivo gigante entra e sai pela tela deste nó, mas peer baixando via protocolo P2P ainda esbarra nesse teto — próximo passo se o Rafael quiser); catálogo continua sendo o do nó conectado.

## P2P gigante + pastas + créditos (2026-12-17)

Pedido do Rafael na sequência da interface loja. Nada publicado ainda (aguardando aprovação).

- **Montador P2P sem teto de bytes**: chunks aceitos vão direto pro staging em disco (`<estado>.part`, esparso, na posição do chunk), estado JSON guarda só índice→tamanho; memória constante pra arquivo de 1 TiB. Retomada confere o hash de cada chunk do staging antes de confiar; estado legado com dados embutidos continua lido e migrado. Estado salvo a cada 64 chunks. Finalização verifica hash final em fluxo e move o staging pro destino. Teto de chunks subiu pra 2.097.152 (folga pra 2 TiB com chunk de 1 MiB) como proteção contra manifesto abusivo; manifesto grande (1 TiB ≈ 70 MB de hashes) trafega em frame próprio de até 192 MiB só nas rotas de manifesto/status — os demais quadros seguem em 8 MiB. Antes de baixar, recusa com erro claro se não couber no disco livre ou no limite de "Meu PC".
- **Dedup**: antes de pedir ao peer, chunks já guardados na biblioteca local (`data/library`, `library`) entram no staging conferidos por hash — arquivo igual em outra pasta não viaja de novo.
- **Pasta como item único (DBFOLDER/1)**: fluxo determinístico = índice (caminho, tamanho, hash de cada arquivo; subpasta vazia e arquivo vazio incluídos) + bytes em ordem, empacotado nos mesmos chunks. Arquivo grande começa em fronteira de chunk (padding) pra dedup valer. `pack` aceita pasta; download (P2P/HTTP) e `assemble` restauram a pasta conferindo hash por arquivo; caminho malicioso (`../`, absoluto, repetido) é rejeitado antes de escrever. Na tela: escolher pasta (`webkitdirectory`) ou arrastar pasta sobe inteira como um item (o núcleo confere caminhos e calcula os hashes no finish); baixar restaura dentro da pasta escolhida (Chrome/Edge) ou salva `.dbfolder` nos outros navegadores. Cartão mostra 📁 Pasta (`kind` no manifesto/catálogo).
- **Créditos (prioridade, sem valor monetário)**: ganha 1 crédito por pedaço de 1 MiB servido a peer (único por sessão/peer/chunk na janela de 1h; replay do lançamento não duplica), gasta 1 por pedaço baixado (até o saldo). Sem saldo = fila lenta (250 ms/pedaço na tela), nunca bloqueio. Lançamentos assinados Ed25519 (`db-credit/1`) em `data/local-stats.json`, assinatura inválida fora do saldo, extrato dos últimos 500. Endpoints locais `GET /local/v1/credits` e `POST /local/v1/download-plan`; tela "Meus créditos" com saldo, extrato e explicação + passo no mini tutorial. Honesto: o crédito é local deste nó (quem assina é o próprio nó ao servir; o peer confere o hash do pedaço, mas não há ainda recibo assinado pelo peer nem saldo compartilhado entre computadores).
- **Testes**: `cargo test` 66/66 (novos: montador em disco >64 MiB com retomada/adulterado, pasta ida e volta + malicioso, dedup prefill, créditos ganhar/gastar/fila lenta/replay/forjado). Scripts: `test_p2p_big.sh` (200 MiB entre processos com retomada de staging parcial) `P2P_BIG_TRANSFER=OK`; `test_folder.sh` (pasta entre processos + dedup) `FOLDER_TRANSFER_DEDUP=OK`; regressões `LOCAL_CONTROL`, `API_READONLY`, `P2P_RESUME`, `P2P_FAILOVER`, `P2P_AUDIT`, `PHASE5`, `PHASE7_GUARDS`, `ACCOUNT`, export safety e auditoria estática OK. `test_phase6_discovery` segue falhando neste ambiente como antes (pré-existente).
- **Limites reais restantes**: manifesto de 1 TiB mora na RAM (~70 MB, nunca o arquivo); crédito ainda é local, sem recibo do peer; pasta com muitos arquivos pequenos tem padding só antes de arquivo grande; Windows/macOS reais e navegador real não testados.

## Área de doação pro criador (2026-12-17)

Pedido do Rafael: doação voluntária via Pix, separada dos créditos da rede. Nada publicado ainda (aguardando aprovação).

- **Mensagem ao abrir**: toda vez que o DB abre, aparece um aviso discreto e fácil de fechar ("Agora não" ou clique fora) explicando que o DB é gratuito e feito por uma pessoa só, pedindo doação de qualquer valor via Pix com o **nick na descrição**. Botões: copiar chave Pix, mostrar QR code, "Já doei". Não trava o uso; na primeira abertura aparece depois do mini tutorial.
- **"Já doei"**: a pessoa informa o nick; fica registrado neste PC (`localStorage`, `db-universal-doador-nick`) e a mensagem para de aparecer. Rafael confere os nicks nas doações recebidas.
- **Seção "💛 Apoiar o criador"** na tela (link no menu): chave Pix visível, copiar chave, copiar Pix copia-e-cola, QR code, formulário "Já doei" e lista de apoiadores confirmados (`SUPPORTERS` em `ui/index.html`, vazio por enquanto).
- **Pix**: chave aleatória `3ab619ff-209d-4017-bc3f-e36bd4ee7624` (corrigida pelo Rafael; a primeira chave informada estava errada e foi removida de todos os arquivos). Payload BR Code estático sem valor fixo (quem doa escolhe o valor no banco), CRC16 conferido; QR (versão 8-M) gerado do payload e embutido como SVG na tela — sem biblioteca externa, funciona offline.
- **`APOIADORES.md`** no repo: lista de nicks e o passo a passo pro Rafael atualizar a lista e o `SUPPORTERS` da tela a cada nova versão publicada.
- **Tutorial**: novo passo explicando doação voluntária separada dos créditos.
- **Testes**: `scripts/test_donation.py` (`DONATION_PIX_OK`: chave, payload, CRC16, sem valor fixo, modal/botões/localStorage presentes, QR SVG presente); matriz do QR embutido conferida célula a célula contra o payload; JS validado com Node; `cargo test` 66/66; `API_READONLY_REGRESSION=OK`.
- **Não testado**: pagamento Pix real com o QR (Rafael confere escaneando com o app do banco antes de publicar), navegador real.

## Tela de administração e votação (2026-12-17)

Pedido do Rafael: vitrine leiga da governança que já existia no núcleo. Nada publicado ainda (aguardando aprovação).

- **Área "Administração"** na tela (link no menu + passo no mini tutorial): quem é o ADM master fundador, ADMs do conselho, quórum atual, regra vigente, explicação curta de como funciona, propostas com prazo e placar, votar a favor/contra com um clique e histórico de decisões. Usuário comum vê tudo (transparência), mas não cria proposta nem vota — a tela explica sem termo técnico e o núcleo rejeita com mensagem simples em português.
- **Propostas pela tela**: adicionar ADM, remover ADM (derrubar ADM só por votação com quórum; o master fundador não pode ser removido), despublicar item do catálogo (tombstone assinado; sai da vitrine e do download neste nó, arquivo não é apagado) e mudar regra/quórum. Quem propõe já vota a favor (assinado). Aplica automaticamente quando atinge o quórum; sem quórum nada muda; votos contra suficientes rejeitam; prazo vencido fecha a proposta. Tudo registrado no histórico com placar.
- **Modos**: fundador (só o master decide, monta o conselho) → conselho ativado pelo master com pelo menos 2 ADMs além dele (ele entra no conselho junto se ainda não estiver; quórum padrão = total − 1). Remoção que deixaria o conselho abaixo de 3 ou do quórum é barrada com explicação.
- **Núcleo**: estado assinado em `data/admin-governance.json` (`db-admin/1`: governança do conselho existente + propostas/votos/decisões/tombstones Ed25519; arquivo adulterado é ignorado na leitura, não vira decisão). Endpoints locais `GET /local/v1/admin`, `POST /local/v1/admin/propose|vote|activate` (só loopback, como o resto do controle local; API pública segue somente leitura, escrita = 405). Guardiões de exportação agora bloqueiam `admin-governance.json`.
- **Testes**: `cargo test` 67/67 (novo: conselho completo — montar, ativar, remover ADM só com quórum, sem quórum não aplica, usuário comum não vota, voto duplicado e forjado rejeitados, mudar quórum, despublicar sai do catálogo); `scripts/test_admin.sh` `ADMIN_UI_OK` (tela, origem externa 403, API 405, fundador adiciona ADM e despublica via HTTP, estado persistido). Regressões OK: `LOCAL_CONTROL`, `API_READONLY`, `GOVERNANCE_QUORUM`, `NETWORK_GOVERNANCE`, `PROPOSAL`, `TOMBSTONE`, `ACCOUNT`, `PHASE7_GUARDS`. JS validado com Node.
- **Limites honestos**: propostas/votos/decisões ainda são locais deste computador — propagar a votação entre os PCs da rede (cada ADM votando no seu PC) é o próximo passo; hoje os outros ADMs precisam votar neste nó/estado. Nome do master aparece como chave curta (sem cadastro de nome ainda). Navegador real e Windows/macOS não testados. `check_export_safety.sh` acusa `node-identity.json`/`peers.json` pré-existentes na raiz da árvore de trabalho (não são desta entrega).

## Servidores de encontro e super peers (2026-12-17)

Pedido do Rafael: o coração da rede — ligar PCs pela internet com vários servidores reserva, e os próprios computadores virando servidores de encontro (servidor fixo só como bootstrap). Nada publicado ainda (aguardando aprovação).

- **Protocolo de encontro**: nó se registra com anúncio assinado Ed25519 (`db-rendezvous/1`: node_id, chave pública, endereços candidatos, hashes que guarda, capacidade de super peer + região, validade ≤10 min) num servidor de encontro via TCP; quem quer baixar consulta por conteúdo e recebe candidatos (endereço observado pelo servidor primeiro), conferindo assinatura/validade de cada anúncio. Servidor não guarda arquivos nem decide nada; anúncio forjado/expirado é recusado. Tentativa de furar o NAT (pacotes UDP) antes da conexão TCP direta; download aceita o destino `rendezvous` (`download rendezvous`) e o comando `rendezvous-peers` lista quem está na rede.
- **Servidor no próprio binário**: `db-fase0 rendezvous --bind 0.0.0.0:7002` — leve, só memória, sem identidade, anti-abuso (teto por IP/minuto, tamanho, expiração, máximo de peers). Qualquer pessoa roda um.
- **Reserva e failover**: lista de servidores configurável (tela + `data/local-settings.json` + `DB_RENDEZVOUS_SERVERS`); nó se registra em todos ao mesmo tempo a cada minuto (pausado não anuncia), consulta ordenada por latência medida com failover pro próximo. Padrões são placeholders `.exemplo` claros — **não existe servidor público ainda**; README documenta como subir o primeiro (PC com porta 7002/TCP aberta ou VPS) e trocar a lista.
- **Super peers (desenho do Rafael)**: PC alcançável anuncia capacidade assinada; super peers descobertos entram na lista dos outros (PC apresenta PC). Eleição/escolha por latência medida, cobertura de região e carga; necessidade conforme tamanho da rede (`desired_rendezvous_servers`). Consentimento: tela pergunta "Seu computador pode ajudar a ligar a rede e você ganha créditos. Aceita?" só quando a rede precisa e a pessoa ainda não respondeu; nunca liga sem aceite; pausa do "Meu PC" derruba o papel. Crédito: 1 a cada 10 apresentações, lançamento assinado/idempotente no sistema de créditos existente. Derrubada graciosa: com servidores de sobra (dobro do necessário) ou saída manual, transfere registros conhecidos pros outros servidores, avisa na tela e para de anunciar como servidor.
- **Tela**: área "Servidores de encontro" (menu + passo no tutorial) em linguagem simples — lista com estado online/caiu, latência e computadores conhecidos; adicionar/remover/testar; pergunta de consentimento; estado do papel, apresentações e botão de sair. Endpoints locais `GET/POST /local/v1/rendezvous` (só loopback; API pública segue somente leitura, 405).
- **Testes**: `cargo test` 71/71 (novos: registro/consulta/expiração/forjado, failover entre servidores de verdade, eleição por latência/região/necessidade, consentimento liga/desliga + crédito sem duplicar + derrubada graciosa); `scripts/test_rendezvous.sh` `RENDEZVOUS_OK` (bootstrap do binário, failover com servidor morto na lista, dois nós se achando e transferindo arquivo conferido, tela/endpoint, super peer liga/sai pela tela, origem externa 403, API 405). JS validado com Node.
- **Limites honestos**: NAT simétrico/CGNAT pode exigir relay (não existe ainda); endereço observado é dica não assinada (identidade é conferida no handshake P2P); região é declarada, não verificada; crédito de super peer é local como o resto dos créditos (sem recibo do peer); Windows/macOS e NAT real de operadora não testados; nenhum servidor público no ar.
- **Firebase Spark como bootstrap (ideia do Rafael)**: URL `https://…firebaseio.com`/`…firebasedatabase.app` entra na mesma lista de servidores de encontro (adicionar/remover/testar na tela; vários projetos de voluntários = vários bootstraps). Transporte REST no Realtime Database: `PUT /rendezvous/<node_id>.json` (anúncio assinado) e leitura sob demanda de `/rendezvous.json` (sem conexão permanente, respeitando o limite de conexões do Spark), filtrando por conteúdo no nó. Cliente HTTPS via `ureq` (rustls).
- **Segurança anti-engraçadinho**: regras prontas em `firebase/database.rules.json` (raiz fechada; leitura só do quadro; escrita só no caminho do próprio `node_id`, formato/tamanhos/expiração ≤10 min validados, sem campo extra, sem escrita em massa, anúncio vivo alheio não apaga; expirado qualquer um limpa) + passo a passo no console, App Check em monitoramento e alertas em `firebase/LEIA-ME.md` (sem cartão). No nó: assinatura Ed25519 + **nonce** + **prova de trabalho leve** (12 bits, milhares de hashes — flood custa, PC fraco nem sente) + expiração curta conferidos em todo anúncio; caminho alheio ignorado; **quarentena local** de `node_id` abusivo (3 anúncios inválidos → 5 min ignorado); **lista de banidos assinada pela governança** (`data/banlist.json`, validada, servida em `/api/v1/banlist` pra propagar; lista adulterada não vale).
- **Testes Firebase**: mock local do RTDB (PUT/GET) sem rede externa; forjado/expirado/caminho alheio/banido/flood-quarentena ignorados — 2 testes novos.
- **Limites honestos**: Spark = 100 conexões simultâneas, 1 GB guardado, 10 GB/mês de download (conferir no console); quadro é público (endereços candidatos e hashes visíveis — arquivos nunca passam pelo Firebase); App Check forçado quebraria cliente REST sem atestação, por isso monitoramento primeiro; nenhum projeto Firebase real criado ainda (Rafael cria com o passo a passo).

## Capa de verdade na loja (2026-12-17)

Pedido do Rafael: cartão estilo Steam/Epic com imagem de capa, em vez de só fundo colorido + ícone. Nada publicado ainda (aguardando aprovação).

- **Ao subir arquivo/pasta**: painel "Capa e descrição (opcional)" na área Adicionar — escolher imagem JPG/PNG/WebP com prévia antes de confirmar, descrição curta (≤500 caracteres); a tela reduz/comprime pra ~800px de largura no navegador (canvas) antes de enviar e a capa entra junto do próximo item adicionado. Sem capa, mantém fundo colorido + ícone.
- **Metadados assinados** (`db-item-meta/1`, Ed25519, `item-meta.json` no pacote): descrição + hash/tipo/tamanho da capa + revisão, assinados por quem publicou. Capa é conteúdo endereçado por hash (pacote próprio `kind=cover` na biblioteca, fora da vitrine, dedup por hash); catálogo entrega `description`, `cover_hash`, `cover_url`, `can_edit_meta`, `meta_revision`. `GET /api/v1/item-meta` entrega o registro assinado e `GET /api/v1/cover` entrega os bytes conferidos por hash + tipo real a cada leitura; capa também baixa pelos chunks endereçados existentes.
- **Outro nó**: `POST /local/v1/item-meta/import` recebe registro + bytes da capa conferindo assinatura, hash, tipo real e revisão (versão antiga ou de outro publicador não substitui); depois disso o cartão dele mostra capa e descrição. Sincronização automática de metadados entre PCs ainda não existe (mesmo limite de votos/créditos locais) — importação é o caminho atual.
- **Editar depois**: botão "Editar capa e descrição" no cartão (só quem publicou; núcleo rejeita outro publicador), modal com prévia, trocar/remover capa, nova revisão assinada a cada edição. Despublicar (tombstone) tira item, capa e metadados da vitrine e das rotas públicas.
- **Segurança**: tipo real por magic bytes + fim de arquivo (JPG/PNG/WebP; PNG com teto de 4096px), teto de 2 MB, script/código embutido recusado, arquivo disfarçado recusado; capa servida com content-type conferido, `X-Content-Type-Options: nosniff`, CSP `sandbox` e disposição inline; tela com CSP própria (imagem só deste computador/blob/data, sem URL externa — capa mora na rede).
- **Testes**: `cargo test` 75/75 (novos: validação de imagem disfarçado/script/oversized, publicar com capa, sem capa mantém visual, editar revisão 2, importar em outro nó, forjado/versão antiga/outro publicador recusados, capa adulterada no disco não servida); `scripts/test_cover.sh` `COVER_OK` (dois nós via HTTP: publicar, editar, importar, disfarçado 400, adulterado 404, tombstone tira capa, API 405, CSP/nosniff); JS validado com Node; regressões `LOCAL_CONTROL`, `API_READONLY`, `ADMIN_UI`, `FOLDER_TRANSFER_DEDUP`, `RENDEZVOUS`, doação OK.
- **Limites honestos**: sem registro global de autoria do item — quem define os metadados primeiro neste nó é o publicador deles (importação de outro publicador é recusada); metadados não propagam sozinhos entre PCs ainda; validação de imagem é por magic bytes/estrutura, sem decodificar pixels no núcleo (a tela decodifica ao reduzir); navegador real e Windows/macOS não testados.

## Chat geral + chat de ADMs + moderação (2026-12-17)

Pedido do Rafael: chat geral e de ADMs, com moderação (apagar mensagem ofensiva, silenciar, banir do chat). Nada publicado ainda (aguardando aprovação).

- **Chat geral**: mensagens assinadas Ed25519 (`db-chat/1`: nick, sala, hora, nonce, prova de trabalho leve de 10 bits), histórico local em `data/chat.json` (últimas 500 por sala, ordenação por hora com tolerância de relógio de 5 min, deduplicação por id assinado). Sem servidor central: cada nó sincroniza puxando dos peers conhecidos (catálogo local + servidores de encontro) a cada minuto e pelo botão "Buscar mensagens novas", via `GET /api/v1/chat` (API pública segue somente leitura, escrita = 405). Mensagem forjada/adulterada/duplicada é ignorada. Nick fica salvo nos ajustes locais e vai assinado em cada mensagem (nick é auto-declarado; o `#abc123` ao lado identifica a identidade).
- **Chat de ADMs cifrado**: texto em XChaCha20-Poly1305 com chave de mensagem aleatória embrulhada pra cada ADM/master via X25519 derivado da identidade Ed25519 (Edwards→Montgomery, nova dependência direta `curve25519-dalek`, já presente na árvore). Usuário comum não posta, não vê a aba, o endpoint local não entrega o conteúdo, a sincronização da sala (`GET /api/v1/chat-adms`) exige pedido assinado por ADM com hora fresca (sem isso, 403) e o pacote público nunca carrega a sala. Quem entra no conselho depois não lê mensagens anteriores à entrada (não estava nos destinatários) — limite honesto do desenho.
- **Avisos oficiais**: só ADM/master publica; o mais recente fica fixado no topo do chat e da loja.
- **Anti-spam**: máximo 10 mensagens/minuto por identidade (postar e receber), texto até 1000 caracteres, prova de trabalho leve por mensagem, silenciar local ("silenciar pra mim", só neste PC) e banido geral da rede (banlist da governança) não posta nem é exibido.
- **Moderação** (`db-chat-mod/1`, assinada, propaga no mesmo gossip): ADM apaga mensagem (some da tela de quem recebe, com marca discreta "mensagem removida pela moderação"), silencia temporário (1h/1 dia na tela, até 30 dias no núcleo) e bane do chat. **Banimento do chat é separado do banimento geral**: banido do chat não posta (os nós ignoram), mas continua baixando e usando o DB. Banimento permanente exige o master sozinho OU aprovações assinadas de ADMs atingindo o quórum do conselho (aprovações se somam no gossip; enquanto não atinge, fica "aguardando quórum" no histórico). Desbanir/tirar silêncio também é registro assinado. Master fundador não pode ser silenciado/banido do chat. Histórico de moderação visível pros ADMs (transparência), com botão de aprovar banimento pendente.
- **Tela**: área "💬 Chat" no menu + passo no tutorial; abas Geral/ADMs (ADMs só aparece pra ADM), enviar com Enter, nick + hora, aviso fixado, balões com opções de moderação pro ADM (apagar/silenciar 1h/1 dia/banir) e silenciar local pra todo mundo. Endpoints locais `GET/POST /local/v1/chat`, `POST /local/v1/chat/moderate|approve|mute-local|sync` (só loopback). Guardiões de exportação agora bloqueiam `chat.json`.
- **Testes**: `cargo test` 78/78 (3 novos: gossip geral + forjada/duplicada/flood/aviso, sala de ADMs cifrada com comum sem ler/postar, moderação apagar/silenciar com volta após prazo/banimento com quórum/desbanir/baixar banido); novo `scripts/test_chat.sh` `CHAT_OK` (dois nós via HTTP: gossip, aviso fixado, sala cifrada, moderação propagando, API 405, sala de ADMs sem assinatura 403); JS validado com Node; regressões `LOCAL_CONTROL`, `API_READONLY`, `ADMIN_UI`, `RENDEZVOUS`, `COVER`, doação OK.
- **Limites honestos**: autoridade de ADM/moderação vale conforme a governança conhecida por cada nó — propagação automática da governança entre PCs continua sendo o próximo passo (no teste HTTP os dois nós compartilham o mesmo `admin-governance.json`); apagar mensagem esconde na exibição de quem recebe a moderação, não apaga cópia que alguém já guardou fora do programa; gossip é puxado dos peers conhecidos (sem peer alcançável, mensagem nova não chega até sincronizar); histórico é janela local de 500/sala, não arquivo eterno; navegador real e Windows/macOS não testados.

## Sincronização automática entre computadores (2026-12-17)

Pedido do Rafael: acabar com o limite "ainda local" repetido nas entregas anteriores. Nada publicado ainda (aguardando aprovação).

- **Gossip assinado incremental**: a cada minuto (primeira rodada ~15s após abrir) cada nó puxa dos peers conhecidos (catálogo local + servidores de encontro/super peers; Firebase só apresenta) `GET /api/v1/sync?have=<resumos>` e recebe só os registros que ainda não tem (digest por registro: governança, proposta, decisão, tombstone, item de catálogo, capa/descrição, banidos, chat, recibo, nota). Tetos por pacote (catálogo/propostas 200, recibos/notas 1000, capas 4 MiB, pacote 12 MiB), pausa do "Meu PC" vale pros dois lados, nó que manda ≥5 registros inválidos por pacote acumula quarentena local, banido é ignorado. API pública segue somente leitura (escrita = 405); assinatura da resposta agora cobre o caminho completo com query.
- **Governança**: estado do conselho, propostas, votos, decisões e tombstones se propagam; ADM vota no PC dele e o voto chega nos outros; quórum atingido é aplicado por um ADM local (assina a nova governança) e o resultado se espalha; usuário comum recebe aplicado. Versão antiga (sequência menor) ignorada, conflito de mesma sequência vale a assinada pelo master, forjado/sem elegibilidade rejeitado e contado. Fundador: nó virgem adota a governança no primeiro contato manual (`POST /local/v1/sync` com endereço) — confiança no primeiro contato; `DB_MASTER_PUBLIC_KEY` trava o fundador (só governança desse master é adotada). Nó já estabelecido nunca troca de fundador.
- **Catálogo + capas**: item vira registro assinado `db-catalog/1` (`data/catalog-records.json`); item de outro computador aparece na loja marcado "🌐 Na rede" com capa/descrição (metadados em `data/item-metas.json`, revisão maior do mesmo publicador vence), baixar busca manifesto/pedaços na origem conferindo hash/merkle contra o registro assinado. Tombstone propagado some da loja de todos. Notas assinadas também sincronizam.
- **Banidos**: proposta nova `ban_user`/`unban_user` na Administração (votação com quórum; master não pode ser banido) gera lista assinada `data/banlist.json` que propaga no gossip e só vale assinada por master/ADM conhecido; chat e sincronização ignoram banido. Moderação do chat segue no mesmo pacote (sala de ADMs continua pelo pedido assinado separado).
- **Créditos com recibo**: servir pedaço não credita mais sozinho. Quem recebe assina recibo `db-credit-receipt/1` (download pela tela via origem e download P2P por linha de comando geram recibo; id determinístico por servidor+recebedor+item+pedaços+hora — replay/retomada não duplica), o recibo viaja no gossip (inclusive repassado por terceiros) e quem serviu ganha com a origem no extrato, verificável por qualquer um. Crédito de super peer (apresentações) continua como antes.
- **Tela**: medidor "Rede" no Meu PC — "✓ Rede sincronizada" / "↻ Sincronizando…" / última sincronização; item da rede no cartão; biblioteca só com itens locais; banir/desbanir na Administração; origem do recibo no extrato de créditos.
- **Testes**: `cargo test` 80/80 (2 novos: três nós convergindo — adoção de governança, item+capa remotos, voto em outro PC aplicando banimento, nó que entra depois pegando o estado, tombstone sumindo, incremental vazio; recibo válido/forjado/replay, pacote com lixo contado, outra rede não toma nó estabelecido; teste de créditos refeito pro fluxo de recibo). Novo `scripts/test_sync.sh` `SYNC_OK` (3 nós via HTTP de verdade). Regressões OK: `LOCAL_CONTROL`, `API_READONLY`, `ADMIN_UI`, `CHAT`, `COVER`, `RENDEZVOUS`, `NETWORK_GOVERNANCE`, `PROPOSAL`, `TOMBSTONE`, `PHASE7_GUARDS`, doação. JS validado com Node; `cargo fmt --check` limpo.
- **Limites honestos**: primeiro contato é confiança (sem fundador travado, o primeiro peer sincronizado manualmente define a rede pra um nó virgem); quórum só é aplicado/assinado por um ADM — se nenhum ADM estiver online, a aplicação espera o próximo ADM sincronizar; item da rede baixa da origem conhecida (se ela sair do ar, item continua na vitrine mas o download espera ela voltar ou outra fonte — distribuição automática de cópias é a próxima frente); recibo do download HTTP por linha de comando (fallback sem P2P) ainda não é gerado; NAT real, Windows/macOS e navegador real não testados.

## Distribuição automática de cópias + backup da identidade (2026-12-17)

Pedido do Rafael: continuar — item raro/quente espalhando cópias antes do download e botão de guardar cópia da conta. Nada publicado ainda (aguardando aprovação).

- **Sinais e meta adaptativa**: fontes contadas pelos registros assinados de catálogo de cada computador que guarda o item (válidos por 30 dias sem novo sinal; sincronização agora guarda um registro por guardião, não um por item) + demanda observada (downloads vistos + recebedores distintos nos recibos assinados sincronizados). Meta: raro mira 3 cópias; demanda ≥10 mira 5, ≥50 mira 8, ≥200 mira 12 (teto). Cartão da loja mostra "Cópias na rede: X computador(es) guardam este item (meta Y)".
- **Consentimento e limites**: área "Cópias na rede" com ajuste "Ajudar a rede guardando cópias" e limite em GB só pras cópias; sem aceite explícito nenhuma cópia automática entra. Rodada automática a cada ~5 min (e botão manual) respeita pausa do "Meu PC", limite das cópias, limite geral de disco e espaço livre (reserva de 16 MB), teto de 3 itens/1 GiB por rodada, raro primeiro/depois quente/menor. Quem aceitou puxa a cópia da melhor fonte conhecida (endereço, outro PC, mais recente) — ninguém empurra arquivo pra PC alheio. Cópia conferida por hash de cada pedaço, conteúdo inteiro e merkle antes de entrar em `data/library/<hash>` (`data/auto-replicas.json` marca o que é automático); quem guarda passa a anunciar o próprio registro assinado e vira fonte. Não duplica onde já tem.
- **Crédito**: guardar rende 1 crédito/pedaço (1 MiB, teto 1024) por dia com prova de armazenamento local, lançamento assinado/idempotente por dia no extrato; entregar pedaços continua pagando via recibo assinado de quem recebe (a cópia automática também assina recibo pra origem ao baixar).
- **Tombstone libera**: item despublicado apaga a cópia automática da biblioteca, libera o espaço, sai do anúncio de fonte e para de espalhar; arquivo guardado pela pessoa fora de `data/library/<hash>` nunca é apagado por essa limpeza.
- **Backup da identidade**: área "Minha conta" com "Guardar cópia da minha conta" — arquivo `db-universal-minha-conta.json` (`db-account-backup/1`) com identidade + nick + ajustes essenciais cifrados com a senha master (Argon2 + XChaCha20-Poly1305, mínimo 12 caracteres; nada em texto claro). Aviso na tela: esqueceu a senha e perdeu o arquivo = perdeu a conta. Restaurar valida senha/arquivo (errada/adulterado falha), conta existente só é substituída com confirmação explícita (409 sem ela) e vale ao reabrir o DB. Endpoints locais `GET/POST /local/v1/replication`, `POST /local/v1/identity-backup|identity-restore` (só loopback; API pública segue somente leitura, 405). Guardiões de exportação bloqueiam `auto-replicas.json` e o arquivo de backup da conta.
- **Testes**: `cargo test` 82/82 (2 novos: meta rara/quente, sem consentimento/sem espaço não copia, cópia conferida virando fonte, crédito diário sem duplicar, meta atingida para, demanda sobe a meta, tombstone libera disco; backup exporta cifrado, senha curta/errada falha, restaura em nó novo, substituir sem confirmação barrado). Novo `scripts/test_replication.sh` `REPLICATION_OK` (2 nós via HTTP: sem consentimento não copia, com consentimento guarda e ganha crédito, recibo paga a origem, backup/restauração com 409/400). Regressões OK: `LOCAL_CONTROL`, `API_READONLY`, `SYNC`, `ADMIN_UI`, `CHAT`, `COVER`, `RENDEZVOUS`, doação. JS validado com Node; `cargo fmt --check` limpo.
- **Limites honestos**: contagem de cópias é o que este nó conhece (registros sincronizados recentes), não um censo global instantâneo; vários PCs podem copiar ao mesmo tempo e passar um pouco da meta (consentimento/limite de cada um continua valendo); crédito por guardar é autoatestado com prova local (entrega continua com recibo de terceiros); demanda é a observada/sincronizada, não global; restaurar conta exige reabrir o programa; NAT real, Windows/macOS e navegador real não testados.

## Selo Pro pra quem ajuda a rede (2026-12-17)

Pedido do Rafael: nada obrigatório — quem aceita ser servidor de encontro e/ou guardar cópias vira Pro, com selo, prioridade e créditos extras. Nada publicado ainda (aguardando aprovação).

- **Selo só com prova assinada, nunca auto-declarado**: nível calculado em cada computador das provas que já viajam na sincronização — atestados de apresentação `db-help/1` assinados por quem foi apresentado usando o servidor de encontro do ajudante (novo: ao sincronizar, o nó usa o servidor do super peer conhecido e assina o atestado, 1 por hora por beneficiário, id determinístico), recibos de entrega `db-credit-receipt/1` assinados por quem recebeu pedaços e registros de catálogo assinados de cópias guardadas recentes (30 dias). Histórico mostrado na tela: apresentações, beneficiários, pedaços entregues, recebedores, cópias/bytes guardados e horas ativas distintas — sempre o que este computador conhece, não censo global.
- **Níveis e regra (documentada na tela)**: Pro = 10 apresentações pra ≥2 computadores, ou ≥3 cópias com entrega comprovada (≥10 pedaços pra ≥2 pessoas), ou ≥100 pedaços pra ≥3 pessoas, com provas dos últimos 30 dias; Pro Ouro = números bem maiores (100 apresentações/≥5, ou 10 cópias + 500 pedaços/≥5, ou 2000 pedaços/≥10). Uma identidade sozinha não fabrica selo: atestado/recibo são assinados por outra pessoa e beneficiários/recebedores distintos contam. Atestado/recibo/saída forjados são recusados; replay não duplica.
- **Onde o selo aparece**: nick no chat (geral e ADMs), cartão da loja ("⭐ Pro de quem guarda", com `publisher_pro_level/label` no catálogo) e Administração (conselho e master). Destaque discreto, dourado.
- **Vantagens**: download Pro ativo vai na frente da fila (prioridade `pro`, espera 0 mesmo sem saldo; fila normal com saldo espera 50 ms/pedaço, fila lenta sem saldo 250 ms — ninguém bloqueado) e crédito em dobro ajudando (multiplicador ×2 documentado: recibo de entrega, guardar cópia e apresentações; o recibo que completa o selo ainda paga normal, o dobro vale pelo selo anterior). Vantagem só vale com papel aceito (encontro e/ou cópias) e sem pausa do "Meu PC".
- **Convite fácil**: área "⭐ Ajudar a rede e virar Pro" (menu + passo no tutorial) explica em linguagem simples os dois papéis, limites escolhidos pela pessoa (GB pras cópias; encontro usa pouca internet e não guarda arquivo de ninguém), aceitar com um clique liga os dois papéis, sair com um clique desliga os dois. Nunca liga sozinho; papéis individuais continuam ajustáveis nas áreas próprias. Endpoints locais `GET/POST /local/v1/pro` (aceitar/sair), estado Pro também em créditos/download-plan; API pública segue somente leitura (405).
- **Sair apaga selo e vantagem**: saída assinada `db-help-optout/1` (e retorno assinado ao aceitar de novo) viaja no gossip de sincronização com as provas (`help_attestations`/`help_optouts` no pacote, teto 1000, incremental); quem recebe apaga o selo até um retorno assinado + provas recentes. Pausar tira a vantagem na hora sem apagar histórico. Banido da rede não exibe selo.
- **Testes**: `cargo test` 84/84 (2 novos: regra pura, forjado recusado, 10 apresentações/2 beneficiários = Pro, replay não duplica, selo sem aceite não dá vantagem, aceitar liga papéis + prioridade Pro + recibo em dobro, pausa tira vantagem, sair apaga selo/vantagem e a saída assinada apaga o selo no outro nó via sincronização, saída forjada recusada; caminho cópias+entrega e prova velha expirando o selo). Novo `scripts/test_pro.sh` `PRO_OK` (2 nós via HTTP: sem prova sem selo e nada ligado sozinho, aceitar liga encontro+cópias com limite sem fabricar selo, sair desliga, saída chega no outro PC, API 405). Regressões OK: `LOCAL_CONTROL`, `API_READONLY`, `ADMIN_UI`, `CHAT`, `COVER`, `RENDEZVOUS`, `SYNC`, `REPLICATION`, doação. JS validado com Node; `cargo fmt --check` limpo.
- **Limites honestos**: selo é calculado das provas conhecidas por cada computador — quem ainda não sincronizou as provas pode não ver o selo de alguém por um tempo; cópia guardada conta pelo registro assinado recente do guardião (entrega continua provada por recibo de terceiros); atestado de apresentação nasce quando o beneficiário sincroniza usando o servidor do ajudante (uso fora desse caminho não gera atestado); identidades falsas em conluio ainda podem atestar umas às outras (beneficiários distintos e limites por hora encarecem, não eliminam — banimento pela governança continua sendo a defesa); NAT real, Windows/macOS e navegador real não testados.

## Interface refeita como programa desktop (2026-12-17, noite)

Rafael testou a v0.2.1 no PC (funcionou, subiu jogo de SNES) e rejeitou a interface: amadora, cara de IA, página rolável estilo blogue. UI refeita em `ui/index.html` mantendo todas as funções/endpoints:

- **Shell de programa**: barra superior fixa (logo, busca com tecla `/`, estado, créditos, nick/avatar/selo Pro, tutorial), barra lateral fixa de navegação com ícones SVG desenhados (Loja, Biblioteca, Adicionar, Chat, Administração, Servidores, Créditos e Pro, Apoiar, Minha conta, Meu PC), área central com uma tela por vez (só o conteúdo rola), barra inferior de status (rede sincronizada, downloads ativos, velocidades, pausar/continuar).
- **Loja estilo Steam/Epic**: destaque grande com capa larga, fileiras horizontais (Em alta, Melhor avaliados, Recentes), grade de todos os itens, cartões 16:9 com capa real ou placeholder sóbrio com ícone SVG do tipo (sem emoji gigante nem gradiente colorido), página de detalhe do item (capa grande, descrição, nota, cópias na rede, baixar, editar capa).
- **Biblioteca estilo Steam**: lista lateral com miniaturas + detalhe com capa larga, progresso de download com barra.
- **Chat como app de conversa**: lista de salas (Geral/ADMs cifrada) + mensagens; Administração/Créditos/Servidores/Conta/Meu PC como telas de ajustes limpas.
- **Visual**: tema escuro sóbrio grafite/azul-petróleo, um acento (verde), tipografia de sistema hierarquizada, bordas finas, sombras discretas, skeleton discreto no carregamento, estados vazios desenhados, responsivo (lateral vira só ícones).
- **Testes**: JS validado com Node; `cargo test` 84/84; `DONATION_PIX_OK`, `LOCAL_CONTROL_REGRESSION=OK`, `ADMIN_UI_OK`, `CHAT_OK` (grep do título atualizado pro novo `<h2>Chat</h2>` + nav), `COVER_OK`, `PRO_OK`, `RENDEZVOUS_OK`. Nenhum ID removido (seções viraram telas com os mesmos ids).
- **Limites honestos**: sem navegador headless neste ambiente — screenshot/renderização real não conferidos aqui; visual precisa do olho do Rafael no PC. Windows/macOS reais seguem não testados nesta entrega.

## Abertura de leigo pelo executável (2026-12-18)

Rafael achou difícil ter que entrar na pasta e abrir `.bat`; leigo abre o `.exe` direto.

- **Duplo clique sem argumentos faz tudo** (`open_app` em `src/main.rs`): cria `data/` ao lado do executável (se a pasta não aceita escrita, usa a pasta do usuário — `%LOCALAPPDATA%\DB Universal` no Windows — e avisa onde), cria o pacote de boas-vindas e a conta (senha master pedida uma vez só, com nova tentativa em linguagem simples se errar), sobe o servidor local e **abre a loja no navegador padrão** sozinho (`cmd start`/`open`/`xdg-open`).
- **Porta ocupada**: tenta 7000–7009 e avisa na tela qual usou; se já há um DB Universal aberto, abrir de novo só traz a loja de volta (sem duplicar). Erro de abertura mostra motivo + o que fazer e **espera Enter** — janela preta não fecha sem explicação.
- **Pacote limpo**: raiz do ZIP/tar só com **`DB Universal.exe`** (Windows) ou **`DB Universal`** (Linux) + `LEIA-ME.md` curto; scripts viraram detalhe em `extras/` (atalho opcional aponta direto pro exe, com ícone). Workflow `portable.yml` renomeia o binário e não inclui mais `ui/`/`portable/` na raiz (tela já é embutida no binário).
- **Ícone/nome no Windows**: `portable/db-universal.ico` + `build.rs` com `winresource` (só Windows, grátis) embute ícone, ProductName e FileDescription; falha de ícone vira aviso, não quebra o build.
- **Testes**: novo `scripts/test_app_open.sh` `APP_OPEN_OK` (ambiente limpo, sem argumentos, senha via terminal, porta preferida ocupada por outro programa → trocou pra próxima e avisou, loja responde, cofre e pacote criados); `cargo test` 85/85; `LOCAL_CONTROL_REGRESSION=OK`, `API_READONLY_REGRESSION=OK`; `cargo fmt --check` limpo.
- **Limites honestos**: Windows real não testado aqui (ícone/winresource, `cmd start`, SmartScreen podem pedir confirmação na primeira abertura de exe sem assinatura); navegador real não testado; senha continua sendo pedida na janela do programa a cada abertura.

## Foto de perfil, nível/XP, conquistas e perfil público (2026-12-18)

Rafael pediu: avatar básico do nick, sistema de conquistas (umas mil, difícil zerar) e perfil público que outra pessoa acessa.

- **Avatar assinado** (`db-profile/1`): nick + foto (hash/tipo/tamanho) assinados pela identidade, revisão crescente, sincroniza no gossip (`profiles` no pacote, teto 100, orçamento de 2 MiB de fotos por pacote, incremental por digest). Mesma validação de imagem da capa: magic bytes JPG/PNG/WebP, fim de arquivo, script/código embutido recusado, até 2 MB, PNG até 4096×4096; tela reduz pra 256×256 antes de enviar. Bytes endereçados por hash fora da vitrine; sem foto, avatar desenhado com a inicial do nick (sem emoji). Perfil adulterado/forjado ou revisão velha não entra; banido não exibe perfil. Persistido em `data/profiles.json` (bloqueado nos guardas de exportação).
- **Nível/XP calculado, nunca declarado**: só de registros assinados conhecidos (recibos de entrega, atestados de apresentação, catálogo/cópias, metadados, avaliações, chat/avisos, moderação, governança, perfis, selo Pro), com assinatura conferida na data do registro pra idade não apagar histórico. XP pesa ajuda mais que baixar (entrega ×2/pedaço, apresentação ×5, cópia guardada ×50, item publicado ×100, item ajudado ×30, baixar ×5...). Curva difícil: nível L exige `250×(L−1)²` XP (nível 10 = 20.250 XP, nível 50 = 600.250 XP), teto nível 100. Nível aparece no topo, no chat, no detalhe do item (quem publicou) e no conselho da Administração.
- **1.302 conquistas** geradas por regras determinísticas (famílias × marcos geométricos + combinações de duas métricas): entregar, recebedores, itens servidos, servidor de encontro, beneficiários, guardar cópias/MB, ajudar itens, publicar/MB, baixar, avaliar/avaliações recebidas, chat, dias ativos, horas ajudando, XP, nível, votos, propostas, moderação, avisos + únicas (foto, nick, Pro, Pro Ouro, conselho, fundador). Raridades comum→lendário; tela com busca/filtros (todas/desbloqueadas/bloqueadas/quase lá/família), progresso e raridade = % das identidades conhecidas por este nó que têm a conquista.
- **Perfil público**: clicar no nick (chat, detalhe do item, conselho, topo) abre avatar, nível/XP com barra, selo Pro, estatísticas de ajuda, conquistas, itens publicados originalmente (quem assinou capa/descrição, ou registro de catálogo mais antigo conhecido) e itens que ajuda a guardar. Sem IP/endereço. No próprio perfil: trocar foto, remover foto, salvar nick. Endpoints locais `GET/POST /local/v1/profile`, `GET /local/v1/avatar`; API pública segue somente leitura (405).
- **Testes**: `cargo test` 85/85 (novo teste de perfil: catálogo = 1.302 com ids únicos, curva de nível, foto disfarçada recusada, foto válida assinada, sem prova quase nada desbloqueia, recibo forjado recusado, recibo assinado gera XP e desbloqueia conquista de entrega, perfil+foto sincronizam pro outro nó, perfil adulterado recusado, sem IP no perfil). Novo `scripts/test_profile.sh` `PROFILE_OK` (2 nós via HTTP). Regressões OK: `LOCAL_CONTROL`, `API_READONLY`, `ADMIN_UI`, `CHAT`, `COVER`, `PRO`, `SYNC`, `RENDEZVOUS`, `REPLICATION`, doação, export safety. JS validado com Node; `cargo fmt --check` limpo. (Deadlock achado e corrigido no caminho: métricas do chat calculadas antes da trava do chat.)
- **Limites honestos**: nível/conquistas/raridade dependem do que este nó já sincronizou — não é censo global instantâneo; publicador original é inferido de metadados assinados ou do registro mais antigo conhecido, sem registro global absoluto de autoria; identidades falsas em conluio ainda podem gerar provas entre si (beneficiários distintos, limites e banimento mitigam, não eliminam); métricas são recalculadas por tela (sem cache persistente) e podem pesar com muitos registros; navegador/Windows/macOS/NAT reais não testados nesta entrega. `static_security_audit.sh` segue falhando por estado privado pré-existente na árvore (`data/credit-receipts.json`, `node-identity.json`, `peers.json`) — não apagado, é dado local.
- **Não publicado** — aguardando aprovação do Rafael (junto com interface refeita e abertura pelo exe).

## Logo novo + comunidade: pedidos, coleções, seguir, comentários e atualização (2026-12-18)

Rafael aprovou o logo novo ("Ficou top") e as 5 sugestões ("Pode fazer tudo vc decide a ordem"). Versão do programa agora é **0.3.0** (`Cargo.toml`/`APP_VERSION`, próxima release depois da v0.2.1). **Não publicado** — aguardando aprovação dele dos arquivos exatos, junto com interface refeita, abertura pelo exe e perfil/conquistas.

- **Logo na interface**: o quadrado "DB" do topo virou o logo autoral (`ui/db-universal-logo.svg`) embutido inline no `ui/index.html` (28px, sem depender de arquivo externo — a tela vai dentro do binário).
- **Pedidos de arquivo** (`db-file-request/1` + atendimento `db-request-fulfillment/1`): tela Pedidos no grupo Comunidade; pedido assinado sincroniza no gossip como os outros registros (tetos 200/200 por pacote, incremental por digest); quem tem atende ligando um item próprio/da loja, quem pediu confirma e só então o atendente ganha **10 créditos** — a prova é a assinatura de quem pediu confirmando, idempotente (sincronizar de novo não paga duas vezes), sem forjar prova. Cancelar é revisão nova do autor; revisão velha/forjado/autor trocado são recusados; banido da rede não entra.
- **Coleções** (`db-collection/1`): listas nomeadas de itens do catálogo (até 200), assinadas pelo dono, sincronizam (teto 100/pacote), editar/apagar é revisão nova (apagada some da tela, a lápide sincroniza). Tela Coleções com criar/editar e página da coleção com baixar item a item; fileira "Coleções da comunidade" na loja e seção Coleções no perfil do autor.
- **Seguir pessoas** (só local, `data/follows.json`, não sincroniza): botão Seguir/Deixar de seguir no perfil e seguir pelo nick; painel em Pedidos com quem você segue e "Novidades de quem você segue" quando sai item novo de quem você segue (item antigo, de antes de seguir, não avisa; marcar como vistas limpa; badge no menu). Sem servidor, é o que este computador conhece.
- **Comentários no item** (`db-item-comment/1`): escrito + nota opcional (nota também avalia o item pelo sistema existente), assinado, sincroniza (teto 500/pacote), aparece no detalhe do item. Banido da rede e banido/silenciado do chat (na hora do comentário) são recusados na chegada e ao postar; sem IP em nenhum campo.
- **Atualização automática**: ao abrir, o programa pergunta uma vez à página de releases do GitHub (somente leitura, gratuito, timeout 6s); se houver versão maior que a atual, faixa discreta avisa com a versão e link pra baixar o pacote do sistema — **baixar só com clique da pessoa, nunca instala sozinho**. Sem rede/erro = silêncio, sem mensagem assustadora. Tela Conta mostra a versão e tem "Verificar atualização". Endpoints novos todos locais/loopback (`/local/v1/community|requests|requests/update|requests/fulfill|collections|collections/delete|comments|follows|update-check`); API pública segue somente leitura (405). Registros comunitários persistem em `data/community.json` (carga valida e descarta forjado sem derrubar o programa).
- **Testes**: `cargo test` **91/91** (6 novos: pedido/coleção/comentário sincronizando entre nós com contadores, forjado recusado, revisão velha ignorada, atendimento+confirmação pagando 10 sem duplicar, comentário de silenciado recusado, seguir/novidade/vistas, comparação de versão sem rede, bundle antigo/futuro compatível). Novo `scripts/test_community.sh` `COMMUNITY_OK` (2 nós via HTTP: pedido→atendimento→confirmação→crédito, coleção, comentário com nota, seguir por nick sem avisar item antigo, atualização com release de mentira local avisando e rede morta em silêncio, API 405, logo/telas na UI servida). Regressões OK: `SYNC`, `CHAT`, `PROFILE`, `LOCAL_CONTROL`, `API_READONLY`, `APP_OPEN`. JS validado com `node --check`; `cargo fmt --check` limpo.
- **Limites honestos**: pedidos/coleções/comentários/novidades são o que este nó já sincronizou, não censo global; comentário não tem apagar/editar (moderação continua via banimento/silêncio do chat e da rede); seguir é local deste computador (não vai pra outro PC); atualização só avisa e linka — baixar e trocar o programa continua manual; Windows/macOS, navegador real e NAT real não testados nesta entrega.

- 2026-12-18 (pedido do Rafael no Windows real): atualização sozinha com um clique "Atualizar agora" na faixa verde (baixa o pacote da release conferindo tamanho/hash sha256 quando informado, extrai só o executável do zip/tar.gz, ajudante .bat/.sh troca o exe com o programa fechando e reabre; falha antes da troca mantém a versão atual; data/ nunca tocada). Conta em lugar fixo (%LOCALAPPDATA%\DB Universal no Windows, ~/.local/share/db-universal no Linux) com migração automática da data/ antiga ao lado do exe (copia, confere, origem vira reserva). Tela "Meu PC": mostra onde guarda + espaço livre, "Mudar de lugar" com seletor de pasta do sistema ou campo de caminho (ex.: D:\DB Universal), mudança copia/confere/só então troca e lembra a escolha em storage-location.txt; recusa pasta com outra conta. Versão do programa subiu para 0.5.0 (Cargo.toml) para o aviso parar de dizer 0.3.0 — próxima release deve ser v0.5.0. Testes: cargo test 94/94, scripts/test_update_storage.sh (UPDATE_OK, STORAGE_MOVE_OK, STORAGE_REMEMBERED_OK, MIGRATION_OK), test_app_open OK, JS OK. NÃO publicado; Windows real (troca do exe em uso, seletor de pasta, espaço livre via PowerShell) só se prova no PC do Rafael.

- 2026-12-18 (foto do Rafael, Windows v0.5.0): dois problemas — (1) ele já tinha conta na pasta da versão anterior em Downloads, extraiu a nova em outra pasta e o programa pediu CRIAR senha nova; (2) janela preta de CMD assusta leigo. Correção (versão do programa 0.5.1, próxima release deve ser v0.5.1): antes de criar conta, procura contas existentes em lugares prováveis (pastas irmãs db-universal* ao lado do exe e em Downloads/Documentos/Área de Trabalho/OneDrive, um nível abaixo; só marcadores data/master-identity.vault + nick, sem varrer disco) e oferece "Achamos sua conta antiga — usar ela?"; adotar copia/confere (origem vira reserva), falha abre direto da pasta antiga; criação tem aviso + "Já tenho conta, procurar no PC" + escolher pasta; criar nunca sobrescreve cofre existente (create_new). Windows: janela gráfica própria Win32 sem dependência nova (subsistema windows, sem CMD; logo/ícone, senha com Mostrar/Esconder, Entrar/Criar/Usar esta conta, erro em janela), loja abre via ShellExecute, ícone na bandeja (abrir loja/sair) enquanto serve; uso técnico com argumentos reconecta no console do pai (AttachConsole). Linux/console mantém fluxo de terminal com as mesmas ofertas (DB_UNIVERSAL_CONSOLE=1 força console no Windows). Aviso de backup: faixa grande na loja "Sua conta mora neste PC. Se apagar ou o PC quebrar, sem cópia já era." com campo de senha + botão "Guardar cópia da minha conta" (baixa cifrado, orienta Drive/pendrive) enquanto account_backup_done=false nos ajustes; "Já guardei" dispensa só nesta abertura, volta na próxima até gerar a cópia; gerar/restaurar marca feito e não volta. Vale pra conta nova, migrada e antiga. Testes: cargo test 97/97 (novos: conta em pasta irmã achada/adotada sem sobrescrever, validação de senha, estado do aviso no teste de backup), scripts/test_account_discovery.sh ACCOUNT_DISCOVERY_OK, test_app_open APP_OPEN_OK, test_update_storage UPDATE_STORAGE_OK; módulo GUI conferido com rustc pro alvo Windows (cargo check Windows inteiro trava no cc/ring sem lib.exe/mingw aqui). NÃO publicado. Limites: janela/bandeja/ícone/DPI reais só no PC do Rafael; AttachConsole pode não restaurar saída em todo terminal.

- 2026-12-18 (foto do Rafael, Windows v0.5.1): janela gráfica funcionou (achou conta antiga, entrou), mas visual feio vs dash — cinza genérico, logo pequeno, botão branco chapado, sucesso em vermelho, buraco vazio embaixo. Refeito na identidade da loja (ui/index.html): fundo grafite --bg, faixa de cabeçalho --bg2 com logo autoral 72px + nome + chamada e fio com trecho do acento, cartão --panel arredondado com borda --line, botões desenhados à mão (primário --accent com hover --accent-hi/pressed, secundário --panel2/--panel3 com borda, olhinho discreto dentro do campo), campo de senha escuro #0d1015 com moldura arredondada e foco no acento, lista de contas com item selecionado em tint verde + barrinha do acento, Segoe UI semibold nos títulos/botões, barra de título escura (DWM) e cantos arredondados no Win11, escala por DPI, janela no tamanho do conteúdo de cada tela (sem buraco; sem aviso, banner mostra dica discreta). Avisos ganharam tipo (LoginMessageKind): sucesso verde #7fd79a sobre #17301f, erro #f0b7bd sobre #3a2328, info neutro — sucesso nunca mais em vermelho. Versão do programa 0.5.2 (próxima release deve ser v0.5.2). Testes: cargo test 97/97, módulo GUI conferido com rustc pro alvo x86_64-pc-windows-gnu (stubs; cargo check Windows inteiro trava no cc/ring sem mingw aqui). NÃO publicado. Limite: visual real (hover, foco, DPI, logo, barra de título) só no PC do Rafael.

- 2026-12-18 (quadro Firebase vazio com Rafael online na v0.5.1, loja "Procurando a rede..."): causa — o anúncio já era automático ao abrir (sem consentimento; super peer é separado), mas a falha era 100% silenciosa (`let _ =` no loop) e nada garantia o quadro padrão: ajustes migrados da conta antiga podem trazer lista de servidores de versão anterior sem o Firebase atual, e o padrão nunca entrava. Reproduzido local: nó aberto, quadro real vazio, erro descartado sem log. Correção: aberto pelo programa (open_app) garante o quadro padrão na lista mesmo com ajustes migrados (`ensure_default_bootstrap`); presença vira estado visível (`presence_state` no /local/v1/status: visivel/procurando/erro/pausado + erro simples + última vez) e a tela mostra "Você está visível na rede" / "Não consegui anunciar na rede" com orientação; falha de anúncio loga WARN e tenta de novo em 20s (sucesso renova a cada 60s, validade 540s com margem sob o teto de 600s das regras do quadro — relógio adiantado não derruba); chamadas HTTPS ao quadro usam proxy do ambiente (HTTPS_PROXY/ALL_PROXY) só pro quadro, tráfego local/peer continua direto. Testes: cargo test 98/98 (novo: quadro padrão sobrevive a ajustes migrados sem duplicar), novo scripts/test_presence.sh PRESENCE_OK (quadro falso local + ajustes migrados sem o quadro: abrir anuncia sozinho, status visivel, sem virar super peer, validade <=540s), regressões RENDEZVOUS_OK e APP_OPEN_OK, JS node --check OK, cargo fmt limpo. NÃO publicado. Limite: causa exata no PC do Rafael (lista migrada vs proxy/firewall vs relógio) só se confirma com a próxima versão aberta lá — agora a tela diz o estado e o erro em vez de silêncio; anúncio some por expiração (<=9 min) depois de fechar, sem DELETE ativo.

- 2026-12-18 (pedido do Rafael: catalogar ao subir + coleção filtra por categoria): categorias fechadas em português simples (Jogo de Super Nintendo, Mega Drive, Nintendo 64, PlayStation, PS2, PS4, Jogo de PC, Programa de computador, Filme, Série, Música, Livro, Outro) dentro dos metadados assinados do item (`ItemMeta.category`, ausente = sem categoria e assinatura antiga continua conferindo). Mesma trava da capa: só o publicador original cataloga/troca; quem guarda cópia não edita e meta forjada com categoria é recusada na importação; categoria fora da lista é recusada na verificação. Tela Adicionar tem seletor de categoria com sugestão pelo nome/extensão (.sfc/.smc → Super Nintendo etc.) que a pessoa confirma ou troca enquanto envia; modal Editar capa/descrição ganhou categoria; cartão e detalhe mostram o selo da categoria; loja filtra por categoria (busca também acha pelo nome da categoria). Coleções automáticas do sistema por categoria ("Super Nintendo" junta sozinho tudo catalogado assim que o nó conhece, só aparece com item) e coleção manual pode ter filtro de categoria (`Collection.category_filter` assinado, ausente = comportamento antigo) que puxa tudo da categoria além dos itens à mão. Sincroniza pelos registros já existentes (meta/coleção assinados). Testes: cargo test 99/99 (novo: sugestão, catalogar, selo, dono-only, forjado recusado, sincroniza, coleção automática + manual com filtro, troca de categoria move a automática, meta antiga sem categoria válida), novo scripts/test_category.sh CATEGORY_OK (2 nós via HTTP), regressão test_cover.sh COVER_OK, JS node --check OK, cargo fmt limpo. NÃO publicado. Limites: categoria é uma só por item; item antigo sem categoria só entra na coleção automática depois que o dono catalogar; coleção automática reflete o que este nó já sincronizou.

- 2026-12-18 (teste real com Rafael na v0.5.2: presença no Firebase OK, mas catálogo/download entre PCs NÃO — candidates eram só 127.0.0.1:7000, Firebase não observa endereço, sem relay): rede real entre casas. (1) STUN público gratuito (stun.l.google.com:19302 + reservas, sem conta; DB_UNIVERSAL_STUN_SERVERS troca/desliga, DB_UNIVERSAL_PUBLIC_ADDRESS = endereço manual de quem redirecionou porta) descobre endereço observado a partir da porta de pares; candidates do anúncio = público observado + rede de casa + relay(s), NUNCA 127.0.0.1 (validação recusa loopback; tela mostra endereço público + orientação de firewall em português). (2) Porta de pares TCP separada (loja+1, padrão 7001) escuta 0.0.0.0 só com protocolo assinado (API somente leitura + quadros P2P; external_only barra tela/controle mesmo via relay pelo loopback; ritmo 240/min por IP + teto de conexões); loja/controle continuam 127.0.0.1. Saídas pra pares saem da mesma porta (origem fixa + UDP punch + 3 tentativas): sincronização periódica dos dois lados abre o NAT doméstico comum (furo coordenado pelo quadro). (3) Relay: super peer com consentimento também repassa bytes (registro/chamada/aceite assinados, tetos, timeout de ociosidade; não lê conteúdo, assinaturas ponta a ponta conferidas); nó se registra nos super peers descobertos e anuncia candidate relay:IP:PORTA; sync/manifesto/chunk/chat tentam direto e o endereço relay:// quando é o caminho; sem relay e direto falhando, erro claro nomeando NAT/CGNAT. Super peer se anuncia pelo endereço alcançável, nunca 127.0.0.1. (4) Janela CMD da atualização: ajudante .bat roda oculto (CREATE_NO_WINDOW, sem start /min), PowerShell oculto — nada sobra aberto. Versão do programa 0.5.3 (próxima release deve ser v0.5.3). Testes: cargo test 101/101 (novos: parse STUN XOR-MAPPED + candidates sem loopback + anúncio relay no quadro; relay repassando bytes entre dois nós + registro forjado recusado), novo scripts/test_nat_relay.sh NAT_RELAY_OK (endereço público simulado 127.0.0.2 — UDP de saída é bloqueado neste sandbox, STUN real não sai daqui — quadro falso, 2 nós sincronizam e baixam com hash pelo candidate direto e depois via relay de super peer com consentimento; porta de pares recusa tela/controle 403), regressões PRESENCE_OK, RENDEZVOUS_OK, SYNC_OK, APP_OPEN_OK, UPDATE_STORAGE_OK, API_READONLY, LOCAL_CONTROL, CHAT_OK, CATEGORY_OK, ACCOUNT_DISCOVERY_OK, cargo fmt limpo. NÃO publicado. Limites honestos: NAT real do Rafael + firewall do Windows + STUN real só se provam no PC dele com a próxima versão aberta dos dois lados; NAT simétrico/CGNAT dos dois lados sem nenhum super peer alcançável online continua sem caminho (erro claro na tela); mapeamento UDP do STUN pode diferir do TCP em alguns roteadores — tentativas mútuas + relay cobrem o resto.

- 2026-12-18 (Rafael perguntou se abrir ao ligar o PC já era padrão — não era, não existia): abertura automática implementada, LIGADA por padrão (ajuste `autostart` em local-settings.json; None = ligado, tela Meu PC desliga com interruptor "Abrir o DB Universal quando ligar o PC" + explicação). Windows: entrada HKCU\Software\Microsoft\Windows\CurrentVersion\Run "DB Universal" = "<exe atual>" --autostart via reg.exe oculto (sem admin, sem janela preta); a cada abertura normal o caminho é regravado pro exe atual (mudou de pasta/atualizou, corrige sozinho; falha nunca impede abrir). Aberto pelo --autostart com conta existente: fica na bandeja esperando (balão "esperando você", menu "Entrar e abrir a loja"), sem pedir senha e sem travar a inicialização; senha só ao abrir a loja e presença na rede só depois de entrar (conta cifrada) — explicado na tela e no balão. Já aberto: cópia da inicialização sai quieta. Linux: ~/.config/autostart/db-universal.desktop (Terminal=false, --autostart), removido ao desligar. Endpoint local POST /local/v1/autostart {enabled} (aplica no sistema antes de gravar; recusa do sistema volta o interruptor e mostra erro). Versão do programa 0.5.8 (próxima release deve ser v0.5.8). Testes: cargo test 110/110 (novo: padrão ligado, desligado persiste, comando Windows com aspas/caminho com espaço + refresh de caminho + delete, .desktop Linux liga/desliga), novo scripts/test_autostart.sh AUTOSTART_OK, regressão test_app_open APP_OPEN_OK, JS OK, cargo fmt limpo. NÃO publicado. Limites: registro/bandeja reais só no PC do Rafael; no Linux o --autostart segue o fluxo de entrada normal (sem bandeja de espera); conta nova (sem cofre) aberta pela inicialização mostra a tela de criar conta normalmente.

- 2026-12-18 (Rafael: sem acesso ao roteador, usuário comum também não; botão firewall piscava e fechava): caminho sem roteador vira o principal. (1) Firewall: causa era PowerShell visível + duas elevações UAC (uma por protocolo), cancelamento do UAC não falhava o script e a tela dizia "se você clicou em Sim" sem conferir. Agora: uma elevação só pros dois protocolos, tudo oculto (CREATE_NO_WINDOW + WindowStyle Hidden + EncodedCommand), script elevado grava resultado em arquivo, programa confere a regra criada e a tela mostra permitido/negado/erro de forma persistente (botão desabilitado com orientação enquanto espera). (2) Furo coordenado pelo quadro: IP público descoberto via HTTPS quando STUN/UDP está barrado (serviços gratuitos, resposta conferida, cache 10 min) e anunciado como candidate IP:porta-de-pares; recado de furo assinado na caixa /punch/<destino>/<remetente> do Firebase (regras novas em firebase/database.rules.json — Rafael precisa republicar no console; sem republicar, degrada pro furo mútuo periódico), destino lê a caixa a cada 5s e fura de volta (UDP + TCP saindo da porta de pares), ouvinte UDP do furo responde e conecta de volta com ritmo por IP. Sincronização agrupa por computador (direto/furo primeiro, ajudante por último, para no primeiro que responder) e avisa o furo antes de tentar. Relay via super peer alcançável segue como reserva automática. (3) BUG GRAVE achado no caminho: anúncio com candidate de rede de casa era recusado INTEIRO por quem está fora dela — casas diferentes nunca se enxergavam no quadro; agora formato é conferido e utilizável é por candidate. (4) Tela de rede não manda mais mexer no roteador: estado "furo" e textos explicam o que o programa faz sozinho. Versão 0.5.15. Testes: cargo test 133/133 (novos: firewall elevação única/oculto/resultado, IP público só de verdade, furo assinado/forjado/SSRF/expirado, anúncio com LAN estrangeira), novo scripts/test_punch.sh PUNCH_OK (dois nós atrás de NAT simulado, recado forjado ignorado, download com hash), regressões PORTMAP_RELAY_OK, NAT_RELAY_OK, PRESENCE_OK, JS OK, fmt limpo. NÃO publicado. Limites: NAT real/CGNAT da operadora, UAC/Defender e caixa do furo com regras republicadas só se provam no PC do Rafael; NAT simétrico dos dois lados sem ajudante alcançável continua sem caminho (erro claro); cargo check Windows trava no cc/ring sem mingw aqui.

- 2026-12-18 (Rafael: "Aparece varrendo a pasta, some e não aconteceu nada"): causa — erro da prévia limpava a caixa e ia pro aviso do topo, que o redesenho de 4s apaga (hideNotice no refresh); fora da vista de quem está rolado na caixa de importação. Correção: prévia roda em segundo plano no programa (POST /local/v1/import/preview devolve na hora, GET /local/v1/import/preview/status guarda varrendo/resultado/erro), estado da importação fora do desenho na tela (varrendo com segundos contando e "pode mudar de aba", prévia e erro persistem dentro da caixa em português simples, erro de importar também), voltar pra tela restaura varredura/prévia/erro do programa. Versão 0.5.16. Testes: cargo test 133/133 (prévia assíncrona com resultado e erro guardados no teste de importação), scripts/test_import_partial.sh IMPORT_PARTIAL_OK (prévia por status, pasta inexistente com erro guardado, volta pra pasta boa), ADD_FLOW_OK, JS node --check OK, fmt limpo. NÃO publicado. Limite: visual real só no PC do Rafael.
- 2026-12-18 (Rafael aprovou código curto junto do nick, ex.: "Rafael #a3f9"): código de 6 caracteres derivado só da chave pública (prefixo do node_id = hash da chave, o mesmo que o chat já mostrava em #node_short — agora padronizado como `nick_code`), estável ao trocar nick/foto, distingue contas com o mesmo nick. Backend entrega `nick_code`/`author_code`/`publisher_code`/`fulfiller_code`/`master_code` (+ `master_nick`) em perfil, loja (quem publicou), chat (mensagem, aviso oficial e "você fala como"), comentários, pedidos/atendimentos, coleções, seguir pessoas + novidades e Administração (conselho troca o `key_short…` pelo código; fundador mostra nick + código). UI: helper `nickCodeHtml` discreto (menor, cor apagada, title explicando) + `nickLinkHtml(key,nick,code)`; topo e perfil público também. Mesma versão pendente 0.5.16, junto da correção da varredura. Testes: cargo test 134/134 (novo: dois "rafael" com códigos diferentes = prefixo do node_id, estável ao renomear, mesmo código em loja/chat/seguir; asserções de código em notificações/seguidos), COMMUNITY_OK (asserção velha `current=="0.3.0"` corrigida pra ler o Cargo.toml), CHAT_OK, PROFILE_OK, IMPORT_PARTIAL_OK, ADMIN_UI_OK, JS node --check OK, fmt limpo. NÃO publicado. Limite: código de 6 hex pode colidir entre contas diferentes com o mesmo nick em rede muito grande (perfil completo continua sendo a identidade); visual real só no PC do Rafael.

- 2026-12-18 noite (Rafael: ADM 4 itens x outros 6; dono não exclui próprio item; quarentena; painel de erros aprovado): causa da divergência — cada PC nasce fundador de si mesmo e, já com atividade, nunca adotava a governança do ADM, então lápide de ADM era inerte nos outros (extras no quadro: GTA 197 GB b0e2541d + 90096671). Correções v0.5.26: pendência de fundador aparece na Administração com botão "Aceitar o ADM fundador da rede" (confirmação vale na rodada automática), réplica não cria registro próprio roubando originalidade, remoção só ADM ou votação (dono comum pede remoção por proposta, sem botão apagar), "Excluir e quarentena" grava hash em lápide assinada db-quarantine que sincroniza e bloqueia subir/baixar/servir mesmo com outro título, painel de erros só com consentimento explícito (pergunta na primeira entrada, interruptor em Meu PC; envia só versão/SO/RAM/disco livres/tipo/mensagem limpa pra /erros no Firebase; regras novas em firebase/database.rules.json pra Rafael colar — escrita limitada, sem leitura pública). Testes cargo 145/145, JS OK, fmt limpo. NÃO publicado. Ação do Rafael após atualizar: nos PCs que não são o ADM, Administração → Aceitar o ADM fundador; colar regras novas no console.

- 2026-12-19 (Rafael pediu vitrine PWA da loja + "cuidado com brechas nesse site"): vitrine pública instalável no celular, só pra VER (capa, nome, tamanho, categoria, avaliação, downloads), sem download pelo celular. Programa publica resumo assinado do catálogo em /vitrine/<id> no Firebase (id = hash próprio da chave, NÃO node_id; só metadados da loja, nunca IP/caminho/inventário de quem guarda; capa só pequena ≤48 KiB com magic bytes reconferidos e orçamento total 1,5 MiB; teto 500 itens; validade 7 dias; republica quando o catálogo muda ou a cada 30 min; interruptor em Meu PC ligado por padrão, desligar apaga o resumo; pausado não publica). Página estática em docs/ (GitHub Pages grátis): manifest + service worker + ícones, busca/filtro por categoria/ordenação, offline com último catálogo, banner "viu algo que quer? baixe pelo computador" com link da release. Segurança: assinatura Ed25519 conferida na página SEMPRE (WebCrypto ou verificador próprio BigInt de reserva; resumo forjado/adulterado/vencido recusado inteiro), CSP forte (default-src 'none'), metadado só via textContent (sem innerHTML), capa só data URI png/jpeg/webp ≤70 mil chars, regras Firebase /vitrine com tetos e formato fechado (Rafael cola no console). Versão 0.5.28. Testes: cargo test (novo vitrine_summary_signed_no_leak_and_forgery_rejected: assinatura confere, adulterado/forjado/vencido recusados, capa disfarçada fora, JSON sem node_id/IP/caminho/inventário), scripts/test_vitrine.js VITRINE_OK (vetor RFC 8032, resumo assinado entra, forjado/adulterado/vencido/capa javascript:/título gigante/>500 itens recusados, CSP, sem innerHTML/script inline). NÃO publicado, Pages NÃO ativado. Ação do Rafael: aprovar publicar, colar regras novas e ativar Pages (Settings → Pages → branch main, pasta /docs) — endereço fica https://462juvino.github.io/db-universal/. Limites honestos: regras do Firebase não verificam assinatura (quem confere é a página; estranho pode apagar resumo alheio — republica em ≤30 min — ou poluir /vitrine com resumo de chave própria, que a página mostra como catálogo assinado por aquela chave; sem link de download, dano é só vitrine errada), capa grande fica sem imagem na vitrine, catálogo reflete o que os PCs ligados já sincronizaram.
