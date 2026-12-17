# Guia da tela do DB Universal

A tela foi feita para leigos, como uma loja de jogos (Epic/Steam). Nada de comandos ou termos técnicos na superfície.

## Áreas

- **Meu PC** (topo): memória (RAM) usada pelo programa, espaço em disco, velocidade de envio/download, botão **Pausar tudo/Continuar** e controle deslizante do limite de disco. Se o sistema não informar a RAM, a tela diz “Não medido” em vez de inventar número.
- **Loja**: cartões dos arquivos compartilhados por este computador, com capa por tipo (vídeo, música, foto, documento…), tamanho e botão **Baixar**. O download confere cada pedaço, pode pausar e continuar de onde parou.
- **Minha biblioteca**: os mesmos arquivos guardados neste PC, com o estado dos downloads da tela.
- **Adicionar um arquivo**: arrastar-e-soltar ou escolher, **sem limite de tamanho** (1 TB inclusive): o envio vai em partes de 8 MB, com progresso real, pausar/continuar/cancelar e retomada se a conexão cair; o limite real é o espaço livre em disco, avisado antes. Os pedaços já nascem como chunks no staging, então o pico de disco é o tamanho do arquivo e a memória fica constante. O arquivo continua lá nas próximas aberturas (`data/library/`).
- **Mini tutorial**: 5 passos simples na primeira abertura; pode pular e rever em “Como funciona?”.
- **Avançado** (recolhido): endereço do programa e dados técnicos crus, só para quem quiser.

## Limites honestos

- O catálogo mostra os arquivos do nó conectado; juntar catálogos de vários computadores ainda é evolução futura, então a tela não promete “guardado por X pessoas”.
- Download pela tela: no Chrome/Edge grava direto no disco pedaço a pedaço (File System Access), sem juntar na memória. Em navegadores sem esse recurso, junta na memória antes de salvar e a tela avisa antes em arquivos grandes.
- **Notas e downloads estilo loja**: cada cartão mostra nota média em estrelas, quantas pessoas avaliaram e quantos downloads **neste computador** (baixados nesta tela + entregues por completo a peers por este nó — nunca número global inventado). A avaliação é uma por identidade, pode ser mudada, é assinada com Ed25519 pela identidade do nó (nota forjada é descartada na leitura) e persiste em `data/local-stats.json`. Ordenação por melhor avaliados e mais baixados.
- Sem o programa ligado, a tela mostra estado offline e nenhum dado fictício.
