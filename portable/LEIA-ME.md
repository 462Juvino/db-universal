# DB Universal — começar em 1 minuto

Pense nele como uma loja dos seus próprios arquivos: você baixa, guarda e acha tudo numa tela simples, como na Epic Games ou na Steam. Sem comandos.

## Windows

1. Baixe o arquivo `.zip` do Windows na aba **Releases** do GitHub.
2. Extraia o ZIP inteiro para uma pasta (não abra de dentro do ZIP).
3. Clique duas vezes em `portable/Instalar-DB-Universal.bat` — ele cria o atalho **DB Universal** na Área de Trabalho e no Menu Iniciar.
4. Abra o atalho, crie sua **senha master** (pelo menos 12 caracteres) e pronto: a loja abre sozinha no navegador, com um mini tutorial.

> Sem instalar também funciona: clique duas vezes em `portable/Iniciar-DB-Universal.bat`.

## Linux

1. Baixe e extraia o pacote Linux.
2. Execute `portable/Instalar-DB-Universal.sh` uma vez para criar o atalho, ou abra direto com `portable/start-unix.sh`.
3. Crie sua senha master e a loja abre no navegador.

## macOS

Ainda não há pacote pronto para macOS nesta versão (o GitHub não oferece o computador de build necessário na conta). Dá para usar pelo código-fonte; o pacote automático cobre Windows e Linux.

## Usando a loja

- **Baixar**: aperte o botão verde no cartão do arquivo. Dá para pausar e continuar.
- **Guardar um arquivo seu**: arraste para a área “Adicionar um arquivo” (sem limite de tamanho — pode ser de 1 TB; o limite é o espaço livre no disco, e a tela avisa antes se não couber). Dá para pausar, continuar e cancelar o envio.
- **Meu PC**: no topo da tela você vê memória, espaço em disco e velocidade, escolhe quanto espaço o DB pode usar e pausa tudo com um clique.
- **Tutorial**: aparece na primeira abertura e pode ser revisto no botão “Como funciona?”.

## Sua senha e seus dados

- A senha master **não fica salva**. Guarde bem: sem ela, sua identidade não abre.
- A pasta `data/` guarda sua identidade trancada e seus arquivos. Não apague, não compartilhe e faça uma cópia de `data/master-identity.vault` num pendrive separado.
- Para outra instalação, copie o pacote para outra pasta. Nunca compartilhe a identidade entre computadores.
