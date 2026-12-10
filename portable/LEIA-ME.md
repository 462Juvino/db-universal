# Modo portátil

## Windows

1. Baixe o arquivo `.zip` da versão mais recente na aba **Releases** do GitHub.
2. Extraia tudo para uma pasta, sem abrir o executável de dentro do ZIP.
3. Clique duas vezes em `portable/Iniciar-DB-Universal.bat`.
4. Na primeira execução, escolha o arquivo que deseja preservar.
5. Crie uma senha master com pelo menos 12 caracteres e repita a senha.
6. A vitrine será aberta no navegador.

## Linux

1. Baixe e extraia o pacote Linux.
2. Abra um terminal nessa pasta.
3. Execute `chmod +x db-fase0 portable/start-unix.sh` uma única vez.
4. Execute `./portable/start-unix.sh`.

## macOS

1. Baixe e extraia o pacote macOS.
2. Abra o Terminal nessa pasta.
3. Execute `chmod +x db-fase0 portable/start-unix.sh portable/Iniciar-DB-Universal.command` uma única vez.
4. Clique duas vezes em `portable/Iniciar-DB-Universal.command` ou execute o script no Terminal.

Na primeira execução, o programa pede uma senha master. Essa senha não é salva. O arquivo `data/master-identity.vault` fica trancado e é usado para assinar as ações do ADM master.

O programa cria a pasta `data/` na mesma pasta do pacote. Ela contém a identidade do nó, o pacote preservado e o estado local. Não apague essa pasta se quiser manter a instalação.

Faça uma cópia do arquivo `data/master-identity.vault` em um pendrive separado. Guarde a senha em um gerenciador de senhas ou em papel protegido. Não coloque a senha ou o cofre no GitHub.

Para criar outra instalação, copie o pacote para outra pasta. Não compartilhe o arquivo de identidade entre computadores.
