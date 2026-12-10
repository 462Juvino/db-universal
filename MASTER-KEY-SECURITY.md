# Segurança da chave do ADM master

## Regra principal

A identidade do ADM master não deve ficar em JSON aberto. O arquivo local deve ser um cofre criptografado, por exemplo `master-identity.vault`. Quem encontrar esse arquivo não consegue usá-lo sem a senha master.

A senha não será gravada no disco, no GitHub, na interface ou em arquivos de configuração. O programa pedirá a senha quando precisar desbloquear a identidade.

## Proteção recomendada

O cofre deve usar Argon2id para transformar a senha em uma chave forte. Deve usar salt aleatório, custo de memória elevado, várias iterações e paralelismo limitado. O conteúdo deve ser cifrado com XChaCha20-Poly1305 ou AES-256-GCM, com nonce aleatório e autenticação de integridade.

O formato precisa incluir versão, algoritmo, parâmetros do Argon2id, salt, nonce e ciphertext. A versão permite migrar o cofre no futuro sem quebrar instalações existentes.

A chave só deve existir em memória durante a operação. O programa deve bloquear novamente após inatividade e exigir a senha para ações sensíveis. Tentativas de desbloqueio devem ter atraso progressivo. O navegador nunca recebe a chave privada.

No Windows, o programa pode acrescentar proteção do Windows Hello/DPAPI. No macOS, pode usar Keychain. No Linux, pode usar Secret Service/libsecret quando disponível. A senha master continua sendo a recuperação principal do cofre portátil.

## Como o usuário deve guardar a recuperação

O usuário deve criar duas cópias do cofre criptografado. Uma fica no computador principal. A outra fica em um pendrive guardado em local seguro ou em um armazenamento de backup confiável.

A senha master deve ser guardada em um gerenciador de senhas. Não deve ser salva em um arquivo de texto junto com o cofre. Também é possível escrever uma cópia da senha em papel e guardá-la separada do computador.

O usuário nunca deve enviar o cofre, a senha ou uma identidade desbloqueada para o GitHub, Manus, Discord, WhatsApp ou qualquer pessoa. O GitHub deve conter apenas o código e arquivos públicos.

## O que acontece se algo for perdido

Sem o cofre e sem uma cópia de recuperação, a identidade do ADM master não pode ser reconstruída. Não deve existir uma senha universal ou uma porta dos fundos.

Se a senha for esquecida, o conselho poderá usar um procedimento de recuperação previamente aprovado para revogar a chave antiga e cadastrar uma nova. Esse procedimento ainda precisa ser implementado antes de a rede operar publicamente.

Se o computador for roubado, o usuário deve usar a cópia de recuperação em outro computador, trocar a senha, revogar a identidade antiga e informar o conselho. A revogação não deve depender do computador roubado.

## Assistente para leigos

O primeiro uso deve mostrar quatro telas simples: criar senha master, confirmar a senha, criar cópia de recuperação e testar a recuperação. Depois disso, o programa cria o ADM master fundador e abre a interface.

A interface deve mostrar apenas “Desbloquear ADM”, “Bloquear ADM”, “Fazer backup seguro” e “Revogar dispositivo”. Os comandos Rust ficam escondidos do usuário comum.

## Estado

O cofre básico já está implementado no núcleo e nos lançadores portáteis. O primeiro uso pede a senha duas vezes, cria `master-identity.vault`, não grava a senha e rejeita senha errada ou cofre adulterado. O próximo avanço é integrar backup e recuperação guiados na própria interface, além de proteção nativa do sistema operacional.
