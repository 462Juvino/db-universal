# DB Universal — começar em 1 minuto

Uma loja dos seus arquivos, como a Epic Games ou a Steam. Sem comandos.

## Windows

Computador com **Windows 7**? Baixe o pacote **`db-universal-windows7-x64.zip`**
(o pacote comum do Windows só abre no Windows 10 pra cima). O resto é igual.

1. Baixe o ZIP do Windows e **extraia tudo** para uma pasta (não abra de dentro do ZIP).
2. Clique duas vezes em **`DB Universal.exe`**.
3. Abre uma **janela do programa** (sem tela preta): se você já tem conta
   neste PC, ele acha e oferece usar ela; senão, crie sua **senha master**
   (pelo menos 12 caracteres).
4. Pronto: a loja abre sozinha no seu navegador. Pra fechar o programa,
   botão direito no ícone do DB Universal perto do relógio e **Sair**.

Nas próximas vezes é só abrir o mesmo `DB Universal.exe` e digitar sua senha.
Quer um atalho na Área de Trabalho? Abra `extras/Instalar-atalho.bat` uma vez.

## Linux

1. Baixe e extraia o pacote Linux.
2. Abra o programa **`DB Universal`** (duplo clique ou pelo terminal).
3. Crie sua senha master e a loja abre no navegador.

Atalho nos aplicativos (opcional): `extras/Instalar-DB-Universal.sh`.

## Se algo der errado

- **Abriu e fechou rápido?** Extraia o ZIP inteiro para uma pasta de verdade
  (Área de Trabalho, Documentos) e abra de novo. Se der erro, uma janela
  explica o motivo em português — ela não fecha sozinha sem dizer nada.
- **A loja não abriu no navegador?** Abra de novo o `DB Universal.exe`:
  ele traz a loja de volta.
- **Já estava aberto?** Abrir de novo só traz a loja de volta, sem duplicar.

## Sua senha e seus dados

- A senha master **não fica salva**. Guarde bem: sem ela, sua conta não abre.
- **Sua conta mora neste PC**, num arquivo-cofre chamado
  `master-identity.vault` (dentro da pasta `data`). Apagar esse arquivo
  ou o PC quebrar, sem cópia já era — a senha sozinha não recupera nada
  sem o arquivo, e o arquivo sem a senha também não abre:
  ninguém recupera. Na primeira entrada a loja mostra um aviso grande com
  o botão **Guardar cópia da minha conta** — baixe o arquivo e suba no
  **Google Drive** ou copie pra um **pendrive**/outro disco.
- Seus dados ficam num lugar fixo do seu usuário (no Windows,
  `%LOCALAPPDATA%\DB Universal`), então atualizar o programa ou extrair
  em outra pasta não separa você da sua conta.
