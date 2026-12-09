
## Componentes executáveis atuais

- `policy-create`, `policy-sign` e `policy-verify` implementam políticas Ed25519 e quórum M/N.
- `proposal-create`, `proposal-vote` e `proposal-verify` implementam propostas com prazo e votação.
- `tombstone-create` e `tombstone-verify` implementam despublicação verificável.
- `points-spend` implementa débito local assinado, idempotente e sem saldo negativo.


## Bootstrap local de contas

Cada instalação mantém um `accounts.json` local, assinado pela chave pública do ADM geral. Quando o registro não existe, `account-create` cria a primeira conta com papel `adm-geral` e fixa essa chave como autoridade. O registro exige exatamente um ADM, valida assinaturas Ed25519 de cada conta e rejeita adulteração ou duplicidade. Se outra identidade tentar criar privilégios após o bootstrap, o comando informa o ADM existente e não cria outro automaticamente; novas contas autorizadas são registradas como `usuario`. O registro local não é exportado.


## Governança global da rede

A rede inicia em modo fundador. A identidade do criador atua como ADM master com controle total do bootstrap. Ela pode criar o conselho inicial e ativar a transição. Depois da ativação, a composição e as regras globais passam a exigir votação do conselho com quórum quase absoluto, recomendado como N-1.

Esse ADM master global é diferente do ADM geral local criado em cada instalação. O ADM local controla apenas o próprio nó. A especificação completa está em `NETWORK-GOVERNANCE.md`.
