# DB Universal — Decisão sobre blockchain/DBCoin

## Decisão atual

Blockchain, DBCoin, carteira, contratos, taxas e pagamentos ficam fora do núcleo e
não são iniciados automaticamente. A governança assinada, o quórum, o histórico de
regras, a votação e os pontos serão tratados como camada separada, conforme
`GOVERNANCE-ARCHITECTURE.md`, podendo receber ancoragem blockchain no futuro.

## Motivos

1. O protocolo P2P, a preservação, a replicação, a auditoria e o reparo funcionam
   sem blockchain.
2. Blockchain não resolve autenticidade de ROM, licença de conteúdo ou qualidade de
   réplica; esses problemas exigem hashes, assinaturas, governança e auditoria.
3. Um token adicionaria custódia, fraude, privacidade, conformidade, taxas,
   governança e superfície de ataque.
4. A prioridade atual é entregar um preservador descentralizado verificável,
   econômico e utilizável sem dinheiro ou carteira.
5. A implementação prematura consumiria créditos e poderia contaminar o núcleo com
   dependências e decisões irreversíveis.

Isso não significa deixar as regras desprotegidas: políticas assinadas, quórum,
votações idempotentes e histórico replicado podem proteger o sistema antes da
blockchain. A blockchain será considerada quando houver necessidade de consenso
público entre organizações independentes.

## O que já existe sem blockchain

- Pontos locais experimentais sem valor monetário.
- Livro-caixa assinado e idempotente para auditoria local.
- Provas de armazenamento e contestação operacional.
- Limites, anti-replay e validação de identidade.

Esses mecanismos não representam moeda e não prometem recompensa financeira.

## Pré-requisitos para reabrir a decisão

A blockchain só pode ser avaliada após aprovação explícita e depois de:

- revisão independente de segurança do núcleo;
- definição jurídica de conteúdo, licenças e jurisdição;
- modelo econômico e limites aprovados;
- especificação de custódia, recuperação e prevenção de fraude;
- escolha de rede, contratos e estratégia de migração;
- auditoria independente dos contratos e da carteira;
- testnet isolada sem alterar o modo gratuito;
- plano de desligamento e reversão.

## Critério de não adoção

Se esses pré-requisitos não forem satisfeitos, o DB Universal permanece sem
blockchain. Essa decisão preserva o funcionamento básico, reduz dependências e evita
transformar pontos locais em dinheiro automaticamente.
