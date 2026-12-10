# DB Universal — Modelo de ameaças e governança

## Escopo

Este documento cobre o núcleo P2P autenticado, armazenamento de réplicas,
auditoria, reparo, descoberta e operação local. Não cobre infraestrutura externa, pagamentos,
carteiras ou valor monetário; moeda externa permanece fora do núcleo.

## Ativos protegidos

- Integridade e autenticidade de manifestos, chunks e réplicas.
- Chave privada e identidade local do nó.
- Estado de retomada, leases, catálogo e quarentena.
- Disponibilidade operacional e capacidade cedida pelo usuário.
- Metadados mínimos necessários para descoberta e auditoria.

## Ameaças e controles

| Ameaça | Controle existente | Limite residual |
|---|---|---|
| Peer falso ou identidade forjada | Handshake Ed25519, vínculo `node_id`/chave e verificação de sessão | Comprometimento da chave local exige recuperação manual |
| Replay de mensagens/auditorias | Nonce, `request_id`, sessão, sequência monotônica e expiração | Relógio/estado local comprometido pode exigir quarentena |
| Chunk ou manifesto adulterado | Hash SHA-256, Merkle root, assinatura e validação estrutural | Não prova que a fonte original é legítima sem curadoria/licença |
| Peer indisponível ou malicioso | Failover, auditoria, quarentena temporária e réplicas múltiplas | Ataque de disponibilidade em massa continua possível |
| Corrupção durante reparo | Staging, `verify`, troca atômica, backup e rollback | Falha simultânea de disco pode destruir a única cópia local |
| Exaustão de recursos | Limites de conexões, memória, chunks, transferências, leases e upload | Valores inadequados ainda podem degradar o equipamento |
| Vazamento de segredo na entrega | Guardiões de exportação e auditoria estática | Usuário pode expor arquivos após instalar/configurar |
| Abuso de contribuição | Perfis, quotas, modo desligado e limites configuráveis | Política de confiança/reputação ainda é inicial |
| Conteúdo ilícito ou sem licença | Separação técnica entre protocolo e catálogo; auditoria de integridade | Curadoria, takedown e licenciamento precisam de operação própria |
| Mudança maliciosa de software | Testes, prontidão estrita e revisão antes do empacotamento | Assinatura/reprodutibilidade de releases ainda é pendência |

## Regras operacionais

1. Não iniciar um nó com `security-check` reprovado.
2. Não selecionar automaticamente peer em quarentena ou sem auditoria válida.
3. Não publicar réplica antes de validar manifesto, hashes e tamanho final.
4. Não restaurar chave privada sem conferir segredo, chave pública, `node_id` e permissões.
5. Em dúvida de integridade, preservar o destino anterior e interromper a troca.
6. Suspender uma release se qualquer regressão, auditoria estática ou prontidão falhar.
7. Não ativar infraestrutura externa, recompensa monetária ou paymaster sem decisão explícita,
   revisão independente e plano de reversão.

## Governança mínima antes do lançamento público

- Definir mantenedor responsável por releases e resposta a incidentes.
- Registrar versão, hashes do código e changelog de cada pacote.
- Manter procedimento para revogar/rotacionar identidade comprometida.
- Definir política de conteúdo, licenças, denúncias e remoção aplicável.
- Fazer revisão independente de segurança e licença antes de operação pública.
- Testar restauração em máquina limpa e confirmar que nenhum estado privado é exportado.

## Critérios de reversão

Reverter a release e bloquear distribuição quando houver: aceitação de assinatura
inválida; replay aceito; corrupção publicada; vazamento de chave; falha de rollback;
quarentena ignorada; regressão crítica; ou divergência entre árvore validada e pacote.

## Estado

O núcleo técnico está aprovado pelos testes atuais (`55 passed`, regressões de Fases
5–7 e validação de árvore limpa). Este documento fecha o registro inicial de ameaças,
mas não substitui auditoria independente, revisão jurídica de conteúdo/licenças ou
assinatura formal de releases.
