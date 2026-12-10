# DB Universal — Política de release e atualização

## Princípios

Releases são geradas somente a partir de uma árvore limpa, sem identidade,
catálogo, quarentena, chaves ou `target`. O núcleo deve continuar funcionando sem
infraestrutura externa, carteira, pagamento ou serviço central obrigatório.

## Checklist obrigatório

1. Revisar mudanças e atualizar `ROADMAP.md`, `STATUS-CONTINUIDADE.md` e a revisão final.
2. Executar `scripts/final_validation.sh`.
3. Gerar uma árvore limpa com `scripts/prepare_delivery_tree.sh`.
4. Confirmar `EXPORT_SAFETY=OK`, `STATIC_SECURITY_AUDIT=OK` e `RELEASE_READINESS=OK`.
5. Executar a regressão na árvore limpa e comparar o commit/árvore revisado.
6. Registrar versão, data, hash do código e resultado dos testes antes de publicar.

## Atualização segura

A atualização deve ser instalada em diretório separado, validada e só então ativada.
O estado privado local deve permanecer fora do pacote e ser preservado durante a
troca. Se a nova versão falhar no `security-check`, na inicialização, na auditoria
ou na regressão, manter a versão anterior e interromper a ativação.

Não executar migração destrutiva automaticamente. Formatos de estado incompatíveis
devem ser rejeitados ou convertidos para uma cópia temporária com possibilidade de
retorno.

## Recuperação de identidade

Em caso de suspeita de comprometimento, desligar o nó, preservar os logs mínimos,
revogar manualmente a confiança no peer e criar nova identidade. O backup só pode
ser restaurado quando segredo, chave pública, `node_id` e permissões forem conferidos.
A chave privada nunca deve ser enviada junto com código, logs ou pacote de entrega.

## Reversão

A versão anterior é mantida até a nova versão concluir validação operacional. A
reversão é obrigatória diante de assinatura inválida, replay aceito, corrupção,
fuga de segredo, falha de rollback, quebra de quarentena ou regressão crítica.

## Estado

Esta política é operacional e não constitui assinatura criptográfica de release.
Assinatura formal, distribuição pública e verificação independente continuam como
etapas de lançamento controlado.
