# DB Universal — Resposta a incidentes

## Classificação imediata

- **Crítico:** chave exposta, assinatura inválida aceita, corrupção publicada,
  replay aceito ou perda de rollback.
- **Alto:** quarentena ignorada, falha de isolamento, exaustão persistente de
  recursos ou múltiplas réplicas indisponíveis.
- **Moderado:** peer instável, réplica degradada isolada ou falha de atualização
  sem impacto na versão anterior.

## Contenção

1. Interromper o nó ou a operação afetada sem apagar estado para análise.
2. Remover o peer suspeito do catálogo e aplicar quarentena.
3. Não publicar nem reparar a partir de fonte não auditada.
4. Preservar manifestos, relatórios e logs necessários, removendo segredos.
5. Se houver chave comprometida, rotacionar a identidade antes de reativar o nó.

## Recuperação

Executar `security-check`, validar a identidade, auditar réplicas e reparar apenas
com fonte autenticada. Usar staging e `verify`; nunca substituir diretamente uma
réplica por conteúdo não verificado. Em falha, preservar o destino anterior e
reverter a atualização.

## Encerramento

O incidente só pode ser encerrado após: causa registrada; peer/versão afetada
isolado; integridade conferida; testes de regressão aprovados; ausência de segredo
no pacote; e ação preventiva anotada no status do projeto.

## Conteúdo, privacidade e licenças

O protocolo transporta bytes e metadados de integridade; isso não concede licença
sobre o conteúdo. Antes de operação pública, o mantenedor deve definir política de
catálogo, denúncias, remoção, retenção mínima de metadados e atendimento a leis
aplicáveis. O projeto não deve prometer anonimato: descoberta, endereços e auditoria
podem revelar metadados operacionais aos peers.

## Escalonamento

Sem responsável de release, procedimento de revogação e revisão independente, a
operação deve permanecer limitada a testes controlados. infraestrutura externa, recompensas e
pagamentos não fazem parte da resposta e continuam bloqueados.
