# Governança global da rede

## Regra escolhida pelo fundador

A rede começa em **modo fundador**. A primeira identidade do criador é registrada como ADM master fundador. Nesse período, ela possui controle total sobre a configuração inicial da governança, a criação do conselho, a escolha dos primeiros conselheiros e a definição da política de transição.

A chave do ADM master é uma chave privada local. Ela não entra no repositório, em releases, na UI ou em pacotes compartilhados.

## Criação do conselho

O ADM master pode cadastrar os primeiros conselheiros. Cada conselheiro é identificado por uma chave pública Ed25519. O cadastro deve conter pelo menos três membros para evitar que uma única pessoa controle o conselho.

Quando o fundador considerar a composição pronta, ele ativa o **modo conselho**. Essa mudança é assinada pelo ADM master e registra a composição inicial, a versão e o quórum.

A partir da ativação, o ADM master deixa de alterar sozinho a composição do conselho. A autoridade operacional passa para as regras assinadas do conselho.

## Quórum quase absoluto

O padrão recomendado é `N-1`, onde `N` é o número de conselheiros ativos. Assim, um conselho de três pessoas exige duas aprovações. Um conselho de cinco exige quatro. O quórum não pode ser menor que dois.

O quórum vale para adicionar conselheiros, remover conselheiros, trocar funções, alterar regras de conteúdo, aprovar releases de protocolo e substituir chaves comprometidas.

Uma proposta precisa ter ação, justificativa, autor, prazo, lista de votos distintos e assinaturas Ed25519. Votos duplicados, expirados, feitos por pessoa fora do conselho ou ligados a uma proposta adulterada são rejeitados.

## Remoção e entrada de conselheiros

Para adicionar alguém, o conselho vota a chave pública, o identificador e o motivo da entrada. Para remover alguém, o conselho vota o identificador e a justificativa. A aplicação só ocorre depois do quórum.

Uma remoção não pode deixar o conselho abaixo de três membros. O sistema também impede um quórum maior que a quantidade de membros ativos. Se uma chave for comprometida, a substituição deve ocorrer por uma proposta aprovada, com registro da chave revogada.

## Limites do ADM master

O ADM master tem controle total somente durante o bootstrap. Depois da ativação do conselho, não pode ignorar assinaturas, criar conselheiros unilateralmente, apagar o histórico ou alterar uma decisão aprovada.

A transição deve ser irreversível no arquivo de governança. Uma restauração só pode usar um estado anterior que também tenha assinatura válida e esteja autorizado pela política de recuperação.

## Escopos separados

O ADM de uma instalação continua administrando apenas o próprio computador, suas cotas, identidade, armazenamento e réplicas. Ele não recebe autoridade global por ser o primeiro ADM local.

Moderadores cuidam de denúncias e análise de conteúdo. Guardiões técnicos cuidam de releases, chaves comprometidas e incidentes. O conselho decide mudanças globais. As funções não devem compartilhar uma única chave quando a rede entrar em operação pública.

## Estado de implementação

O núcleo já possui Ed25519, políticas M/N, propostas, votos, tombstones, auditoria e proteção contra replay. O registro global assinado agora possui os estados `fundador` e `conselho`, comandos de ativação, propostas de composição, votação N-1 e aplicação de mudanças com validação de chaves. A regressão `scripts/test_network_governance.sh` cobre bootstrap, ativação, entrada de conselheiro e quórum. infraestrutura externa não é necessária para essa etapa.
