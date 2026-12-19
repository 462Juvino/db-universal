# Vitrine da loja (PWA)

Página pública instalável no celular, **só pra ver** os itens da loja
do DB Universal (capa, nome, tamanho, categoria, avaliação e
downloads). Quem quiser baixar usa o computador com o DB Universal —
a vitrine não tem link de download.

## Como ativar (uma vez, grátis)

1. No GitHub do repositório: **Settings → Pages**.
2. Em "Build and deployment", fonte **Deploy from a branch**.
3. Branch `main`, pasta **`/docs`**. Salvar.
4. Endereço da vitrine: **https://462juvino.github.io/db-universal/**
   (no celular, abrir e tocar em "Instalar app" / "Adicionar à tela inicial").

Também é preciso colar as regras novas em `firebase/database.rules.json`
no console do Firebase (o caminho `/vitrine` é novo), igual das outras vezes.

## Como funciona

- Cada computador com a vitrine ligada (interruptor em **Meu PC**,
  ligado por padrão) publica um resumo assinado do catálogo em
  `/vitrine/<id>` no Firebase, quando o catálogo muda.
- O resumo só leva metadados da loja: **nunca** endereço IP, caminho
  local, `node_id` ou quem guarda o quê.
- A página confere a assinatura Ed25519 de cada resumo antes de
  mostrar qualquer item: resumo forjado ou adulterado é recusado
  inteiro. Capa só entra pequena e com formato de imagem conferido.
- Sem internet, a página mostra o último catálogo visto.
