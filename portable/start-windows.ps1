$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Binary = Join-Path $Root 'db-fase0.exe'
$Data = Join-Path $Root 'data'
$Package = Join-Path $Data 'package'
$Vault = Join-Path $Data 'master-identity.vault'
$Url = 'http://127.0.0.1:7000/'

Write-Host ''
Write-Host '========================================' -ForegroundColor Cyan
Write-Host '  DB Universal - seus arquivos guardados' -ForegroundColor Cyan
Write-Host '========================================' -ForegroundColor Cyan
Write-Host ''

if (!(Test-Path $Binary)) {
  Write-Host 'Nao encontrei o programa nesta pasta.' -ForegroundColor Yellow
  Write-Host 'Baixe o pacote do Windows, extraia o ZIP inteiro para uma pasta e abra de novo.'
  Read-Host 'Aperte Enter para sair'
  exit 1
}
New-Item -ItemType Directory -Force -Path $Data | Out-Null

if (!(Test-Path (Join-Path $Package 'manifest.json'))) {
  Write-Host 'Primeira vez por aqui? Vamos deixar tudo pronto.'
  $Welcome = Join-Path $Data 'Bem-vindo ao DB Universal.txt'
  @(
    'Bem-vindo ao DB Universal!',
    '',
    'Este e o seu primeiro arquivo guardado.',
    'Na tela que vai abrir, voce pode:',
    '- baixar arquivos da loja;',
    '- arrastar um arquivo seu para guardar;',
    '- ver quanto do seu PC esta sendo usado e pausar quando quiser.',
    '',
    'Sem comandos. Sem complicacao.'
  ) | Set-Content -Path $Welcome -Encoding UTF8
  & $Binary pack $Welcome --output $Package | Out-Null
  Remove-Item $Welcome -ErrorAction SilentlyContinue
}

if (!(Test-Path $Vault)) {
  Write-Host ''
  Write-Host 'Crie sua senha master (pelo menos 12 caracteres).'
  Write-Host 'Ela protege sua conta e nao fica salva em lugar nenhum. Guarde bem!'
  & $Binary identity-secure-init $Vault | Out-Host
}

Write-Host ''
Write-Host 'Digite sua senha master para abrir o DB Universal.'
Write-Host 'A loja abre sozinha no navegador em seguida.'
Write-Host 'Para fechar o programa, feche esta janela ou aperte Ctrl+C.'
Write-Host ''

# Espera o programa responder e abre a loja no navegador.
Start-Job -ScriptBlock {
  param($Url)
  for ($i = 0; $i -lt 120; $i++) {
    try {
      Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 ($Url + 'api/v1/health') | Out-Null
      Start-Process $Url
      break
    } catch { Start-Sleep -Milliseconds 500 }
  }
} -ArgumentList $Url | Out-Null

& $Binary serve $Package --bind '127.0.0.1:7000' --identity $Vault
Write-Host ''
Write-Host 'O DB Universal fechou. Se apareceu algum erro acima, copie a mensagem.' -ForegroundColor Yellow
do {
  $command = Read-Host 'Digite exit e aperte Enter para fechar esta janela'
} while ($command -cne 'exit')
