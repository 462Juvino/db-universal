$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Binary = Join-Path $Root 'db-fase0.exe'
$Data = Join-Path $Root 'data'
$Package = Join-Path $Data 'package'
$Vault = Join-Path $Data 'master-identity.vault'
$Ui = Join-Path $Root 'ui\index.html'

if (!(Test-Path $Binary)) { Write-Host 'Executável não encontrado. Baixe o pacote portátil correto.'; Read-Host 'Enter para sair'; exit 1 }
New-Item -ItemType Directory -Force -Path $Data | Out-Null
if (!(Test-Path (Join-Path $Package 'manifest.json'))) {
  Add-Type -AssemblyName System.Windows.Forms
  $dialog = New-Object System.Windows.Forms.OpenFileDialog
  $dialog.Title = 'Escolha o primeiro arquivo para preservar'
  $dialog.Filter = 'Todos os arquivos (*.*)|*.*'
  if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { Write-Host 'Nenhum arquivo escolhido.'; exit 0 }
  & $Binary pack $dialog.FileName --output $Package
}
if (!(Test-Path $Vault)) { & $Binary identity-secure-init $Vault | Out-Host }
Start-Process $Ui
Write-Host 'DB Universal iniciado.'
Write-Host 'A vitrine foi aberta no navegador.'
Write-Host 'Digite a senha master nesta mesma janela quando o núcleo solicitar.'
Write-Host 'Para encerrar normalmente, digite exit e pressione Enter.'
& $Binary serve $Package --bind '127.0.0.1:7000' --identity $Vault
Write-Host ''
Write-Host 'O núcleo foi encerrado ou encontrou um erro. Esta janela ficará aberta para você copiar a mensagem.' -ForegroundColor Yellow
do {
  $command = Read-Host 'Digite exit e pressione Enter para fechar'
} while ($command -cne 'exit')
