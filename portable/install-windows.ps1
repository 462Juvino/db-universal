$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Launcher = Join-Path $Root 'DB Universal.exe'
if (!(Test-Path $Launcher)) {
  Write-Host 'Nao encontrei o DB Universal.exe. Extraia o ZIP inteiro e tente de novo.' -ForegroundColor Yellow
  Read-Host 'Aperte Enter para sair'
  exit 1
}
$Shell = New-Object -ComObject WScript.Shell
foreach ($Folder in @([Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs'))) {
  if ($Folder -and (Test-Path $Folder)) {
    $Shortcut = $Shell.CreateShortcut((Join-Path $Folder 'DB Universal.lnk'))
    $Shortcut.TargetPath = $Launcher
    $Shortcut.IconLocation = $Launcher
    $Shortcut.WorkingDirectory = $Root
    $Shortcut.Description = 'DB Universal - seus arquivos guardados'
    $Shortcut.Save()
  }
}
Write-Host ''
Write-Host 'Pronto! Criei o atalho "DB Universal" na Area de Trabalho e no Menu Iniciar.' -ForegroundColor Green
Write-Host 'Agora e so clicar duas vezes no atalho, criar sua senha e usar.'
Write-Host ''
$Answer = Read-Host 'Quer abrir o DB Universal agora? (s/n)'
if ($Answer -match '^[sS]') { Start-Process $Launcher }
