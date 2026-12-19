<#
.SYNOPSIS
  Remove MCPANYWHERE completely: Scheduled Task, venv, logs, config and tokens.
.EXAMPLE
  irm https://raw.githubusercontent.com/teaphile/mcpaw/main/scripts/uninstall.ps1 | iex
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1
#>
$ErrorActionPreference = 'Stop'
$Data = if ($env:MCP_ANYWHERE_HOME) { $env:MCP_ANYWHERE_HOME } else { Join-Path $env:LOCALAPPDATA 'mcp-anywhere' }
$Conf = if ($env:MCP_ANYWHERE_CONFIG_DIR) { $env:MCP_ANYWHERE_CONFIG_DIR } else { Join-Path $env:APPDATA 'mcp-anywhere' }
$Exe  = Join-Path $Data 'venv\Scripts\mcp-anywhere.exe'

Write-Host '  MCPANYWHERE uninstall'
Write-Host "  data    $Data"
Write-Host "  config  $Conf"

if (Test-Path $Exe) {
  try { & $Exe uninstall --purge } catch { Write-Host "  ! CLI uninstall: $_" }
} else {
  schtasks /Delete /TN 'mcp-anywhere' /F 2>$null
}

foreach ($name in @('config.json', 'tokens.json', 'token')) {
  Remove-Item -Force (Join-Path $Conf $name) -ErrorAction SilentlyContinue
}
Remove-Item -Recurse -Force $Data -ErrorAction SilentlyContinue
Remove-Item -Force $Conf -ErrorAction SilentlyContinue
Write-Host '  removed. (the workspace folder with your files was NOT deleted)'
