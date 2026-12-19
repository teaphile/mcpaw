<#
.SYNOPSIS
  MCPANYWHERE - one-command installer for Windows.

.DESCRIPTION
  AUTO (default, one call): installs uv, a private Python, the package, a
  stable tunnel when one is configured (otherwise a permanent local-only
  service), a logon Scheduled Task, a 256-bit token and prints the MCP URL.
  Auto-detect never chooses the ephemeral `quick` provider. The wordmark is
  printed exactly once, by the Python CLI, never by this bootstrap.

      irm https://raw.githubusercontent.com/teaphile/mcpaw/main/install.ps1 | iex

  GUIDED MANUAL (explains every choice before writing anything):

      # from a checkout:
      powershell -ExecutionPolicy Bypass -File .\install.ps1 -Manual
      # or with a downloaded script (parameters cannot be appended to `iex`):
      & ([scriptblock]::Create((irm https://raw.githubusercontent.com/teaphile/mcpaw/main/install.ps1))) -Manual

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\install.ps1 -Tunnel ngrok -Domain your-name.ngrok-free.app
#>
[CmdletBinding()]
param(
  [ValidateSet('auto','manual')][string]$Mode = 'auto',
  [ValidateSet('auto','none','quick','cloudflare','ngrok','tailscale')][string]$Tunnel = $(if ($env:MCP_TUNNEL) { $env:MCP_TUNNEL } else { 'auto' }),
  [ValidateRange(1,65535)][int]$Port = $(if ($env:MCP_PORT) { [int]$env:MCP_PORT } else { 8000 }),
  [ValidateSet('','readonly','balanced','power','paranoid')][string]$ProfileName = '',
  [ValidateSet('','off','sensitive','all')][string]$Approvals = '',
  [string]$Domain = $(if ($env:MCP_DOMAIN) { $env:MCP_DOMAIN } else { '' }),
  [string]$Name = $(if ($env:MCP_TUNNEL_NAME) { $env:MCP_TUNNEL_NAME } else { '' }),
  [string]$Restrict = $(if ($env:MCP_ALLOWED_ROOTS) { $env:MCP_ALLOWED_ROOTS } else { '' }),
  [string]$Answers = '',
  [string]$Repo = $(if ($env:MCP_ANYWHERE_REPO) { $env:MCP_ANYWHERE_REPO } else { 'teaphile/mcpaw' }),
  [string]$Branch = $(if ($env:MCP_ANYWHERE_BRANCH) { $env:MCP_ANYWHERE_BRANCH } else { 'main' }),
  [string]$Version = $(if ($env:MCP_ANYWHERE_VERSION) { $env:MCP_ANYWHERE_VERSION } else { '' }),
  [switch]$FullAccess,
  [switch]$NoService,
  [switch]$DryRun,
  [switch]$Yes,
  [switch]$NoBanner,
  [switch]$Uninstall,
  [switch]$Check,
  [switch]$Manual,
  [switch]$Help
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
if ($Manual) { $Mode = 'manual' }

# Output contract: this bootstrap NEVER renders the product wordmark. The
# Python CLI owns the single framed banner and the structured final report
# (see src/mcp_anywhere/presentation.py). This layer only reports bootstrap
# steps, so automatic and guided setups each show exactly one wordmark.
function Show-BootstrapHeader {
  if ($NoBanner) { return }
  Write-Host ''
  Write-Host '  MCPANYWHERE / BOOTSTRAP'
  Write-Host '  ----------------------------------------------------------------------' -ForegroundColor DarkGray
  Write-Host '  Preparing a private Python runtime. The CLI prints the one wordmark'
  Write-Host '  and the complete access report after this stage.'
  Write-Host ''
}
function Say($m)  { Write-Host "  [BOOTSTRAP] $m" }
function Warn($m) { Write-Host "  [WARN] $m" -ForegroundColor Yellow }
function Die($m)  { throw "[ERROR] $m" }
function Get-File([string]$Url, [string]$Out) {
  Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Out -Headers @{ 'User-Agent' = 'mcpaw-installer/1' }
}
function Check-Sha256([string]$File, [string]$Expected) {
  if (-not $Expected) { return }
  $actual = (Get-FileHash -Algorithm SHA256 -Path $File).Hash.ToLowerInvariant()
  if ($actual -ne $Expected.ToLowerInvariant()) { Die "checksum mismatch for $File" }
  Say 'checksum      verified'
}

if ($Help) {
  if ($PSCommandPath) { Get-Help $PSCommandPath -Detailed } else { Write-Host (Get-Help about_Scripts) }
  return
}

Show-BootstrapHeader

$Data = if ($env:MCP_ANYWHERE_HOME) { $env:MCP_ANYWHERE_HOME } else { Join-Path $env:LOCALAPPDATA 'mcp-anywhere' }
$Bin  = Join-Path $Data 'bin'
$Venv = Join-Path $Data 'venv'
New-Item -ItemType Directory -Force -Path $Bin, (Join-Path $Data 'logs'), (Join-Path $Data 'src') | Out-Null

if ($Uninstall) {
  $Exe = Join-Path $Venv 'Scripts\mcp-anywhere.exe'
  if (Test-Path $Exe) { & $Exe uninstall --purge }
  else {
    schtasks /Delete /TN 'mcp-anywhere' /F 2>$null
    Remove-Item -Recurse -Force $Data -ErrorAction SilentlyContinue
    Say 'removed'
  }
  return
}

# -- source ----------------------------------------------------------------
$Src = $null
if ($PSCommandPath -and (Test-Path (Join-Path (Split-Path $PSCommandPath) 'pyproject.toml'))) {
  $Src = Split-Path $PSCommandPath
  Say "mode         installing from local checkout: $Src"
} else {
  $refKind = 'heads'; $ref = $Branch
  if ($Version) { $refKind = 'tags'; $ref = $Version }
  $url = "https://github.com/$Repo/archive/refs/$refKind/$ref.zip"
  Say "downloading  $url"
  $tmp = Join-Path ([IO.Path]::GetTempPath()) ("mcpaw-" + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Force -Path $tmp | Out-Null
  try {
    $zip = Join-Path $tmp 'source.zip'
    Get-File $url $zip
    Check-Sha256 $zip $env:MCP_ANYWHERE_SHA256
    Expand-Archive -Path $zip -DestinationPath (Join-Path $tmp 'unpacked') -Force
    $inner = Get-ChildItem (Join-Path $tmp 'unpacked') -Directory | Select-Object -First 1
    if (-not $inner -or -not (Test-Path (Join-Path $inner.FullName 'pyproject.toml'))) {
      Die 'the archive is not an MCPANYWHERE source tree'
    }
    $Src = Join-Path $tmp 'unpacked'
    $Src = $inner.FullName
  } catch { Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue; throw }
  $Script:TmpDir = $tmp
}

# -- uv --------------------------------------------------------------------
$UvCmd = Get-Command uv -ErrorAction SilentlyContinue
if ($UvCmd) { $Uv = $UvCmd.Source }
elseif (Test-Path (Join-Path $Bin 'uv.exe')) { $Uv = Join-Path $Bin 'uv.exe' }
else {
  Say "installing   uv (private, inside $Bin)"
  $arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    'ARM64' { 'aarch64' }
    'AMD64' { 'x86_64' }
    default { 'x86_64' }
  }
  $uvUrl = "https://github.com/astral-sh/uv/releases/latest/download/uv-$arch-pc-windows-msvc.zip"
  $uvZip = Join-Path $Bin 'uv-download.zip'
  Get-File $uvUrl $uvZip
  Check-Sha256 $uvZip $env:MCP_UV_SHA256
  Expand-Archive -Path $uvZip -DestinationPath (Join-Path $Bin 'uv-tmp') -Force
  $uvExe = Get-ChildItem (Join-Path $Bin 'uv-tmp') -Filter 'uv.exe' -Recurse | Select-Object -First 1
  if (-not $uvExe) { Die 'uv.exe was not found in the archive' }
  Move-Item $uvExe.FullName (Join-Path $Bin 'uv.exe') -Force
  Remove-Item -Recurse -Force (Join-Path $Bin 'uv-tmp'), $uvZip -ErrorAction SilentlyContinue
  $Uv = Join-Path $Bin 'uv.exe'
}
Say "uv           $Uv"

# -- venv + package --------------------------------------------------------
$Py = Join-Path $Venv 'Scripts\python.exe'
if (-not (Test-Path $Py)) {
  Say 'creating     private Python virtualenv'
  & $Uv python install --quiet 3.12 2>$null
  & $Uv venv $Venv --python 3.12 2>$null
  if (-not (Test-Path $Py)) { & $Uv venv $Venv }
  if (-not (Test-Path $Py)) { Die 'could not create a virtualenv (Python 3.10+ required)' }
}
Say "installing   mcp-anywhere into $Venv"
& $Uv pip install --python $Py --quiet --upgrade $Src
if ($LASTEXITCODE -ne 0) { Die 'package installation failed' }
$Exe = Join-Path $Venv 'Scripts\mcp-anywhere.exe'
if (-not (Test-Path $Exe)) { Die 'mcp-anywhere entry point was not created' }

# -- configure / start -----------------------------------------------------
if ($Mode -eq 'manual') {
  Say 'handing off to Python CLI (GUIDED SETUP)'
  $wiz = @('setup')
  if ($Answers) { $wiz += @('--answers', $Answers) }
  if ($DryRun) { $wiz += '--dry-run' }
  if ($NoBanner) { $wiz += '--no-banner' }
  & $Exe @wiz
} else {
  Say 'handing off to Python CLI (AUTOMATIC INSTALL, one call)'
  $cliArgs = @('install', '--tunnel', $Tunnel, '--port', "$Port")
  if ($ProfileName) { $cliArgs += @('--profile', $ProfileName) }
  if ($Approvals)  { $cliArgs += @('--approvals', $Approvals) }
  if ($Domain)     { $cliArgs += @('--domain', $Domain) }
  if ($Name)       { $cliArgs += @('--name', $Name) }
  if ($Restrict)   { $cliArgs += @('--restrict', $Restrict) }
  if ($FullAccess) { $cliArgs += '--full-access' }
  if ($NoService)  { $cliArgs += '--no-service' }
  if ($DryRun)     { $cliArgs += '--dry-run' }
  if ($Yes)        { $cliArgs += @('--yes', '--accept-risk') }
  if ($NoBanner)   { $cliArgs += '--no-banner' }
  & $Exe @cliArgs
}

if ($Check) {
  Say 'running diagnostics'
  & $Exe doctor
}

if ($Script:TmpDir) { Remove-Item -Recurse -Force $Script:TmpDir -ErrorAction SilentlyContinue }
