# Run the compiled auditor with absolute paths and retain scheduler output.
[CmdletBinding()]
param(
    [ValidateSet('smoke','crawl')][string]$Mode = 'smoke',
    [string]$Output = "$env:LOCALAPPDATA\ISIP-Browser-Audit\reports",
    [switch]$Mobile
)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Exe = Join-Path $Root 'target\release\isip-browser-audit.exe'
if (!(Test-Path -LiteralPath $Exe)) { throw 'Build first with cargo build --release --locked' }
New-Item -ItemType Directory -Force -Path $Output | Out-Null
$Log = Join-Path $Output ('launcher-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
$AuditArgs = @('--config', (Join-Path $Root "config\$Mode.json"), '--output', $Output)
if ($Mobile) { $AuditArgs += '--mobile' }
& $Exe @AuditArgs *> $Log
$Code = $LASTEXITCODE
Get-Content -LiteralPath $Log
exit $Code
