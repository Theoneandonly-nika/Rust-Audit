# Optional user-level hourly smoke checks. No administrator privileges required.
# Run only after a successful manual test; this does not schedule a full crawl.
[CmdletBinding()]
param([string]$Name = 'ISIP Browser Smoke Audit')
$ErrorActionPreference = 'Stop'
$Runner = Join-Path $PSScriptRoot 'run-audit.ps1'
$Exe = Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\isip-browser-audit.exe'
if (!(Test-Path -LiteralPath $Exe)) { throw 'Build and test the executable first.' }
if (Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue) { throw "Task already exists: $Name. Inspect before replacing." }
$Action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -File `"$Runner`" -Mode smoke"
$Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 1)
$Settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -StartWhenAvailable -DontStopIfGoingOnBatteries
$Identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$Principal = New-ScheduledTaskPrincipal -UserId $Identity -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName $Name -Action $Action -Trigger $Trigger -Settings $Settings -Principal $Principal -Description 'Fresh-browser ISIP smoke checks. Laptop must be awake, connected, and user logged on.' | Out-Null
Write-Output "Registered $Name. Reports are under $env:LOCALAPPDATA\ISIP-Browser-Audit\reports"
Write-Output "Remove with Unregister-ScheduledTask -TaskName '$Name' -Confirm:`$false"
