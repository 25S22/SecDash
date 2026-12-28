<#
 Installs Secdash as a start-at-boot task on a Windows Server / PC, with an inbound firewall rule for the domain network.
 Run once from an elevated PowerShell:   .\deploy\windows\install-service.ps1 -Port 8443
 Needs: Python 3.9+, and a secrets.bat next to run.bat (see secrets.example.bat).
 Uses the built-in Task Scheduler, so no extra software. Remove with:  Unregister-ScheduledTask Secdash -Confirm:$false
#>
param(
  [int]$Port = 8443,
  [string]$RunAs = "SYSTEM",            # better: a dedicated low-privilege account, e.g. "CORP\svc-secdash" (then pass -Password)
  [string]$Password = "",
  [string]$Profiles = "Domain"          # firewall profiles the rule applies to: Domain, Private, Public (comma separated)
)
$ErrorActionPreference = "Stop"
$dir = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if (-not (Test-Path (Join-Path $dir "secrets.bat"))) { throw "Create $dir\secrets.bat first (copy secrets.example.bat) and set SECDASH_CODE there." }
if (-not (Select-String -Path (Join-Path $dir "secrets.bat") -Pattern "^\s*set\s+SECDASH_CODE=\S{12,}" -Quiet)) { throw "secrets.bat needs set SECDASH_CODE=<at least 12 characters>." }

# 1. firewall: only the domain network, only this port
Get-NetFirewallRule -DisplayName "Secdash" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName "Secdash" -Direction Inbound -Protocol TCP -LocalPort $Port -Profile $Profiles -Action Allow | Out-Null

# 2. start at boot, restart every minute if it dies, never time out
$action   = New-ScheduledTaskAction -Execute (Join-Path $dir "run.bat") -WorkingDirectory $dir
$trigger  = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries
Unregister-ScheduledTask -TaskName "Secdash" -Confirm:$false -ErrorAction SilentlyContinue
if ($RunAs -eq "SYSTEM") { $p = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Limited; Register-ScheduledTask -TaskName "Secdash" -Action $action -Trigger $trigger -Settings $settings -Principal $p | Out-Null }
else { Register-ScheduledTask -TaskName "Secdash" -Action $action -Trigger $trigger -Settings $settings -User $RunAs -Password $Password -RunLevel Limited | Out-Null }

# 3. keep the keys private: only Administrators, SYSTEM and the run-as account may read secrets.bat
$acl = Get-Acl (Join-Path $dir "secrets.bat"); $acl.SetAccessRuleProtection($true, $false)
foreach ($id in @("BUILTIN\Administrators", "NT AUTHORITY\SYSTEM", $RunAs)) { $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($id, "Read", "Allow"))) }
Set-Acl (Join-Path $dir "secrets.bat") $acl

Start-ScheduledTask -TaskName "Secdash"
Write-Host "Secdash is starting. Check it from another PC on the network:  http://$env:COMPUTERNAME`:$Port/healthz   (should answer {""ok"":true})"
Write-Host "Colleagues browse to http://<dns-name>:$Port/ and enter the access code. Put it behind HTTPS (see README, 'Windows Server')."
