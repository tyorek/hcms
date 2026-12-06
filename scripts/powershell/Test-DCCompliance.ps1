<#
.SYNOPSIS
  HCMS compliance checks for a domain controller. Read-only. Prints JSON: [{id,title,status,detail}].
#>
$ErrorActionPreference = "Continue"
$out = New-Object System.Collections.Generic.List[object]
function Add-Check($id, $title, $status, $detail = "") { $out.Add([ordered]@{ id = $id; title = $title; status = $status; detail = "$detail" }) }

try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
  $n = $r.Updates.Count
  $sec = @($r.Updates | Where-Object { $_.MsrcSeverity }).Count
  Add-Check "win.updates" "No pending Windows updates" ($(if ($n -eq 0) { "pass" } else { "fail" })) "$n pending, $sec with MSRC severity"
} catch { Add-Check "win.updates" "No pending Windows updates" "unknown" $_.Exception.Message }

$reboot = (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired") -or
          (Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")
Add-Check "win.reboot" "No reboot pending" ($(if ($reboot) { "warn" } else { "pass" }))

$fw = Get-NetFirewallProfile | Where-Object { -not $_.Enabled }
Add-Check "win.firewall" "Windows Firewall on for all profiles" ($(if ($fw) { "fail" } else { "pass" })) (($fw.Name) -join ",")

$smb1 = (Get-SmbServerConfiguration).EnableSMB1Protocol
Add-Check "win.smb1" "SMBv1 server disabled" ($(if ($smb1) { "fail" } else { "pass" }))

try { $mp = Get-MpComputerStatus; Add-Check "win.defender" "Defender real-time protection on" ($(if ($mp.RealTimeProtectionEnabled) { "pass" } else { "fail" })) "signatures $($mp.AntivirusSignatureLastUpdated)" }
catch { Add-Check "win.defender" "Defender real-time protection on" "unknown" $_.Exception.Message }

try {
  $fails = Get-ADReplicationFailure -Target $env:COMPUTERNAME -ErrorAction Stop | Where-Object { $_.FailureCount -gt 0 }
  Add-Check "ad.replication" "No AD replication failures" ($(if ($fails) { "fail" } else { "pass" })) (($fails | ForEach-Object { "$($_.Partner): $($_.LastError)" }) -join "; ")
} catch { Add-Check "ad.replication" "No AD replication failures" "unknown" $_.Exception.Message }

$dcdiag = & dcdiag /q 2>&1
Add-Check "ad.dcdiag" "dcdiag /q reports no failures" ($(if ($LASTEXITCODE -eq 0 -and -not $dcdiag) { "pass" } else { "fail" })) (($dcdiag | Select-Object -First 5) -join " | ")

$w32 = & w32tm /query /status 2>&1 | Out-String
Add-Check "win.time" "Time service synchronised" ($(if ($w32 -match "Last Successful Sync Time") { "pass" } else { "warn" })) (($w32 -split "`n" | Select-String "Source") -join "")

$ldapSign = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters" -ErrorAction SilentlyContinue).LDAPServerIntegrity
Add-Check "ad.ldap_signing" "LDAP signing required (LDAPServerIntegrity=2)" ($(if ($ldapSign -eq 2) { "pass" } else { "warn" })) "value=$ldapSign"

$out | ConvertTo-Json -Depth 3
