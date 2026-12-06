<#
.SYNOPSIS
  List (default) or install pending Windows updates through the Windows Update Agent COM API.
  Never reboots unless -AllowReboot is given. HCMS runs this on one DC at a time.
#>
param([switch] $Apply, [switch] $AllowReboot)
$ErrorActionPreference = "Stop"
$s = New-Object -ComObject Microsoft.Update.Session
$r = $s.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$list = @($r.Updates | ForEach-Object { $_.Title })
$res = [ordered]@{ pending = $list; applied = $false; reboot_required = $false; rebooted = $false }
if ($Apply -and $r.Updates.Count -gt 0) {
  $coll = New-Object -ComObject Microsoft.Update.UpdateColl
  foreach ($u in $r.Updates) { if (-not $u.EulaAccepted) { $u.AcceptEula() }; [void]$coll.Add($u) }
  $d = $s.CreateUpdateDownloader(); $d.Updates = $coll; [void]$d.Download()
  $i = $s.CreateUpdateInstaller(); $i.Updates = $coll; $ir = $i.Install()
  $res.applied = $true; $res.result_code = $ir.ResultCode; $res.reboot_required = $ir.RebootRequired
  if ($ir.RebootRequired -and $AllowReboot) { $res.rebooted = $true; Restart-Computer -Force }
}
$res | ConvertTo-Json -Depth 3
