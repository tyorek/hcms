<#
.SYNOPSIS
  HCMS domain controller config export. Read-only against AD; writes only under C:\ProgramData\HCMS.
.DESCRIPTION
  Produces one zip with: GPO backups (Backup-GPO -All), an XML GPO report, exports of primary DNS zones,
  an LDIF export of OUs, groups, users and computers (no password data: AD never returns it to ldifde),
  domain/forest/FSMO facts as JSON. Optionally starts a Windows Server Backup system state backup to a
  local target when -SystemStateTarget is given (that backup stays on the DC's target, it is not copied).
#>
param(
  [Parameter(Mandatory)] [string] $OutZip,
  [string] $SystemStateTarget = ""
)
$ErrorActionPreference = "Stop"
Import-Module ActiveDirectory, GroupPolicy, DnsServer
$root  = Join-Path $env:ProgramData "HCMS"
$stage = Join-Path $root ("stage-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $stage, "$stage\gpo", "$stage\dns", "$stage\ad" | Out-Null
try {
  $domain = Get-ADDomain
  Backup-GPO -All -Path "$stage\gpo" | Out-Null
  Get-GPOReport -All -ReportType Xml -Path "$stage\gpo-report.xml"

  $dnsTmp = "hcms-" + [guid]::NewGuid().ToString("N")
  New-Item -ItemType Directory -Force -Path "$env:SystemRoot\System32\dns\$dnsTmp" | Out-Null
  Get-DnsServerZone | Where-Object { -not $_.IsAutoCreated -and $_.ZoneType -eq "Primary" -and $_.ZoneName -ne "TrustAnchors" } | ForEach-Object {
    $f = "$dnsTmp\" + ($_.ZoneName -replace '[^A-Za-z0-9._-]', '_') + ".dns"
    Export-DnsServerZone -Name $_.ZoneName -FileName $f
    Move-Item "$env:SystemRoot\System32\dns\$f" "$stage\dns\"
  }
  Remove-Item -Recurse -Force "$env:SystemRoot\System32\dns\$dnsTmp"

  $omit = "whenChanged,uSNChanged,uSNCreated,lastLogon,lastLogonTimestamp,logonCount,badPwdCount,badPasswordTime,lastLogoff,dSCorePropagationData,msDS-LastSuccessfulInteractiveLogonTime,replPropertyMetaData"
  & ldifde -f "$stage\ad\objects.ldf" -d $domain.DistinguishedName -p subtree `
      -r "(|(objectClass=organizationalUnit)(objectClass=group)(objectClass=user)(objectClass=computer))" `
      -o $omit -u | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "ldifde exited $LASTEXITCODE" }

  $facts = [ordered]@{
    domain = $domain | Select-Object DNSRoot, NetBIOSName, DomainMode, PDCEmulator, RIDMaster, InfrastructureMaster, DistinguishedName
    forest = Get-ADForest | Select-Object Name, ForestMode, SchemaMaster, DomainNamingMaster, UPNSuffixes, Sites
    dcs    = Get-ADDomainController -Filter * | Select-Object HostName, IPv4Address, Site, IsGlobalCatalog, OperatingSystem, OperatingSystemVersion
    os     = (Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber)
  }
  $facts | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 "$stage\domain.json"

  if ($SystemStateTarget) {
    $wb = & wbadmin start systemstatebackup "-backupTarget:$SystemStateTarget" -quiet 2>&1
    $wb | Set-Content -Encoding UTF8 "$stage\systemstate.log"
  }
  if (Test-Path $OutZip) { Remove-Item -Force $OutZip }
  Compress-Archive -Path "$stage\*" -DestinationPath $OutZip -CompressionLevel Optimal
  Write-Output ("zip=" + $OutZip)
}
finally {
  Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
}
