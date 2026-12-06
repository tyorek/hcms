<#
.SYNOPSIS
  Restore Group Policy Objects from an HCMS DC backup zip. The only AD restore HCMS automates.
.PARAMETER Names
  GPO display names to restore. Empty means list only (dry run).
#>
param(
  [Parameter(Mandatory)] [string] $Zip,
  [string[]] $Names = @(),
  [switch] $Apply
)
$ErrorActionPreference = "Stop"
Import-Module GroupPolicy
$dir = Join-Path $env:ProgramData ("HCMS\restore-" + [guid]::NewGuid().ToString("N"))
Expand-Archive -Path $Zip -DestinationPath $dir
try {
  $gpoDir = Join-Path $dir "gpo"
  $backups = Get-ChildItem $gpoDir -Directory | ForEach-Object {
    [xml]$x = Get-Content (Join-Path $_.FullName "bkupInfo.xml")
    [pscustomobject]@{ Name = $x.BackupInst.GPODisplayName.'#cdata-section'; Id = $_.Name.Trim('{}') }
  }
  $result = @()
  foreach ($b in $backups) {
    $current = Get-GPO -Name $b.Name -ErrorAction SilentlyContinue
    $selected = ($Names.Count -gt 0) -and ($Names -contains $b.Name)
    $row = [ordered]@{ name = $b.Name; exists = [bool]$current; selected = $selected; restored = $false }
    if ($selected -and $Apply) {
      if ($current) { Restore-GPO -BackupId $b.Id -Path $gpoDir | Out-Null }
      else { Import-GPO -BackupId $b.Id -Path $gpoDir -TargetName $b.Name -CreateIfNeeded | Out-Null }
      $row.restored = $true
    }
    $result += [pscustomobject]$row
  }
  $result | ConvertTo-Json -Depth 3
}
finally { Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue }
