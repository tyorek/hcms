<#
.SYNOPSIS
  Issue an AD CS certificate for the WinRM HTTPS listener and bind it.
.DESCRIPTION
  Run on the domain controller, as an account that can enroll the listener template.
  HCMS then connects to TCP 5986 and checks the certificate against the enterprise CA.
  This script does not enable HTTP, does not enable basic auth, and does not call ntdsutil.
.PARAMETER Template
  Certificate template with Server Authentication. Default WinRM-HTTPS.
.PARAMETER CaConfig
  CA config string, for example "dc01\Lab-CA". Replace with the lab CA.
#>
param(
  [string] $Template = "WinRM-HTTPS",
  [string] $CaConfig = ""
)
$ErrorActionPreference = "Stop"
if (-not $CaConfig) { throw "Pass -CaConfig for the enterprise CA. Do not guess it." }

$inf = @"
[NewRequest]
Subject = "CN=$($env:COMPUTERNAME)"
KeyLength = 2048
MachineKeySet = TRUE
KeySpec = 1
Exportable = FALSE
RequestType = CMC
[RequestAttributes]
CertificateTemplate = $Template
"@
$path = Join-Path $env:TEMP "hcms-winrm.inf"
$req = Join-Path $env:TEMP "hcms-winrm.req"
$cer = Join-Path $env:TEMP "hcms-winrm.cer"
Set-Content -Path $path -Value $inf -Encoding ascii
certreq -new $path $req | Out-Null
certreq -submit -config $CaConfig $req $cer | Out-Null
certreq -accept $cer | Out-Null
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq "CN=$($env:COMPUTERNAME)" } | Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) { throw "The issued certificate was not found in the local machine store." }
winrm delete winrm/config/Listener?Address=*+Transport=HTTP 2>$null
winrm create winrm/config/Listener?Address=*+Transport=HTTPS "@{Hostname=`"$($env:COMPUTERNAME)`";CertificateThumbprint=`"$($cert.Thumbprint)`"}"
Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $false
Remove-Item -Force $path, $req, $cer -ErrorAction SilentlyContinue
[pscustomobject]@{
  thumbprint = $cert.Thumbprint
  not_after = $cert.NotAfter.ToUniversalTime().ToString("o")
  https = $true
  basic = $false
} | ConvertTo-Json
