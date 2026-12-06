# Requires Domain Admin. Run once per DC (account is domain-wide).
# Does not print the password. Reads it from -PasswordFile (single line, no BOM).
# Does not enable WinRM HTTP or Basic auth.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PasswordFile,

    [string]$SamAccountName = "hcms-backup",
    [Parameter(Mandatory = $true)][string]$UpnSuffix,
    [string]$DisplayName = "HCMS backup",
    [string]$OuPath,
    [string]$CaConfig,
    [string]$CertificateTemplate = "WinRM-HTTPS",
    [string]$CaOutFile,
    [switch]$SkipAccount,
    [switch]$SkipWinRM
)

$ErrorActionPreference = "Stop"

function Get-PasswordFromFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Password file not found: $Path"
    }
    $raw = [System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path)).Trim()
    if ([string]::IsNullOrWhiteSpace($raw)) {
        throw "Password file is empty: $Path"
    }
    return ConvertTo-SecureString -String $raw -AsPlainText -Force
}

function Get-DetectedCaConfig {
    $dump = certutil -dump 2>$null | Out-String
    $m = [regex]::Match($dump, "Config:\s*(\S+\\\S+)")
    if ($m.Success) { return $m.Groups[1].Value }
    return $null
}

function Ensure-HcmsAccount {
    param($SecurePassword)
    Import-Module ActiveDirectory
    $upn = "$SamAccountName@$UpnSuffix"
    $existing = Get-ADUser -Filter "SamAccountName -eq '$SamAccountName'" -ErrorAction SilentlyContinue
    if (-not $OuPath) {
        $domain = Get-ADDomain
        $OuPath = "CN=Users,$($domain.DistinguishedName)"
    }
    if (-not $existing) {
        New-ADUser -Name $DisplayName `
            -SamAccountName $SamAccountName `
            -UserPrincipalName $upn `
            -DisplayName $DisplayName `
            -Path $OuPath `
            -AccountPassword $SecurePassword `
            -Enabled $true `
            -PasswordNeverExpires $true `
            -ChangePasswordAtLogon $false `
            -Description "HCMS least-privilege backup account (GPO/DNS/WinRM). Created by Enroll-HcmsAdAccount.ps1."
        Write-Host "Created AD user $upn in $OuPath"
    } else {
        Set-ADAccountPassword -Identity $SamAccountName -NewPassword $SecurePassword -Reset
        Set-ADUser -Identity $SamAccountName -Enabled $true -PasswordNeverExpires $true -ChangePasswordAtLogon $false
        Write-Host "Reset password on existing user $upn"
    }

    $groups = @(
        "Backup Operators",
        "Remote Management Users",
        "DnsAdmins",
        "Group Policy Creator Owners"
    )
    foreach ($g in $groups) {
        $member = Get-ADGroupMember -Identity $g -Recursive -ErrorAction SilentlyContinue | Where-Object { $_.SamAccountName -eq $SamAccountName }
        if (-not $member) {
            Add-ADGroupMember -Identity $g -Members $SamAccountName
            Write-Host "Added $SamAccountName to $g"
        } else {
            Write-Host "$SamAccountName already in $g"
        }
    }
    Write-Host "Optional follow-up (not applied here): in Default Domain Controllers Policy, add $upn to 'Deny log on locally' and 'Deny log on through Remote Desktop Services'."
}

function Export-EnterpriseCaPem {
    param([string]$Dest)
    $cer = [System.IO.Path]::ChangeExtension($Dest, ".cer")
    $ok = $false
    if ($CaConfig) {
        & certutil -config $CaConfig -ca.cert $cer | Out-Null
        if (Test-Path -LiteralPath $cer) { $ok = $true }
    }
    if (-not $ok) {
        & certutil -ca.cert $cer 2>$null | Out-Null
        if (Test-Path -LiteralPath $cer) { $ok = $true }
    }
    if (-not $ok) {
        Write-Warning "Could not export the CA cert automatically. Copy the enterprise CA cert to $Dest as PEM."
        return
    }
    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (Resolve-Path $cer)
    $b64 = [System.Convert]::ToBase64String($cert.RawData, "InsertLineBreaks")
    $pem = "-----BEGIN CERTIFICATE-----`r`n$b64`r`n-----END CERTIFICATE-----`r`n"
    [System.IO.File]::WriteAllText($Dest, $pem)
    Remove-Item -LiteralPath $cer -Force -ErrorAction SilentlyContinue
    Write-Host "Wrote public CA PEM to $Dest (subject: $($cert.Subject))"
}

function Ensure-WinRmHttps {
    $https = Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | Where-Object { $_.Keys -match "Transport=HTTPS" }
    if ($https) {
        Write-Host "WinRM HTTPS listener already present."
    } else {
        $cfg = $CaConfig
        if (-not $cfg) { $cfg = Get-DetectedCaConfig }
        if (-not $cfg) {
            throw "No WinRM HTTPS listener, and no -CaConfig. Pass the enterprise CA as 'CAHOST\CA-NAME'."
        }
        Write-Host "Requesting certificate from $cfg (template $CertificateTemplate)"
        $req = "CN=" + ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName)
        $inf = Join-Path $env:TEMP "hcms-winrm.inf"
        $reqFile = Join-Path $env:TEMP "hcms-winrm.req"
        $cerFile = Join-Path $env:TEMP "hcms-winrm.cer"
        @"
[Version]
Signature="`$Windows NT`$"
[NewRequest]
Subject = "$req"
KeyLength = 2048
KeySpec = 1
KeyUsage = 0xA0
MachineKeySet = True
Exportable = False
ProviderName = "Microsoft RSA SChannel Cryptographic Provider"
RequestType = PKCS10
[EnhancedKeyUsageExtension]
OID=1.3.6.1.5.5.7.3.1
"@ | Set-Content -LiteralPath $inf -Encoding ASCII
        & certreq -new $inf $reqFile | Out-Host
        & certreq -submit -config $cfg -attrib "CertificateTemplate:$CertificateTemplate" $reqFile $cerFile | Out-Host
        if (-not (Test-Path -LiteralPath $cerFile)) {
            throw "Certificate request failed. Confirm -CaConfig and that template $CertificateTemplate exists. You can also use deploy/Issue-WinRMCert.ps1."
        }
        & certreq -accept $cerFile | Out-Host
        $thumb = (New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 (Resolve-Path $cerFile)).Thumbprint
        New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address * -CertificateThumbprint $thumb -Force | Out-Null
        Write-Host "Created WinRM HTTPS listener with thumbprint $thumb"
    }

    $fw = Get-NetFirewallRule -DisplayName "Windows Remote Management (HTTPS-In)" -ErrorAction SilentlyContinue
    if (-not $fw) {
        New-NetFirewallRule -DisplayName "Windows Remote Management (HTTPS-In)" -Name "WINRM-HTTPS-In-TCP" -Direction Inbound -Protocol TCP -LocalPort 5986 -Action Allow | Out-Null
        Write-Host "Opened inbound TCP 5986 (WinRM HTTPS)."
    } else {
        Write-Host "Firewall rule for WinRM HTTPS already present."
    }

    try { Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $false } catch {}
    Write-Host "Left Basic auth disabled. HTTP listener was not enabled."
}

function Show-ListenerInfo {
    $fqdn = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName
    Write-Host "Computer: $env:COMPUTERNAME"
    Write-Host "DNS FQDN: $fqdn"
    Write-Host "Domain: $env:USERDNSDOMAIN"
    Get-ChildItem WSMan:\localhost\Listener | ForEach-Object {
        $h = Get-ChildItem $_.PSPath
        $transport = ($h | Where-Object { $_.Name -eq "Transport" }).Value
        $addr = ($h | Where-Object { $_.Name -eq "Address" }).Value
        $thumb = ($h | Where-Object { $_.Name -eq "CertificateThumbprint" }).Value
        $port = ($h | Where-Object { $_.Name -eq "Port" }).Value
        $hn = ($h | Where-Object { $_.Name -eq "Hostname" }).Value
        Write-Host "Listener transport=$transport port=$port address=$addr hostname=$hn thumb=$thumb"
        if ($thumb) {
            $cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Thumbprint -eq $thumb }
            if ($cert) {
                Write-Host "  Cert subject=$($cert.Subject) notAfter=$($cert.NotAfter)"
                $san = $cert.Extensions | Where-Object { $_.Oid.FriendlyName -eq "Subject Alternative Name" }
                if ($san) { Write-Host "  SAN=$($san.Format($false))" }
            }
        }
    }
}

if (-not $CaOutFile) {
    $CaOutFile = Join-Path (Split-Path -Parent (Resolve-Path $PasswordFile)) "ad-cs-ca.pem"
}

$secure = Get-PasswordFromFile -Path $PasswordFile
if (-not $SkipAccount) {
    Ensure-HcmsAccount -SecurePassword $secure
} else {
    Write-Host "Skipping account creation (-SkipAccount)."
}

if (-not $SkipWinRM) {
    Ensure-WinRmHttps
} else {
    Write-Host "Skipping WinRM setup (-SkipWinRM)."
}

Export-EnterpriseCaPem -Dest $CaOutFile
Show-ListenerInfo
Write-Host "Done. Copy $CaOutFile to CT 120 as /etc/hcms/keys/ad-cs-ca.pem, then delete the password file from this machine and from the PC staging folder."
