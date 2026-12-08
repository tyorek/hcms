from __future__ import annotations

import io
import os
import re
import subprocess
import tempfile
import zipfile
import gzip
import uuid
import base64
from dataclasses import replace
from pathlib import Path

from hcms.chunking import decode_chunks
from hcms.compliance import config_files
from hcms.diffutil import diff_maps
from hcms.drivers.base import ApplyResult, BackupPayload, Check, DeviceCtx, DriverError, RestorePlan, SafetyError
from hcms.drivers.common import is_simulated, maybe_delay, reject_live_injection, sim_health, sim_upgrade
from hcms.drivers.simlab import get_lab
from hcms.runbooks import ad_dns_runbook, ad_system_state_runbook
from hcms.store import content_hash
from hcms.util import confirm_phrase, iso


def collection_script(*, trigger_system_state: bool) -> str:
    """Read-only collection plus GPO and DNS export. System state backup is off unless an admin asks."""
    system_state = ""
    if trigger_system_state:
        system_state = r"""
try {
  wbadmin start systemstatebackup -backupTarget:$env:HCMS_BACKUP_TARGET -quiet | Out-File (Join-Path $dest 'metadata\wbadmin-run.txt')
} catch {
  $_ | Out-File (Join-Path $dest 'metadata\wbadmin-run.txt')
}
"""
    return r"""
$ErrorActionPreference = 'Continue'
$dest = Join-Path $env:TEMP 'hcms-ad-collect'
if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
New-Item -ItemType Directory -Force -Path $dest, (Join-Path $dest 'gpo'), (Join-Path $dest 'dns'), (Join-Path $dest 'metadata'), (Join-Path $dest 'system-state') | Out-Null

function Invoke-HcmsStep {
  param([string]$Name, [int]$TimeoutSec, [scriptblock]$Script)
  Write-Output "HCMSTEP start $Name"
  $job = Start-Job -ScriptBlock $Script
  if (Wait-Job $job -Timeout $TimeoutSec) {
    $out = Receive-Job $job -ErrorAction SilentlyContinue
    Remove-Job $job -Force -ErrorAction SilentlyContinue
    if ($out) { $out | ForEach-Object { Write-Output $_ } }
    Write-Output "HCMSTEP ok $Name"
    return
  }
  Stop-Job $job -ErrorAction SilentlyContinue
  Remove-Job $job -Force -ErrorAction SilentlyContinue
  "$Name timed out after ${TimeoutSec}s" | Out-File (Join-Path $dest "metadata\$Name-timeout.txt")
  Write-Output "HCMSTEP timeout $Name"
}

# Backup-GPO on any DC but the PDC emulator opens anonymous NTLM sessions to it, so HCMS exports there.
$pdc = ''
try { $pdc = (nltest /dsgetdc: /pdc 2>&1 | Select-String 'DC: \\\\(\S+)').Matches.Groups[1].Value } catch {}
$self = ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName
if ($pdc -and ($pdc -ne $self)) {
  Write-Output "HCMSPDC $pdc"
} else {
Write-Output "HCMSTEP start gpo"
$gpoJob = Start-Job -ArgumentList $dest -ScriptBlock {
  param($dest)
  try { Backup-GPO -All -Path (Join-Path $dest 'gpo') | Out-Null } catch { $_.Exception.Message | Out-File (Join-Path $dest 'metadata\gpo-error.txt') }
}
if (Wait-Job $gpoJob -Timeout 300) {
  Receive-Job $gpoJob -ErrorAction SilentlyContinue | Out-Null
  Remove-Job $gpoJob -Force -ErrorAction SilentlyContinue
  Write-Output "HCMSTEP ok gpo"
} else {
  Stop-Job $gpoJob -ErrorAction SilentlyContinue
  Remove-Job $gpoJob -Force -ErrorAction SilentlyContinue
  "Backup-GPO -All timed out after 300s" | Out-File (Join-Path $dest 'metadata\gpo-timeout.txt')
  Write-Output "HCMSTEP timeout gpo"
}
}

Write-Output "HCMSTEP start dns"
$dnsJob = Start-Job -ArgumentList $dest -ScriptBlock {
  param($dest)
  $dnsDir = Join-Path $env:windir 'System32\dns'
  $warnings = New-Object System.Collections.Generic.List[string]
  $enum = $null
  try {
    $enum = & dnscmd /enumzones 2>&1
    if ($LASTEXITCODE -ne 0) { throw (($enum | Out-String).Trim()) }
  } catch {
    $_.Exception.Message | Out-File (Join-Path $dest 'metadata\dns-error.txt')
    return
  }
  $zones = New-Object System.Collections.Generic.List[string]
  foreach ($line in @($enum)) {
    $text = [string]$line
    if ($text -match '^\s*(\S+)\s+(Primary|Secondary|Stub|Forwarder)\b') {
      $z = $Matches[1]
      if ($z -ne '.') { $zones.Add($z) }
    }
  }
  foreach ($z in $zones) {
    $safe = ($z -replace '[^A-Za-z0-9._-]', '_')
    $bare = "hcms-$safe.dns"
    $src = Join-Path $dnsDir $bare
    $copied = Join-Path $dest ("dns\" + $safe + ".dns")
    try {
      $export = & dnscmd /zoneexport $z $bare 2>&1
      if ($LASTEXITCODE -ne 0) { throw (($export | Out-String).Trim()) }
    } catch {
      ("{0}: {1}" -f $z, $_.Exception.Message) | Out-File (Join-Path $dest 'metadata\dns-error.txt') -Append
      continue
    }
    if (-not (Test-Path -LiteralPath $src)) {
      $warnings.Add("dnscmd /zoneexport $z wrote no file at $src") | Out-Null
      continue
    }
    try {
      Copy-Item -LiteralPath $src -Destination $copied -Force
    } catch {
      $warnings.Add("cannot read $src : $($_.Exception.Message). Need NTFS Read (or Modify) on %windir%\System32\dns for hcms-backup (DnsAdmins can call dnscmd but that ACL does not grant the file).") | Out-Null
      continue
    }
    try {
      Remove-Item -LiteralPath $src -Force
    } catch {
      $warnings.Add("cannot delete $src : $($_.Exception.Message). Need NTFS Delete (or Modify) on %windir%\System32\dns for hcms-backup.") | Out-Null
    }
  }
  if ($warnings.Count -gt 0) {
    $warnings -join "`r`n" | Out-File (Join-Path $dest 'metadata\dns-copy-warning.txt')
  }
}
if (Wait-Job $dnsJob -Timeout 120) {
  Receive-Job $dnsJob -ErrorAction SilentlyContinue | Out-Null
  Remove-Job $dnsJob -Force -ErrorAction SilentlyContinue
  if (Test-Path (Join-Path $dest 'metadata\dns-error.txt')) { Write-Output "HCMSTEP error dns" } else { Write-Output "HCMSTEP ok dns" }
} else {
  Stop-Job $dnsJob -ErrorAction SilentlyContinue
  Remove-Job $dnsJob -Force -ErrorAction SilentlyContinue
  "dnscmd enumzones/zoneexport timed out after 120s" | Out-File (Join-Path $dest 'metadata\dns-timeout.txt')
  Write-Output "HCMSTEP timeout dns"
}

Write-Output "HCMSTEP start dcdiag"
$dcJob = Start-Job -ArgumentList $dest -ScriptBlock {
  param($dest)
  dcdiag /q | Out-File (Join-Path $dest 'metadata\dcdiag.txt')
}
if (Wait-Job $dcJob -Timeout 180) {
  Receive-Job $dcJob -ErrorAction SilentlyContinue | Out-Null
  Remove-Job $dcJob -Force -ErrorAction SilentlyContinue
  Write-Output "HCMSTEP ok dcdiag"
} else {
  Stop-Job $dcJob -ErrorAction SilentlyContinue
  Remove-Job $dcJob -Force -ErrorAction SilentlyContinue
  "dcdiag /q timed out after 180s" | Out-File (Join-Path $dest 'metadata\dcdiag-timeout.txt')
  Write-Output "HCMSTEP timeout dcdiag"
}

Write-Output "HCMSTEP start repadmin"
$reJob = Start-Job -ArgumentList $dest -ScriptBlock {
  param($dest)
  repadmin /replsummary | Out-File (Join-Path $dest 'metadata\repadmin.txt')
}
if (Wait-Job $reJob -Timeout 180) {
  Receive-Job $reJob -ErrorAction SilentlyContinue | Out-Null
  Remove-Job $reJob -Force -ErrorAction SilentlyContinue
  Write-Output "HCMSTEP ok repadmin"
} else {
  Stop-Job $reJob -ErrorAction SilentlyContinue
  Remove-Job $reJob -Force -ErrorAction SilentlyContinue
  "repadmin /replsummary timed out after 180s" | Out-File (Join-Path $dest 'metadata\repadmin-timeout.txt')
  Write-Output "HCMSTEP timeout repadmin"
}

# wbadmin get versions can hang over WinRM with no catalog; cap at 60s and skip if WSB is absent.
Write-Output "HCMSTEP start wbadmin"
$wsbInstalled = $false
try {
  $wsb = Get-WindowsFeature -Name Windows-Server-Backup -ErrorAction Stop
  $wsbInstalled = [bool]($wsb -and $wsb.Installed)
} catch { $wsbInstalled = $true }
if (-not $wsbInstalled) {
  "Windows-Server-Backup is not installed; wbadmin get versions skipped" | Out-File (Join-Path $dest 'metadata\wbadmin.txt')
  Write-Output "HCMSTEP skip wbadmin Windows-Server-Backup is not installed"
} else {
  $wbOut = Join-Path $dest 'metadata\wbadmin.txt'
  $wbErr = Join-Path $dest 'metadata\wbadmin-err.txt'
  $wb = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\wbadmin.exe') -ArgumentList @('get','versions') -NoNewWindow -PassThru -RedirectStandardOutput $wbOut -RedirectStandardError $wbErr
  if (-not $wb.WaitForExit(60000)) {
    try { $wb.Kill() } catch {}
    "wbadmin get versions timed out after 60s" | Out-File $wbOut -Append
    Write-Output "HCMSTEP timeout wbadmin"
  } else {
    Write-Output "HCMSTEP ok wbadmin"
  }
}

$smb = 'unknown'
try { $smb = (Get-SmbServerConfiguration).EnableSMB1Protocol } catch {}
$sign = 'unknown'
try { $sign = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters').LDAPServerIntegrity } catch {}
$ntp = 'unknown'
try { $ntp = (w32tm /query /status 2>&1 | Out-String) } catch {}
$ntpOk = ($ntp -match 'Leap Indicator: [0-2]')
$ntpDetail = 'w32tm /query /status reports a synchronised source.'
if (-not ($ntp -match 'Leap Indicator')) {
  # Non-admin accounts cannot read w32tm status. Measure the offset to this DC's time source instead.
  $ntpDetail = 'w32tm status needs admin rights; measured the offset to the time source instead.'
  try {
    $w32 = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -ErrorAction Stop
    $pdc = ''
    try { $pdc = (nltest /dsgetdc: /pdc 2>&1 | Select-String 'DC: \\\\(\S+)').Matches.Groups[1].Value } catch {}
    $self = ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName
    if ($w32.Type -eq 'NT5DS' -and $pdc -and ($pdc -ne $self)) { $peer = $pdc } else { $peer = (($w32.NtpServer -split '\s+')[0] -split ',')[0] }
    $strip = (w32tm /stripchart /computer:$peer /dataonly /samples:1 2>&1 | Out-String)
    $ntp = $ntp + "`r`n" + $strip
    $m = [regex]::Match($strip, '([+-]\d+\.\d+)s')
    if ($m.Success) {
      $offset = [double]::Parse($m.Groups[1].Value, [Globalization.CultureInfo]::InvariantCulture)
      $ntpOk = ([math]::Abs($offset) -lt 2)
      $ntpDetail = "Offset to $peer ($($w32.Type)) is $($m.Groups[1].Value)s; healthy under 2s."
    } else {
      $ntpOk = $false
      $ntpDetail = "Could not measure the offset to $peer."
    }
  } catch { $ntpOk = $false; $ntpDetail = "Time source check failed: $($_.Exception.Message)" }
}
$ntp | Out-File (Join-Path $dest 'metadata\w32tm.txt')
$ca = $false
try { $ca = [bool](Get-WindowsFeature ADCS-Cert-Authority | Where-Object Installed) } catch {}
@{
  smb1 = if ($smb -eq $true) { 'enabled' } elseif ($smb -eq $false) { 'disabled' } else { 'unknown' }
  ldap_signing = if ($sign -eq 2) { 'required' } else { "$sign" }
  ntp_ok = [bool]$ntpOk
  ntp_detail = $ntpDetail
  certificate_authority = [bool]$ca
  dcdiag_ok = -not (Select-String -Path (Join-Path $dest 'metadata\dcdiag.txt') -Pattern 'failed test' -Quiet -ErrorAction SilentlyContinue)
  replication_ok = -not [bool](Get-Content (Join-Path $dest 'metadata\repadmin.txt') -ErrorAction SilentlyContinue | Where-Object { $_ -notmatch 'fails/total' -and $_ -match '\s[1-9]\d*\s*/\s*\d+' })
} | ConvertTo-Json | Out-File (Join-Path $dest 'metadata\security.json') -Encoding utf8
""" + system_state + r"""
if (-not $env:HCMS_TRIGGER_SYSTEM_STATE) {
  'System state bytes are not collected unless an admin sets trigger_system_state. See the DSRM runbook.' | Out-File (Join-Path $dest 'system-state\README.txt')
}
$zip = Join-Path $env:TEMP 'hcms-ad-collect.zip'
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path (Join-Path $dest '*') -DestinationPath $zip -Force
$bytes = [IO.File]::ReadAllBytes($zip)
$chunk = 30000
for ($i = 0; $i -lt $bytes.Length; $i += $chunk) {
  $len = [Math]::Min($chunk, $bytes.Length - $i)
  $slice = New-Object byte[] $len
  [Array]::Copy($bytes, $i, $slice, 0, $len)
  'HCMSCHUNK ' + [Convert]::ToBase64String($slice)
}
'HCMSEND'
Remove-Item -Recurse -Force $dest, $zip
"""


STEP_LINE = re.compile(r"^HCMSTEP (start|ok|timeout|error|skip) (\S+)(?: (.*))?$")
COLLECT_TIMEOUT_SEC = 18 * 60
META_WARNING_FILES = (
    "metadata/gpo-error.txt",
    "metadata/gpo-timeout.txt",
    "metadata/dns-error.txt",
    "metadata/dns-timeout.txt",
    "metadata/dns-copy-warning.txt",
    "metadata/dcdiag-timeout.txt",
    "metadata/repadmin-timeout.txt",
    "metadata/wbadmin-err.txt",
)



_REPADMIN_FAIL_COUNT = re.compile(r"\s[1-9]\d*\s*/\s*\d+")


def repadmin_replication_ok(text: str) -> bool:
    """True when repadmin /replsummary has no non-zero fail counts. Ignores the fails/total header."""
    for line in (text or "").splitlines():
        if "fails/total" in line.lower():
            continue
        if _REPADMIN_FAIL_COUNT.search(line):
            return False
    return True


def collection_step_warnings(stdout: str) -> list[str]:
    """Turn HCMSTEP timeout/error/skip lines into backup warnings."""
    warnings: list[str] = []
    for raw in (stdout or "").splitlines():
        match = STEP_LINE.match(raw.strip())
        if not match:
            continue
        status, name, detail = match.group(1), match.group(2), (match.group(3) or "").strip()
        if status == "timeout":
            warnings.append(f"{name} timed out")
        elif status == "error":
            warnings.append(f"{name} failed: {detail}" if detail else f"{name} failed")
        elif status == "skip":
            warnings.append(f"{name} skipped: {detail}" if detail else f"{name} skipped")
    return warnings


def metadata_file_warnings(files: dict[str, bytes]) -> list[str]:
    found: list[str] = []
    for path in META_WARNING_FILES:
        data = files.get(path)
        if not data:
            continue
        text = data.decode("utf-8", "replace").strip()
        if text:
            found.append(f"{path}: {text[:300]}")
    if files.get("metadata/wbadmin.txt", b"").decode("utf-8", "replace").find("timed out") >= 0:
        if not any(item.startswith("wbadmin timed out") or "wbadmin" in item and "timed out" in item for item in found):
            found.append("metadata/wbadmin.txt: wbadmin get versions timed out after 60s")
    return found



_PDC_LINE = re.compile(r"^HCMSPDC ([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\s*$", re.MULTILINE)


def gpo_export_script() -> str:
    """Export every GPO and nothing else; run on the PDC emulator for the other DCs."""
    return r"""
$ErrorActionPreference = 'Continue'
$dest = Join-Path $env:TEMP 'hcms-gpo-collect'
$zip = "$dest.zip"
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $dest, $zip
New-Item -ItemType Directory -Force -Path (Join-Path $dest 'gpo'), (Join-Path $dest 'metadata') | Out-Null
$job = Start-Job -ArgumentList $dest -ScriptBlock {
  param($dest)
  try { Backup-GPO -All -Path (Join-Path $dest 'gpo') -ErrorAction Stop | Out-Null } catch { $_.Exception.Message | Out-File (Join-Path $dest 'metadata\gpo-error.txt') }
}
if (Wait-Job $job -Timeout 300) {
  Receive-Job $job -ErrorAction SilentlyContinue | Out-Null
} else {
  Stop-Job $job -ErrorAction SilentlyContinue
  "Backup-GPO -All timed out after 300s" | Out-File (Join-Path $dest 'metadata\gpo-timeout.txt')
}
Remove-Job $job -Force -ErrorAction SilentlyContinue
Compress-Archive -Path (Join-Path $dest '*') -DestinationPath $zip -Force
$bytes = [IO.File]::ReadAllBytes($zip)
$chunk = 30000
for ($i = 0; $i -lt $bytes.Length; $i += $chunk) {
  $len = [Math]::Min($chunk, $bytes.Length - $i)
  $slice = New-Object byte[] $len
  [Array]::Copy($bytes, $i, $slice, 0, $len)
  'HCMSCHUNK ' + [Convert]::ToBase64String($slice)
}
'HCMSEND'
Remove-Item -Recurse -Force $dest, $zip
"""


async def pdc_gpo_files(device: DeviceCtx, secret: dict, stdout: str) -> tuple[dict[str, bytes], list[str]]:
    """GPO files for a DC that is not the PDC emulator, collected from the PDC it named."""
    match = _PDC_LINE.search((stdout or "").replace("\r", ""))
    if not match:
        return {}, []
    pdc = match.group(1).lower()
    domain = str(secret.get("username") or "").partition("@")[2].lower()
    if not domain or not pdc.endswith("." + domain):
        # The name comes from the remote host and gets our credentials: stay inside the account's domain.
        return {}, [f"gpo failed: {pdc} is not in the account's domain"]
    try:
        code, out, err = await _WinRM(replace(device, address=pdc), secret).ps(gpo_export_script())
        files = _unzip_payload(decode_chunks(out))
    except Exception as exc:
        return {}, [f"gpo failed: export on {pdc}: {str(exc)[:200]}"]
    return files, [] if code == 0 else [f"gpo export on {pdc} exited {code}: {err[:200]}"]


def gpo_restore_script() -> str:
    return r"""
$ErrorActionPreference = 'Stop'
$dest = Join-Path $env:TEMP 'hcms-gpo-restore'
if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$zip = Join-Path $env:TEMP 'hcms-gpo-restore.zip'
if (Test-Path $zip) { Remove-Item -Force $zip }
$out = New-Object IO.FileStream $zip, 'Create'
try {
  while ($true) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line -or $line -eq 'HCMSEND') { break }
    if ($line.StartsWith('HCMSCHUNK ')) {
      $data = [Convert]::FromBase64String($line.Substring(10))
      $out.Write($data, 0, $data.Length)
    }
  }
} finally { $out.Close() }
Expand-Archive -Path $zip -DestinationPath $dest -Force
Restore-GPO -All -Path (Join-Path $dest 'gpo')
Remove-Item -Recurse -Force $dest, $zip
'HCMS-GPO-RESTORED'
"""


def require_winrm_https(device: DeviceCtx, secret: dict) -> None:
    """WinRM is HTTPS with an AD CS trust. HTTP and basic auth are refused."""
    transport = str(secret.get("transport") or "ntlm").lower()
    if transport == "basic":
        raise SafetyError("WinRM basic authentication is refused")
    use_ssl = device.meta.get("use_ssl", device.port == 5986)
    if device.port == 5985 or use_ssl is False:
        raise SafetyError("WinRM over HTTP is refused; use HTTPS on port 5986 with an AD CS certificate")
    if device.meta.get("tls_verify") is False:
        raise SafetyError("WinRM certificate validation cannot be disabled")
    if not is_simulated(device):
        if not (secret.get("ca_file") or device.meta.get("ca_file") or device.meta.get("ca_ref")):
            raise SafetyError("WinRM needs an AD CS CA reference (ca_file or ca_ref)")




_CLIXML_ERR_TAG = re.compile(r'<S\s+(?:N="Error"|S="Error")>([^<]*)</S>', re.I)


def clixml_error_messages(stderr: str) -> list[str]:
    """Return PowerShell CLIXML error-record text, ignoring progress streams."""
    if not stderr or "#< CLIXML" not in stderr:
        return []
    found: list[str] = []
    for match in _CLIXML_ERR_TAG.finditer(stderr):
        text = (match.group(1) or "").replace("_x000D__x000A_", "\n").replace("_x000A_", "\n")
        text = text.replace("_x000D_", "").strip()
        if text:
            found.append(text)
    return found


def winrm_effective_status(status_code: int, stdout: str, stderr: str) -> int:
    """Treat progress-only CLIXML plus a non-zero exit as success; keep real errors."""
    errors = clixml_error_messages(stderr)
    if errors:
        return status_code if status_code else 1
    if status_code and stderr.lstrip().startswith("#< CLIXML"):
        return 0
    return int(status_code or 0)


# cmd.exe / WinRM EncodedCommand must stay under 8191 characters.
_MAX_ENCODED_PS = 7000
_B64_CHUNK = 2400



def _winrm_streams(result) -> tuple[str, str]:
    stdout = result.std_out.decode("utf-8", "replace") if isinstance(result.std_out, bytes) else str(result.std_out or "")
    stderr = result.std_err.decode("utf-8", "replace") if isinstance(result.std_err, bytes) else str(result.std_err or "")
    return stdout, stderr


def _encoded_command_len(script: str) -> int:
    return len(base64.b64encode(script.encode("utf-16-le")))


def run_winrm_ps(session, script: str):
    """Run a PowerShell script over WinRM, staging large scripts so EncodedCommand fits."""
    if _encoded_command_len(script) <= _MAX_ENCODED_PS:
        return session.run_ps(script)
    payload = base64.b64encode(gzip.compress(script.encode("utf-8"), compresslevel=9)).decode("ascii")
    token = uuid.uuid4().hex[:12]
    cleanup = (
        "Remove-Item -Force -ErrorAction SilentlyContinue "
        f"(Join-Path $env:TEMP 'hcms-{token}.b64'), (Join-Path $env:TEMP 'hcms-{token}.ps1')"
    )
    result = session.run_ps(cleanup)
    stdout, stderr = _winrm_streams(result)
    if winrm_effective_status(int(result.status_code or 0), stdout, stderr) != 0:
        return result
    for i in range(0, len(payload), _B64_CHUNK):
        piece = payload[i : i + _B64_CHUNK]
        append = (
            f"Add-Content -Path (Join-Path $env:TEMP 'hcms-{token}.b64') -Value '{piece}' -Encoding ASCII"
        )
        if _encoded_command_len(append) > _MAX_ENCODED_PS:
            raise DriverError("AD collection staging chunk exceeded the WinRM command-line limit")
        result = session.run_ps(append)
        stdout, stderr = _winrm_streams(result)
        if winrm_effective_status(int(result.status_code or 0), stdout, stderr) != 0:
            session.run_ps(cleanup)
            return result
    launcher = (
        "$ErrorActionPreference = 'Stop'\n"
        "$b64Path = Join-Path $env:TEMP 'hcms-" + token + ".b64'\n"
        "$ps1Path = Join-Path $env:TEMP 'hcms-" + token + ".ps1'\n"
        "$b64 = ((Get-Content -Raw $b64Path) -replace '\\s','')\n"
        "$bytes = [Convert]::FromBase64String($b64)\n"
        "$ms = New-Object IO.MemoryStream(,$bytes)\n"
        "$gz = New-Object IO.Compression.GzipStream($ms, [IO.Compression.CompressionMode]::Decompress)\n"
        "$sr = New-Object IO.StreamReader($gz, [Text.Encoding]::UTF8)\n"
        "$text = $sr.ReadToEnd()\n"
        "$sr.Close()\n"
        "Set-Content -Path $ps1Path -Value $text -Encoding UTF8\n"
        "try { & $ps1Path } finally { Remove-Item -Force -ErrorAction SilentlyContinue $b64Path, $ps1Path }\n"
    )
    return session.run_ps(launcher)


def kerberos_login(user: str, password: str) -> str:
    """Put a forwardable ticket for user@domain in a cache HCMS owns and return the principal.

    NTLM cannot be passed on, so anything the collection asks of a second domain controller
    arrives there as ANONYMOUS LOGON. A delegated Kerberos ticket keeps the account's identity.
    """
    name, _, realm = user.partition("@")
    if not name or "." not in realm:
        raise DriverError("Kerberos needs the AD username as user@domain")
    principal = f"{name}@{realm.upper()}"
    cache = Path(tempfile.gettempdir()) / f"hcms-krb5cc-{principal}"
    fresh = Path(f"{cache}.{uuid.uuid4().hex}")
    try:
        done = subprocess.run(
            ["kinit", "-f", "-c", f"FILE:{fresh}", principal],
            input=password + "\n", capture_output=True, text=True, timeout=30,
        )
        if done.returncode != 0:
            raise DriverError(f"kinit failed for {principal}: {done.stderr.strip()[:200]}")
        os.replace(fresh, cache)  # atomic: another job may be reading the cache
    except FileNotFoundError as exc:
        raise DriverError("Kerberos needs kinit (package krb5-user)") from exc
    except subprocess.TimeoutExpired as exc:
        raise DriverError(f"kinit timed out for {principal}") from exc
    finally:
        fresh.unlink(missing_ok=True)
    os.environ["KRB5CCNAME"] = f"FILE:{cache}"
    return principal


class _WinRM:
    def __init__(self, device: DeviceCtx, secret: dict):
        self.device = device
        self.secret = secret

    async def ps(self, script: str, timeout: int = COLLECT_TIMEOUT_SEC) -> tuple[int, str, str]:
        import asyncio

        try:
            return await asyncio.wait_for(asyncio.to_thread(self._ps_sync, script), timeout=timeout)
        except TimeoutError as exc:
            raise DriverError(f"AD collection timed out after {timeout} seconds") from exc

    def _ps_sync(self, script: str) -> tuple[int, str, str]:
        require_winrm_https(self.device, self.secret)
        try:
            import winrm
        except ImportError as exc:
            raise DriverError("pywinrm is not installed") from exc
        scheme = "https"
        endpoint = f"{scheme}://{self.device.address}:{self.device.port}/wsman"
        user = self.secret.get("username")
        password = self.secret.get("password")
        if not user or not password:
            raise DriverError("AD secret needs username and password")
        # Always validate the HTTPS certificate. Prefer the configured AD CS CA
        # file; otherwise pywinrm falls back to REQUESTS_CA_BUNDLE / the default store.
        kwargs = {
            "server_cert_validation": "validate",
            "transport": str(self.secret.get("transport") or "ntlm").lower(),
        }
        if kwargs["transport"] == "kerberos":
            user = kerberos_login(user, password)
            kwargs["kerberos_delegation"] = True
        ca_file = self.secret.get("ca_file") or self.device.meta.get("ca_file")
        if ca_file:
            kwargs["ca_trust_path"] = ca_file
        session = winrm.Session(endpoint, auth=(user, password), **kwargs)
        result = run_winrm_ps(session, script)
        stdout, stderr = _winrm_streams(result)
        code = winrm_effective_status(int(result.status_code or 0), stdout, stderr)
        if code != 0 and clixml_error_messages(stderr):
            stderr = "\n".join(clixml_error_messages(stderr)) + "\n" + stderr
        return code, stdout, stderr


def _unzip_payload(blob: bytes) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        for info in archive.infolist():
            # Windows PowerShell 5.1 Compress-Archive writes backslashes.
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in name.split("/"):
                raise DriverError("AD archive contains an unsafe path")
            # "dir/" entries are empty GPO folders; keep them so a restore recreates them.
            files[name] = b"" if name.endswith("/") else archive.read(info)
    return files


def _slash_paths(files: dict[str, bytes]) -> dict[str, bytes]:
    """Backups stored before paths were normalised on the way in still use backslashes."""
    return {path.replace("\\", "/"): data for path, data in files.items()}


def _zip_files(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path, data in files.items():
            archive.writestr(path, data)
    return buffer.getvalue()


class AdDcDriver:
    type_name = "ad_dc"

    def _domain(self, device: DeviceCtx) -> str:
        return str(device.meta.get("domain") or "ad.example.invalid")

    async def backup(self, device: DeviceCtx, secret: dict, *, sensitive: bool, dry_run: bool) -> BackupPayload:
        del sensitive
        reject_live_injection(device)
        await maybe_delay(device)
        trigger = bool(device.meta.get("trigger_system_state"))
        warnings = [
            "AD CS private keys are not collected. System state is metadata only unless trigger_system_state is set.",
        ]
        if is_simulated(device):
            node = get_lab().ensure(device)
            files = {k: bytes(v) for k, v in node.files.items()}
            if trigger:
                warnings.append("simulator recorded a system state request and did not invent a system state image")
            return BackupPayload(files=files, metadata={"domain": self._domain(device), "dry_run": dry_run}, sensitive=False, warnings=warnings)
        script = collection_script(trigger_system_state=trigger)
        if trigger:
            script = script.replace("$env:HCMS_TRIGGER_SYSTEM_STATE", "1", 1)
        code, stdout, stderr = await _WinRM(device, secret).ps(script)
        warnings.extend(collection_step_warnings(stdout))
        if code != 0:
            # Still try to keep a partial archive if the script reached HCMSEND.
            try:
                blob = decode_chunks(stdout)
                files = _unzip_payload(blob)
            except Exception:
                raise DriverError(f"AD collection failed: {stderr[:300] or stdout[:300]}")
            warnings.append(f"AD collection exited {code}: {stderr[:200]}")
            gpo, gpo_warnings = await pdc_gpo_files(device, secret, stdout)
            files.update(gpo)
            warnings.extend(gpo_warnings)
            warnings.extend(metadata_file_warnings(files))
            return BackupPayload(files=files, metadata={"domain": self._domain(device)}, sensitive=False, warnings=warnings)
        blob = decode_chunks(stdout)
        files = _unzip_payload(blob)
        gpo, gpo_warnings = await pdc_gpo_files(device, secret, stdout)
        files.update(gpo)
        warnings.extend(gpo_warnings)
        warnings.extend(metadata_file_warnings(files))
        return BackupPayload(files=files, metadata={"domain": self._domain(device)}, sensitive=False, warnings=warnings)

    async def plan_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> RestorePlan:
        files = _slash_paths(files)
        del secret, options
        scope = scope or "gpo"
        domain = self._domain(device)
        current = await self._current_files(device)
        warnings = [
            "Group Policy restore uses Restore-GPO -All and then replicates. Review the diff before you confirm.",
        ]
        runbook = None
        executable = True
        phrase = confirm_phrase("restore", device.name)
        proposed = dict(current)
        if scope == "system_state":
            executable = False
            phrase = ""
            wb = files.get("metadata/wbadmin.txt", b"").decode("utf-8", "replace")
            runbook = ad_system_state_runbook(
                device_name=device.name,
                domain=domain,
                backup_created=str(files.get("created_at") or "see backup record"),
                wbadmin_excerpt=wb,
            )
            warnings.append("System state restore was not executed. Download the runbook and follow it from the DSRM console.")
            checks = [Check("not-one-click", True, "authoritative restore is a runbook, not a button", blocking=False)]
            return RestorePlan(checks, [], warnings, False, phrase, "runbook only; HCMS will not write to this domain controller", runbook=runbook, already_applied=False)
        if scope == "dns":
            integrated = device.meta.get("dns_integrated", True)
            if integrated:
                runbook = ad_dns_runbook(device_name=device.name, domain=domain)
                checks = [Check("ad-integrated", True, "zone is AD-integrated; file import is refused", blocking=False)]
                return RestorePlan(checks, [], warnings, False, "", "AD-integrated DNS is not restored from a file drop", runbook=runbook)
            for path, data in files.items():
                if path.startswith("dns/"):
                    proposed[path] = data
        elif scope == "gpo":
            if not any(path.startswith("gpo/") for path in files):
                checks = [Check("gpo-present", False, "backup has no GPO files")]
                return RestorePlan(checks, [], warnings, False, phrase, "nothing to restore")
            for path, data in files.items():
                if path.startswith("gpo/"):
                    proposed[path] = data
            warnings.append("This writes policy on the domain controller. It does not restore system state and it does not run ntdsutil.")
        else:
            raise DriverError(f"unknown AD restore scope {scope}")
        already = content_hash(config_files("ad_dc", current)) == content_hash(config_files("ad_dc", proposed))
        diffs = [] if already else diff_maps(current, proposed)
        checks = [Check("scope", True, f"scope {scope} is executable")]
        summary = "already matches this backup" if already else f"{len(diffs)} path(s) would change"
        return RestorePlan(checks, diffs, warnings, True, phrase, summary, already_applied=already)

    async def apply_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> ApplyResult:
        files = _slash_paths(files)
        scope = scope or "gpo"
        if scope == "system_state":
            raise SafetyError("system state restore is a runbook and was not executed")
        if scope == "dns" and device.meta.get("dns_integrated", True):
            raise SafetyError("AD-integrated DNS restore is a runbook and was not executed")
        plan = await self.plan_restore(device, secret, files, scope=scope, options=options)
        if not plan.executable:
            raise SafetyError(plan.summary)
        if plan.already_applied:
            return ApplyResult(True, False, False, "already at this version; nothing was changed")
        if is_simulated(device):
            node = get_lab().ensure(device)
            previous = {k: bytes(v) for k, v in node.files.items()}
            prefix = "gpo/" if scope == "gpo" else "dns/"
            for path, data in files.items():
                if path.startswith(prefix):
                    node.files[path] = bytes(data)
            if device.meta.get("inject") == "verify_fail":
                node.files = previous
                return ApplyResult(False, False, True, "verification failed; GPO files were rolled back", {"scope": scope})
            node.last_method = f"restore-{scope}"
            return ApplyResult(True, True, False, f"{scope} restore applied", {"scope": scope, "executed_ntdsutil": False})
        if scope != "gpo":
            raise SafetyError("only GPO restore is automated over WinRM")
        payload = _zip_files({k: v for k, v in files.items() if k.startswith("gpo/") or k.startswith("metadata/")})
        wrapped = _embedded_gpo_script(payload)
        if "ntdsutil" in wrapped.lower():
            raise SafetyError("refusing a GPO script that mentions ntdsutil")
        code, stdout, stderr = await _WinRM(device, secret).ps(wrapped)
        if code != 0 or "HCMS-GPO-RESTORED" not in stdout:
            return ApplyResult(False, False, False, f"Restore-GPO failed: {stderr[:300]}")
        return ApplyResult(True, True, False, "Restore-GPO completed", {"executed_ntdsutil": False})

    async def _current_files(self, device: DeviceCtx) -> dict[str, bytes]:
        if is_simulated(device):
            return {k: bytes(v) for k, v in get_lab().ensure(device).files.items()}
        return {}

    async def facts(self, device: DeviceCtx, secret: dict) -> dict:
        del secret
        if is_simulated(device):
            return dict(get_lab().ensure(device).facts)
        return {"updates_pending": None, "version": device.meta.get("version"), "channel": "windows"}

    async def health(self, device: DeviceCtx, secret: dict) -> Check:
        if is_simulated(device):
            return sim_health(device)
        code, stdout, stderr = await _WinRM(device, secret).ps("repadmin /replsummary")
        text = (stdout + stderr).lower()
        failed = "failed" in text or bool(re.search(r"\b[1-9]\d*\s+fails?\b", text))
        return Check("health", code == 0 and not failed, (stdout + stderr)[:300] or "repadmin ran")

    async def upgrade(self, device: DeviceCtx, secret: dict, *, dry_run: bool) -> dict:
        del secret
        if is_simulated(device):
            return sim_upgrade(get_lab().ensure(device), dry_run=dry_run)
        return {"ok": True, "dry_run": dry_run, "runner": "ansible", "playbook": "upgrade-windows-dc.yml"}


def _embedded_gpo_script(payload: bytes) -> str:
    """Build a non-interactive Restore-GPO script. The payload is a zip of the GPO backup."""
    import base64

    b64 = base64.b64encode(payload).decode("ascii")
    # Fold the base64 so the script stays valid PowerShell.
    lines = "\n".join(b64[i : i + 200] for i in range(0, len(b64), 200))
    return f"""
$ErrorActionPreference = 'Stop'
$dest = Join-Path $env:TEMP 'hcms-gpo-restore'
if (Test-Path $dest) {{ Remove-Item -Recurse -Force $dest }}
New-Item -ItemType Directory -Force -Path $dest | Out-Null
$zip = Join-Path $env:TEMP 'hcms-gpo-restore.zip'
$b64 = @'
{lines}
'@
[IO.File]::WriteAllBytes($zip, [Convert]::FromBase64String(($b64 -replace '\\s','')))
Expand-Archive -Path $zip -DestinationPath $dest -Force
Restore-GPO -All -Path (Join-Path $dest 'gpo')
Remove-Item -Recurse -Force $dest, $zip
'HCMS-GPO-RESTORED'
"""


def wbadmin_created_hint(backup_created: str | None) -> str:
    return iso_text(backup_created)


def iso_text(value) -> str:
    if value is None:
        return ""
    return iso(value) or ""
