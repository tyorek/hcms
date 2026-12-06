from __future__ import annotations

import asyncio
import zipfile
import io

import pytest

from hcms.chunking import encode_chunks
from hcms.drivers.addc import (
    COLLECT_TIMEOUT_SEC,
    AdDcDriver,
    _WinRM,
    collection_script,
    collection_step_warnings,
    metadata_file_warnings,
)
from hcms.drivers.base import DeviceCtx, DriverError


def test_collection_script_uses_timed_steps_and_dnscmd():
    script = collection_script(trigger_system_state=False)
    assert "Backup-GPO -All" in script
    assert "dnscmd /enumzones" in script
    assert "dnscmd /zoneexport" in script
    assert "hcms-" in script and "System32\\dns" in script
    assert "Export-DnsServerZone" not in script
    assert "Get-DnsServerZone" not in script
    assert "Wait-Job $gpoJob -Timeout 300" in script
    assert "Wait-Job $dnsJob -Timeout 120" in script
    assert "Wait-Job $dcJob -Timeout 180" in script
    assert "Wait-Job $reJob -Timeout 180" in script
    assert "WaitForExit(60000)" in script
    assert "wbadmin get versions" in script
    assert "HCMSTEP start gpo" in script
    assert "HCMSTEP timeout wbadmin" in script
    assert "Windows-Server-Backup" in script
    assert "Need NTFS Read" in script
    assert "Need NTFS Delete" in script
    assert "wbadmin start systemstatebackup" not in script
    loud = collection_script(trigger_system_state=True)
    assert "wbadmin start systemstatebackup" in loud


def test_collection_step_and_metadata_warnings():
    stdout = "\n".join(
        [
            "HCMSTEP start gpo",
            "HCMSTEP ok gpo",
            "HCMSTEP start dns",
            "HCMSTEP error dns",
            "HCMSTEP start dcdiag",
            "HCMSTEP ok dcdiag",
            "HCMSTEP start wbadmin",
            "HCMSTEP timeout wbadmin",
            "HCMSTEP skip something not-installed",
        ]
    )
    warns = collection_step_warnings(stdout)
    assert "dns failed" in warns
    assert "wbadmin timed out" in warns
    assert "something skipped: not-installed" in warns
    assert not any(item.startswith("gpo ") or item == "gpo timed out" for item in warns)
    files = {
        "metadata/dns-copy-warning.txt": b"cannot read C:\\Windows\\System32\\dns\\hcms-x.dns : Access denied. Need NTFS Read",
        "metadata/wbadmin.txt": b"wbadmin get versions timed out after 60s\n",
    }
    meta = metadata_file_warnings(files)
    assert any("dns-copy-warning" in item and "NTFS Read" in item for item in meta)
    assert any("wbadmin" in item and "timed out" in item for item in meta)


@pytest.mark.asyncio
async def test_winrm_ps_applies_overall_timeout(monkeypatch):
    async def slow_thread(fn, *a, **k):
        await asyncio.sleep(10)
        return fn(*a, **k)

    monkeypatch.setattr(asyncio, "to_thread", slow_thread)
    wr = _WinRM(
        DeviceCtx("1", "dc01", "ad_dc", "dc01.example.invalid", 5986, {"simulate": False, "use_ssl": True, "tls_verify": True, "ca_file": "x"}),
        {"username": "u", "password": "p", "ca_file": "x"},
    )
    with pytest.raises(DriverError, match="timed out"):
        await wr.ps("unused", timeout=0.05)
    assert COLLECT_TIMEOUT_SEC >= 15 * 60


def _device() -> DeviceCtx:
    return DeviceCtx("1", "dc01", "ad_dc", "dc01.example.invalid", 5986, {"simulate": False, "domain": "ad.example.invalid", "use_ssl": True, "tls_verify": True, "ca_file": "x"})


@pytest.mark.asyncio
async def test_backup_keeps_archive_and_step_warnings(monkeypatch):
    files = {"gpo/one.txt": b"gpo", "metadata/dcdiag.txt": b"ok", "metadata/dns-error.txt": b"Cannot connect to CIM server. Access denied"}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for path, data in files.items():
            zf.writestr(path, data)
    stdout = "HCMSTEP ok gpo\nHCMSTEP timeout dns\n" + encode_chunks(buf.getvalue())

    class FakeWR:
        def __init__(self, *a, **k):
            pass

        async def ps(self, script, timeout=None):
            return 0, stdout, ""

    import hcms.drivers.addc as addc
    monkeypatch.setattr(addc, "_WinRM", FakeWR)
    payload = await AdDcDriver().backup(_device(), {"username": "u", "password": "p", "ca_file": "x"}, sensitive=False, dry_run=False)
    assert payload.files["gpo/one.txt"] == b"gpo"
    assert any("dns timed out" in w for w in payload.warnings)
    assert any("dns-error" in w and "Access denied" in w for w in payload.warnings)


class _Ok:
    def __init__(self, out=b"", code=0, err=b""):
        self.status_code = code
        self.std_out = out
        self.std_err = err


def test_run_winrm_ps_sends_short_scripts_directly():
    from hcms.drivers.addc import run_winrm_ps, _encoded_command_len, _MAX_ENCODED_PS

    class Sess:
        def __init__(self):
            self.calls = []

        def run_ps(self, script):
            self.calls.append(script)
            return _Ok(b"ok")

    sess = Sess()
    short = "Write-Output 'hello'"
    assert _encoded_command_len(short) <= _MAX_ENCODED_PS
    result = run_winrm_ps(sess, short)
    assert result.std_out == b"ok"
    assert sess.calls == [short]


def test_run_winrm_ps_stages_large_scripts_under_cmd_limit():
    import base64
    import gzip

    from hcms.drivers.addc import (
        _MAX_ENCODED_PS,
        _encoded_command_len,
        collection_script,
        run_winrm_ps,
    )

    class Sess:
        def __init__(self):
            self.calls = []

        def run_ps(self, script):
            self.calls.append(script)
            return _Ok(b"LAUNCHED")

    script = collection_script(trigger_system_state=False)
    assert _encoded_command_len(script) > _MAX_ENCODED_PS
    sess = Sess()
    result = run_winrm_ps(sess, script)
    assert result.std_out == b"LAUNCHED"
    assert len(sess.calls) >= 3
    for call in sess.calls:
        assert _encoded_command_len(call) <= _MAX_ENCODED_PS, _encoded_command_len(call)
    pieces = []
    for call in sess.calls:
        if "Add-Content" in call and "-Value '" in call:
            pieces.append(call.split("-Value '", 1)[1].rsplit("'", 1)[0])
    raw = base64.b64decode("".join(pieces))
    assert gzip.decompress(raw).decode("utf-8") == script
    assert any("FromBase64String" in call and "& $ps1Path" in call for call in sess.calls)
    assert any("Remove-Item" in call and call is sess.calls[0] for call in [sess.calls[0]])


PROGRESS_CLIXML = (
    '#< CLIXML\r\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
    '<Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T>'
    '<T>System.Object</T></TN><MS><I64 N="SourceId">1</I64><PR N="Record">'
    "<AV>Preparing modules for first use.</AV><AI>0</AI></PR></MS></Obj></Objs>"
)
ERROR_CLIXML = (
    '#< CLIXML\r\n<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
    '<S S="Error">The command line is too long.</S></Objs>'
)


def test_winrm_effective_status_ignores_progress_clixml():
    from hcms.drivers.addc import clixml_error_messages, winrm_effective_status

    assert clixml_error_messages(PROGRESS_CLIXML) == []
    assert winrm_effective_status(1, "", PROGRESS_CLIXML) == 0
    assert clixml_error_messages(ERROR_CLIXML) == ["The command line is too long."]
    assert winrm_effective_status(1, "", ERROR_CLIXML) == 1
    assert winrm_effective_status(1, "", "plain failure\n") == 1
    assert winrm_effective_status(0, "ok", "") == 0


def test_run_winrm_ps_ignores_progress_status_on_staging():
    from hcms.drivers.addc import collection_script, run_winrm_ps

    class Sess:
        def __init__(self):
            self.calls = []

        def run_ps(self, script):
            self.calls.append(script)
            return _Ok(b"", code=1, err=PROGRESS_CLIXML.encode())

    sess = Sess()
    result = run_winrm_ps(sess, collection_script(trigger_system_state=False))
    assert len(sess.calls) >= 3
    assert result.status_code == 1  # last launcher call, decoded by _ps_sync
    assert any("FromBase64String" in call for call in sess.calls)


HEADER_ONLY = """Replication Summary Start Time: 2026-12-05 11:47:23

Source DSA          largest delta    fails/total %%   error
 DC02                      50m:02s    0 /   5    0

Destination DSA     largest delta    fails/total %%   error
 DC01                      50m:02s    0 /   5    0

Experienced the following operational errors trying to retrieve replication information:
         110 - dc02.ad.example.invalid
"""

NONZERO_FAILS = """Source DSA          largest delta    fails/total %%   error
 DC02                      12m:01s    2 /   5   40  (1722) The RPC server is unavailable.
"""


def test_repadmin_replication_ok_ignores_fails_total_header():
    from hcms.drivers.addc import collection_script, repadmin_replication_ok

    script = collection_script(trigger_system_state=False)
    assert "fails/total" in script
    assert "-Pattern 'fail'" not in script
    assert repadmin_replication_ok(HEADER_ONLY) is True
    assert repadmin_replication_ok(NONZERO_FAILS) is False
    assert repadmin_replication_ok("") is True
