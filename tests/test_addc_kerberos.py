import subprocess
import sys
from types import SimpleNamespace

import pytest

from hcms.drivers import addc
from hcms.drivers.base import DriverError


def fake_kinit(calls, code=0):
    def run(cmd, **kw):
        calls.append((cmd, kw["input"]))
        open(cmd[3].removeprefix("FILE:"), "w").close()
        return SimpleNamespace(returncode=code, stderr="Preauthentication failed")
    return run


def test_kerberos_login_gets_forwardable_ticket(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(addc.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(subprocess, "run", fake_kinit(calls))
    monkeypatch.setenv("KRB5CCNAME", "unset")
    principal = addc.kerberos_login("hcms-backup@ad.example.invalid", "s3cret")
    assert principal == "hcms-backup@AD.EXAMPLE.INVALID"
    cmd, stdin = calls[0]
    assert cmd[:2] == ["kinit", "-f"] and "s3cret" not in " ".join(cmd) and stdin == "s3cret\n"
    assert [p.name for p in tmp_path.iterdir()] == [f"hcms-krb5cc-{principal}"]


def test_kerberos_login_failure_leaves_no_cache(monkeypatch, tmp_path):
    monkeypatch.setattr(addc.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(subprocess, "run", fake_kinit([], code=1))
    with pytest.raises(DriverError, match="kinit failed"):
        addc.kerberos_login("hcms-backup@ad.example.invalid", "bad")
    assert list(tmp_path.iterdir()) == []
    with pytest.raises(DriverError, match="user@domain"):
        addc.kerberos_login("hcms-backup", "x")


@pytest.mark.parametrize("transport,delegates", [("kerberos", True), ("ntlm", False)])
def test_session_delegates_only_with_kerberos(monkeypatch, transport, delegates):
    seen = {}

    def session(endpoint, auth, **kw):
        seen.update(kw)
        return object()

    monkeypatch.setitem(sys.modules, "winrm", SimpleNamespace(Session=session))
    monkeypatch.setattr(addc, "require_winrm_https", lambda *a: None)
    monkeypatch.setattr(addc, "kerberos_login", lambda user, password: user)
    monkeypatch.setattr(addc, "run_winrm_ps", lambda s, script: SimpleNamespace(status_code=0, std_out=b"ok", std_err=b""))
    device = SimpleNamespace(address="dc01.example.invalid", port=5986, meta={})
    secret = {"username": "u@ad.example.invalid", "password": "p", "transport": transport}
    assert addc._WinRM(device, secret)._ps_sync("x")[0] == 0
    assert seen.get("kerberos_delegation", False) is delegates
