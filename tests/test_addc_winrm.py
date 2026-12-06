from __future__ import annotations

from hcms.drivers.addc import _WinRM
from hcms.drivers.base import DeviceCtx


class _Result:
    def __init__(self):
        self.status_code = 0
        self.std_out = b"ok"
        self.std_err = b""


class _FakeSession:
    last = None

    def __init__(self, target, auth, **kwargs):
        type(self).last = {"target": target, "auth": auth, "kwargs": kwargs}

    def run_ps(self, script):
        return _Result()


def _device(**meta) -> DeviceCtx:
    return DeviceCtx(
        id="dc1",
        name="dc01",
        device_type="ad_dc",
        address="dc01.ad.example.invalid",
        port=5986,
        meta={"simulate": False, "use_ssl": True, "tls_verify": True, **meta},
    )


def test_winrm_session_passes_ca_file_as_ca_trust_path(monkeypatch):
    _FakeSession.last = None
    import hcms.drivers.addc as addc

    monkeypatch.setattr(addc, "winrm", type("m", (), {"Session": _FakeSession}), raising=False)

    # Import happens inside _ps_sync; patch the imported name by injecting a module.
    import sys, types
    fake = types.ModuleType("winrm")
    fake.Session = _FakeSession
    monkeypatch.setitem(sys.modules, "winrm", fake)

    secret = {
        "username": "hcms-backup@ad.example.invalid",
        "password": "not-a-real-password",
        "transport": "ntlm",
        "ca_file": "/etc/hcms/keys/ad-cs-ca.pem",
    }
    code, out, err = _WinRM(_device(), secret)._ps_sync("Write-Output ok")
    assert code == 0
    assert out == "ok"
    assert _FakeSession.last is not None
    assert _FakeSession.last["target"] == "https://dc01.ad.example.invalid:5986/wsman"
    assert _FakeSession.last["kwargs"]["server_cert_validation"] == "validate"
    assert _FakeSession.last["kwargs"]["ca_trust_path"] == "/etc/hcms/keys/ad-cs-ca.pem"
    assert _FakeSession.last["kwargs"]["transport"] == "ntlm"
    assert "ignore" not in _FakeSession.last["kwargs"].values()


def test_winrm_session_omits_ca_trust_path_when_no_ca_file(monkeypatch):
    """Without ca_file, pywinrm keeps legacy_requests (REQUESTS_CA_BUNDLE fallback)."""
    _FakeSession.last = None
    import sys, types
    fake = types.ModuleType("winrm")
    fake.Session = _FakeSession
    monkeypatch.setitem(sys.modules, "winrm", fake)

    # This path is blocked by require_winrm_https on a live device. Use the
    # call only after satisfying the CA requirement via meta? If no ca_file
    # at all, require_winrm_https raises. Here we only check kwargs when
    # ca is present in meta as ca_ref without a path — skip. Instead, if
    # ca_file is missing but ca_ref is set, Session should not get ca_trust_path.
    secret = {
        "username": "hcms-backup@ad.example.invalid",
        "password": "not-a-real-password",
        "transport": "ntlm",
    }
    _WinRM(_device(ca_ref="file:ADCS"), secret)._ps_sync("Write-Output ok")
    assert _FakeSession.last is not None
    assert _FakeSession.last["kwargs"]["server_cert_validation"] == "validate"
    assert "ca_trust_path" not in _FakeSession.last["kwargs"]
