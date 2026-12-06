from __future__ import annotations

import pytest

from hcms.drivers.base import DeviceCtx
from hcms.drivers import mikrotik as mt
from hcms.drivers.mikrotik import MikroTikDriver, routeros_save_failed


def test_routeros_save_failed_detects_stdout_errors_and_null_status():
    denied = (
        "Failed to save system configuration backup\n"
        "not enough permissions (9) (/system/backup/save; line 1)"
    )
    assert routeros_save_failed(0, denied)
    assert routeros_save_failed(None, denied)
    assert routeros_save_failed(0, "failure: already have this file")
    assert routeros_save_failed(1, "")
    assert routeros_save_failed(None, "")
    assert not routeros_save_failed(0, "Configuration backup saved")
    assert not routeros_save_failed(None, "Configuration backup saved")
    assert not routeros_save_failed(0, "")


class _FakeSSH:
    def __init__(self, runs):
        self.runs = list(runs)
        self.commands: list[str] = []
        self.conn = object()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def run(self, command: str, timeout: int = 120, *, raw_status: bool = False):
        self.commands.append(command)
        code, out, err = self.runs.pop(0)
        if not raw_status and code is None:
            code = 0
        return code, out, err


def _device() -> DeviceCtx:
    return DeviceCtx(
        id="dev1",
        name="rb5009",
        device_type="mikrotik",
        address="192.0.2.1",
        port=22,
        meta={"simulate": False, "fetch_binary_backup": True},
    )


@pytest.mark.asyncio
async def test_backup_keeps_export_when_save_error_is_on_stdout(monkeypatch):
    sess = _FakeSSH(
        [
            (0, b"/export contents\n", b""),
            (
                0,
                b"Failed to save system configuration backup\nnot enough permissions (9) (/system/backup/save; line 1)",
                b"",
            ),
        ]
    )
    monkeypatch.setattr(mt, "SSHSession", lambda *a, **k: sess)

    async def boom(*_a, **_k):
        raise AssertionError("SFTP should not run after a save error on stdout")

    monkeypatch.setattr(mt, "_sftp_read", boom)
    payload = await MikroTikDriver().backup(_device(), {"username": "hcms-backup"}, sensitive=False, dry_run=False)
    assert list(payload.files) == ["export.rsc"]
    assert payload.files["export.rsc"].startswith(b"/export contents")
    assert any("not enough permissions" in warning for warning in payload.warnings)
    assert any("Failed to save" in warning for warning in payload.warnings)


@pytest.mark.asyncio
async def test_backup_keeps_export_when_save_exit_status_is_null_without_success(monkeypatch):
    sess = _FakeSSH(
        [
            (0, b"/export contents\n", b""),
            (None, b"", b""),
        ]
    )
    monkeypatch.setattr(mt, "SSHSession", lambda *a, **k: sess)

    async def boom(*_a, **_k):
        raise AssertionError("SFTP should not run when exit_status is null and there is no success line")

    monkeypatch.setattr(mt, "_sftp_read", boom)
    payload = await MikroTikDriver().backup(_device(), {"username": "hcms-backup"}, sensitive=False, dry_run=False)
    assert list(payload.files) == ["export.rsc"]
    assert any("exit_status=None" in warning or "binary backup was skipped" in warning for warning in payload.warnings)


@pytest.mark.asyncio
async def test_backup_sftp_failure_still_stores_export_with_save_output(monkeypatch):
    sess = _FakeSSH(
        [
            (0, b"/export contents\n", b""),
            (0, b"Configuration backup saved\n", b""),
        ]
    )
    monkeypatch.setattr(mt, "SSHSession", lambda *a, **k: sess)

    async def fail(*_a, **_k):
        raise RuntimeError("SFTPPermissionDenied: No such file or directory")

    monkeypatch.setattr(mt, "_sftp_read", fail)
    payload = await MikroTikDriver().backup(_device(), {"username": "hcms-backup"}, sensitive=False, dry_run=False)
    assert list(payload.files) == ["export.rsc"]
    joined = " ".join(payload.warnings)
    assert "SFTPPermissionDenied" in joined
    assert "Configuration backup saved" in joined


@pytest.mark.asyncio
async def test_backup_happy_path_stores_export_and_binary(monkeypatch):
    sess = _FakeSSH(
        [
            (0, b"/export contents\n", b""),
            (None, b"Configuration backup saved\n", b""),
            (0, b"", b""),
        ]
    )
    monkeypatch.setattr(mt, "SSHSession", lambda *a, **k: sess)

    async def read(_ssh, name):
        assert name == "hcms-once.backup"
        return b"BINARY"

    monkeypatch.setattr(mt, "_sftp_read", read)
    payload = await MikroTikDriver().backup(_device(), {"username": "hcms-backup"}, sensitive=False, dry_run=False)
    assert payload.files["export.rsc"].startswith(b"/export contents")
    assert payload.files["system.backup"] == b"BINARY"
    assert sess.commands[-1] == "/file remove hcms-once.backup"
    assert not any("binary backup was skipped" in warning for warning in payload.warnings)
