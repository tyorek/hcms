"""MikroTik upgrade playbook must not hang on a RouterOS PTY, and a stuck playbook must time out."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest
import yaml

from hcms import upgrade

PLAYBOOK = Path(__file__).resolve().parents[1] / "ansible" / "playbooks" / "upgrade-mikrotik.yml"


def _play() -> dict:
    return yaml.safe_load(PLAYBOOK.read_text(encoding="utf-8"))[0]


def test_mikrotik_playbook_runs_without_a_pty():
    play = _play()
    assert play["vars"]["ansible_ssh_use_tty"] is False
    tasks = {t["name"]: t for t in play["tasks"]}
    check = tasks["Check the RouterOS update channel"]
    assert check["ansible.builtin.raw"] == "/system package update check-for-updates once"
    # raw is skipped by --check unless the task opts out, and the dry-run should exercise the check.
    assert check["check_mode"] is False
    install = tasks["Install RouterOS updates"]
    assert install["when"] == "hcms_apply | bool"
    # The reboot drops SSH; Ansible reports that as unreachable.
    assert install["ignore_unreachable"] is True
    assert "Confirm no RouterOS update is still pending" in tasks


@pytest.mark.skipif(sys.platform == "win32", reason="process groups are POSIX")
def test_run_playbook_stops_a_hung_playbook(monkeypatch, tmp_path):
    monkeypatch.setattr(upgrade, "PLAYBOOK_TIMEOUT_S", 1)
    monkeypatch.setattr(upgrade.shutil, "which", lambda name: "/bin/sleep")
    monkeypatch.setattr(upgrade, "playbook_path", lambda device_type: tmp_path / "playbook.yml")
    monkeypatch.setattr(upgrade, "playbook_env", lambda device: {"PATH": "/usr/bin:/bin"})

    class Settings:
        data_dir = str(tmp_path)

    monkeypatch.setattr(upgrade, "get_settings", lambda: Settings())
    from hcms.drivers.base import DeviceCtx

    device = DeviceCtx("d1", "ag01", "mikrotik", "192.0.2.4", 22, {}, "env:X")
    real = asyncio.create_subprocess_exec

    async def fake_exec(*cmd, **kwargs):
        return await real("sleep", "60", **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    result = asyncio.run(upgrade.run_playbook(device, {}, check=False))
    assert result["ok"] is False
    assert "timed out" in result["reason"]
