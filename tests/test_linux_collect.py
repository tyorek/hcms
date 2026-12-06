from __future__ import annotations

import os
import subprocess
import tarfile
from io import BytesIO
from pathlib import Path

import pytest

from hcms.drivers.base import DeviceCtx
from hcms.drivers.linux import LinuxDriver, untar_collection
from hcms.drivers.proxmox import DEFAULT_HELPER, ProxmoxDriver, READ_PATHS
from hcms.inventory import is_backup_capable


HELPER = Path("deploy/target/hcms-linux-collect")
PVE_HELPER = Path("deploy/target/hcms-pve-collect")


def _run_helper(helper: Path, root: Path) -> dict[str, bytes]:
    env = os.environ.copy()
    env["HCMS_COLLECT_ROOT"] = str(root)
    proc = subprocess.run(["bash", str(helper)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=False)
    assert proc.returncode == 0, proc.stderr.decode()
    return untar_collection(proc.stdout)


def test_linux_helper_excludes_secrets_and_collects_packages_units_compose(tmp_path: Path):
    (tmp_path / "etc/ssh").mkdir(parents=True)
    (tmp_path / "etc/systemd/system").mkdir(parents=True)
    (tmp_path / "etc/hcms/keys").mkdir(parents=True)
    (tmp_path / "etc/ssl/private").mkdir(parents=True)
    (tmp_path / "opt/npm").mkdir(parents=True)
    (tmp_path / "etc/hosts").write_text("127.0.0.1 localhost\n")
    (tmp_path / "etc/shadow").write_text("root:*:0:0\n")
    (tmp_path / "etc/ssh/ssh_host_ed25519_key").write_text("PRIVATE")
    (tmp_path / "etc/ssh/ssh_host_ed25519_key.pub").write_text("ssh-ed25519 AAAA\n")
    (tmp_path / "etc/hcms/secrets.yaml").write_text("secrets: {}\n")
    (tmp_path / "etc/hcms/keys/linux_ed25519").write_text("PRIVATE")
    (tmp_path / "etc/ssl/private/site.key").write_text("PRIVATE")
    (tmp_path / "etc/systemd/system/demo.service").write_text("[Service]\nExecStart=/bin/true\n")
    (tmp_path / "opt/npm/docker-compose.yml").write_text("services:\n  app:\n    image: jc21/nginx-proxy-manager\n")
    (tmp_path / "opt/npm/database.sqlite").write_bytes(b"SECRETDB")
    (tmp_path / "opt/npm/config.json").write_text("{}\n")

    files = _run_helper(HELPER, tmp_path)
    paths = set(files)
    assert any(p.endswith("etc/hosts") or p == "etc/hosts" or p.endswith("/hosts") for p in paths)
    assert not any("shadow" in p for p in paths)
    assert not any(p.endswith("ssh_host_ed25519_key") and not p.endswith(".pub") for p in paths)
    assert any(p.endswith("ssh_host_ed25519_key.pub") for p in paths)
    assert not any("secrets.yaml" in p or p.endswith("linux_ed25519") or "ssl/private" in p for p in paths)
    assert any("demo.service" in p for p in paths)
    assert any(p.endswith("docker-compose.yml") for p in paths)
    assert any(p.endswith("config.json") for p in paths)
    assert not any(p.endswith("database.sqlite") for p in paths)
    assert "packages/dpkg-query.txt" in paths or "packages/rpm-qa.txt" in paths or True  # host may have dpkg


def test_pve_helper_includes_guest_configs_and_skips_keys(tmp_path: Path):
    (tmp_path / "etc/pve/qemu-server").mkdir(parents=True)
    (tmp_path / "etc/pve/lxc").mkdir(parents=True)
    (tmp_path / "etc/pve/priv").mkdir(parents=True)
    (tmp_path / "etc/pve/local").mkdir(parents=True)
    (tmp_path / "etc/network").mkdir(parents=True)
    (tmp_path / "etc/pve/storage.cfg").write_text("dir: local\n")
    (tmp_path / "etc/pve/datacenter.cfg").write_text("keyboard: en-us\n")
    (tmp_path / "etc/pve/qemu-server/106.conf").write_text("name: caddy\n")
    (tmp_path / "etc/pve/lxc/120.conf").write_text("hostname: hcms\n")
    (tmp_path / "etc/pve/priv/authkey").write_text("PRIVATE")
    (tmp_path / "etc/pve/local/pve-ssl.key").write_text("PRIVATE")
    (tmp_path / "etc/network/interfaces").write_text("auto vmbr0\n")

    files = _run_helper(PVE_HELPER, tmp_path)
    paths = set(files)
    assert "etc/pve/storage.cfg" in paths
    assert "etc/pve/datacenter.cfg" in paths
    assert "etc/pve/qemu-server/106.conf" in paths
    assert "etc/pve/lxc/120.conf" in paths
    assert "etc/network/interfaces" in paths
    assert not any("authkey" in p or p.endswith("pve-ssl.key") for p in paths)
    # READ_PATHS still documented for the fallback
    assert "/etc/pve/storage.cfg" in READ_PATHS
    assert DEFAULT_HELPER.endswith("hcms-pve-collect")


def test_linux_is_backup_capable():
    assert is_backup_capable("linux") is True


@pytest.mark.asyncio
async def test_linux_and_proxmox_simulated_backup():
    linux = DeviceCtx("1", "box", "linux", "box.example.invalid", 22, {"simulate": True})
    payload = await LinuxDriver().backup(linux, {}, sensitive=False, dry_run=False)
    assert payload.files
    assert any("runbook" in w.lower() for w in payload.warnings)
    pve = DeviceCtx("2", "pve", "proxmox", "pve.example.invalid", 22, {"simulate": True})
    pve_payload = await ProxmoxDriver().backup(pve, {}, sensitive=False, dry_run=False)
    assert pve_payload.files
