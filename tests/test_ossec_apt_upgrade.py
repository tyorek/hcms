"""Wazuh /var/ossec collection, apt held-back/reboot reporting, --with-new-pkgs, pre-upgrade backup (docs/adr/0030)."""

from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

from hcms.aptstatus import parse_apt_status
from hcms.compliance import evaluate
from hcms.drivers.base import DeviceCtx
from hcms.drivers.linux import scrub_ossec, untar_collection
from hcms.upgrade import render_inventory
from tests.conftest import add_device, login, wait_job

HELPER = Path("deploy/target/hcms-linux-collect")
AGENT_KEY = "6f1c2b3a4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a"

SIM = """Reading package lists...
Building dependency tree...
The following packages have been kept back:
  linux-generic linux-image-generic
The following packages will be upgraded:
  curl libcurl4
2 upgraded, 0 newly installed, 0 to remove and 2 not upgraded.
Inst curl [8.5.0-2ubuntu10.5] (8.5.0-2ubuntu10.6 Ubuntu:24.04/noble-updates [amd64])
"""


def _stub(bin_dir: Path, name: str, body: str) -> None:
    path = bin_dir / name
    path.write_text("#!/bin/sh\ncat <<'X'\n" + body + "X\n")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _wazuh_root(root: Path) -> None:
    etc = root / "var/ossec/etc"
    for sub in ("rules", "decoders", "lists", "shared/default", "../logs", "../queue/db", "../api/configuration/security"):
        (etc / sub).mkdir(parents=True, exist_ok=True)
    (etc / "ossec.conf").write_text("<ossec_config><cluster><key>clusterkey0123456789</key></cluster>"
                                    "<auth><password>authpw</password></auth></ossec_config>\n")
    (etc / "rules/local_rules.xml").write_text('<group name="local,"><rule id="100001" level="5"/></group>\n')
    (etc / "decoders/local_decoder.xml").write_text('<decoder name="local"/>\n')
    (etc / "lists/blocked-ips").write_text("192.0.2.1:\n")
    (etc / "lists/blocked-ips.cdb").write_bytes(b"\x00cdb")
    (etc / "shared/default/agent.conf").write_text("<agent_config/>\n")
    (etc / "shared/default/merged.mg").write_text("merged\n")
    (etc / "client.keys").write_text(f"001 web01 any {AGENT_KEY}\n")
    (etc / "authd.pass").write_text("enrolment-password\n")
    (etc / "sslmanager.key").write_text("PRIVATE\n")
    (root / "var/ossec/logs/ossec.log").write_text("log\n")
    (root / "var/ossec/queue/db/000.db").write_bytes(b"db")
    (root / "var/ossec/api/configuration/security/privkey.pem").write_text("PRIVATE\n")
    (root / "var/ossec/api/configuration/api.yaml").write_text("host: 0.0.0.0\nauth_token_exp_timeout: 900\n")


def _run(root: Path, bin_dir: Path | None = None) -> dict[str, bytes]:
    env = os.environ.copy()
    env["HCMS_COLLECT_ROOT"] = str(root)
    if bin_dir is not None:
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
    proc = subprocess.run(["bash", str(HELPER)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=False)
    assert proc.returncode == 0, proc.stderr.decode()
    return untar_collection(proc.stdout)


def test_helper_collects_wazuh_config_and_never_client_keys(tmp_path: Path):
    _wazuh_root(tmp_path)
    files = _run(tmp_path)
    names = set(files)
    assert "var/ossec/etc/ossec.conf" in names
    assert "var/ossec/etc/rules/local_rules.xml" in names
    assert "var/ossec/etc/decoders/local_decoder.xml" in names
    assert "var/ossec/etc/lists/blocked-ips" in names
    assert "var/ossec/etc/shared/default/agent.conf" in names
    assert "var/ossec/api/configuration/api.yaml" in names
    for banned in ("client.keys", "authd.pass", "sslmanager.key", "merged.mg", ".cdb", "ossec.log", "000.db", "privkey.pem"):
        assert not any(name.endswith(banned) for name in names), banned
    assert not any(name.startswith(("var/ossec/logs", "var/ossec/queue")) for name in names)
    blob = b"".join(files.values())
    assert AGENT_KEY.encode() not in blob
    assert b"clusterkey0123456789" not in blob and b"authpw" not in blob and b"enrolment-password" not in blob
    assert files["var/ossec/etc/client.keys.redacted"] == b"001 web01 any REDACTED\n"
    assert b"auth_token_exp_timeout: 900" in files["var/ossec/api/configuration/api.yaml"]


def test_helper_without_wazuh_has_no_ossec_tree(tmp_path: Path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc/hosts").write_text("127.0.0.1 localhost\n")
    assert not any(name.startswith("var/ossec") for name in _run(tmp_path))


def test_driver_scrub_drops_key_material_from_an_old_helper():
    files = {
        "var/ossec/etc/client.keys": AGENT_KEY.encode(),
        "var/ossec/etc/authd.pass": b"pw",
        "var/ossec/logs/ossec.log": b"x",
        "var/ossec/etc/ossec.conf": b"<key>abc</key>",
        "etc/hosts": b"127.0.0.1 localhost\n",
    }
    dropped = scrub_ossec(files)
    assert sorted(dropped) == ["var/ossec/etc/authd.pass", "var/ossec/etc/client.keys", "var/ossec/logs/ossec.log"]
    assert files["var/ossec/etc/ossec.conf"] == b"<key>REDACTED</key>"
    assert "etc/hosts" in files


def test_helper_reports_holds_kept_back_and_reboot(tmp_path: Path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "run").mkdir()
    (tmp_path / "run/reboot-required").write_text("*** System restart required ***\n")
    (tmp_path / "run/reboot-required.pkgs").write_text("linux-image-6.8.0-45-generic\n")
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    _stub(bin_dir, "apt-mark", "wazuh-agent\n")
    _stub(bin_dir, "apt-get", SIM)
    _stub(bin_dir, "needrestart", "NEEDRESTART-VER: 3.6\nNEEDRESTART-KCUR: 6.8.0-40-generic\n"
          "NEEDRESTART-KEXP: 6.8.0-45-generic\nNEEDRESTART-KSTA: 3\nNEEDRESTART-SVC: ssh.service\n")
    files = _run(tmp_path, bin_dir)
    apt = parse_apt_status(files)
    assert apt["held"] == ["wazuh-agent"]
    assert apt["kept_back"] == ["linux-generic", "linux-image-generic"]
    assert apt["upgradable"] == 2
    assert apt["reboot_required"] is True
    assert apt["reboot_pkgs"] == ["linux-image-6.8.0-45-generic"]
    assert apt["needrestart"]["kernel_pending"] is True and apt["needrestart"]["services"] == ["ssh.service"]
    report = evaluate("linux", files, {"updates_pending": None}, None)
    by_id = {item["check_id"]: item for item in report["findings"]}
    assert by_id["linux.reboot_required"]["passed"] is False
    assert by_id["linux.held_back"]["passed"] is False
    assert "linux-generic" in by_id["linux.held_back"]["detail"]
    assert by_id["linux.apt_holds"]["severity"] == "info"
    assert report["updates_pending"] == 2
    assert report["apt"]["kept_back"]
    # metadata/ stays out of the fingerprint: a new apt status alone is not drift.
    later = dict(files, **{"metadata/reboot-required.txt": b"no\n"})
    assert evaluate("linux", later, {}, files)["drift"] is False


def test_clean_host_passes_apt_checks_and_old_snapshots_skip_them():
    files = {"metadata/reboot-required.txt": b"no\n", "metadata/apt-showhold.txt": b"",
             "metadata/apt-upgrade-sim.txt": b"0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"}
    by_id = {item["check_id"]: item for item in evaluate("linux", files, {}, None)["findings"]}
    assert by_id["linux.reboot_required"]["passed"] and by_id["linux.held_back"]["passed"]
    assert "linux.apt_holds" not in by_id
    old = {item["check_id"] for item in evaluate("linux", {"etc/hosts": b"x\n"}, {}, None)["findings"]}
    assert "linux.reboot_required" not in old and "linux.held_back" not in old


@pytest.mark.parametrize("name", ["upgrade-linux-hosts.yml", "upgrade-linux-dns.yml"])
def test_playbooks_use_with_new_pkgs_for_simulation_and_apply(name):
    text = Path("ansible/playbooks", name).read_text()
    flag = "{{ '--with-new-pkgs' if (apt_with_new_pkgs | default(true) | bool) else '' }}"
    sim = text.split("Pending upgrades", 1)[1].split("- name:", 1)[0]
    apply = text.split("Apply safe package upgrades", 1)[1].split("- name:", 1)[0]
    assert flag in sim and "-s" in sim
    assert flag in apply and "noninteractive" in apply and "--force-confold" in apply and "-y" in apply
    assert "kept back" in text
    assert "dist-upgrade" not in text and "full-upgrade" not in text and "autoremove" not in text


def test_render_inventory_passes_with_new_pkgs():
    ctx = DeviceCtx(id="1", name="web", device_type="linux", address="192.0.2.5", port=22, meta={})
    assert render_inventory(ctx, {}, key_file=None)[1]["apt_with_new_pkgs"] is True
    ctx.meta["apt_with_new_pkgs"] = False
    assert render_inventory(ctx, {}, key_file=None)[1]["apt_with_new_pkgs"] is False


async def test_upgrade_apply_takes_a_pre_upgrade_backup_first(hcms):
    client, _ = hcms
    await login(client)
    device = await add_device(client, "web", "linux")
    plan = await client.post("/api/upgrades", json={"device_ids": [device["id"]]})
    plan_job = await wait_job(client, plan.json()["id"])
    assert plan_job["result"]["executable"] is True
    confirmed = await client.post("/api/upgrades/confirm",
                                  json={"plan_job_id": plan_job["id"], "confirm_text": plan_job["result"]["confirm_phrase"]})
    assert confirmed.status_code == 202, confirmed.text
    done = await wait_job(client, confirmed.json()["id"])
    assert done["status"] == "succeeded", done
    step = done["result"]["steps"][0]
    assert step["pre_backup_id"]
    backups = (await client.get(f"/api/devices/{device['id']}/backups")).json()
    assert [b["reason"] for b in backups] == ["pre-upgrade"]
    assert backups[0]["id"] == step["pre_backup_id"]


@pytest.mark.parametrize("name", ["upgrade-linux-hosts.yml", "upgrade-linux-dns.yml", "upgrade-pve.yml"])
def test_linux_playbooks_reboot_through_sudo_only_on_apply(name):
    text = Path("ansible/playbooks", name).read_text()
    assert "sudo -n /usr/sbin/shutdown -r" in text
    assert "become: true" not in text
    assert "hcms_global_allow_reboot" not in text
    reboot = text.split("shutdown -r", 1)[1].split("- name:", 1)[0]
    assert "hcms_apply | bool" in reboot and "not ansible_check_mode" in reboot
    assert "hcms_allow_reboot | default(true) | bool" in reboot


def test_pve_reboot_is_delayed_so_hcms_can_record_the_job():
    text = Path("ansible/playbooks/upgrade-pve.yml").read_text()
    assert "shutdown -r +2" in text
    assert "hosts: pve" in text


def test_windows_dc_playbook_reboots_when_updates_need_it():
    text = Path("ansible/playbooks/upgrade-windows-dc.yml").read_text()
    assert "ansible.windows.win_reboot" in text
    assert "not ansible_check_mode" in text


def test_render_inventory_allows_reboot_by_default_with_opt_out():
    from hcms.upgrade import PLAYBOOKS

    assert PLAYBOOKS["proxmox"] == "upgrade-pve.yml"
    ctx = DeviceCtx(id="1", name="web", device_type="linux", address="192.0.2.5", port=22, meta={})
    assert render_inventory(ctx, {}, key_file=None)[1]["hcms_allow_reboot"] is True
    ctx.meta["allow_reboot"] = False
    assert render_inventory(ctx, {}, key_file=None)[1]["hcms_allow_reboot"] is False
    pve = DeviceCtx(id="2", name="pve", device_type="proxmox", address="192.0.2.2", port=22, meta={})
    assert render_inventory(pve, {"username": "hcms-backup"}, key_file=None)[0].startswith("[pve]\n")


def test_sudoers_grant_shutdown_for_the_reboot():
    assert "/usr/sbin/shutdown" in Path("deploy/sudoers.d/hcms-apt").read_text()
    assert "/usr/sbin/shutdown" in Path("deploy/sudoers.d/hcms-pve").read_text()
    assert "/usr/bin/apt-get" in Path("deploy/sudoers.d/hcms-pve").read_text()

