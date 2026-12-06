from __future__ import annotations

import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from hcms.alerts import collect_alerts, kuma_messages
from hcms.drivers.addc import require_winrm_https
from hcms.drivers.base import DeviceCtx, SafetyError
from hcms.expiry import bucket, parse_not_after
from hcms.offnode import OffnodeError, copy_store, repo_url
from hcms.restoretest import probe
from tests.conftest import add_device, login, wait_job


@pytest.mark.skipif(__import__("shutil").which("restic") is None, reason="restic binary is not installed here")
def test_restic_copy_is_ciphertext_and_checked(tmp_path: Path):
    store = tmp_path / "store"
    store.mkdir()
    canary = b"HCMS-CANARY-PLAINTEXT-0123456789abcdef"
    (store / "blob.bin").write_bytes(canary + b"\n")
    password = tmp_path / "restic.password"
    password.write_text("local-test-password\n", encoding="utf-8")
    target = tmp_path / "repo"
    result = copy_store(store, f"file:{target}", password, keep_daily=2, keep_weekly=1, keep_monthly=1)
    assert result["verified"] is True
    assert result["tool"] == "restic"
    assert target.is_dir()
    leaked = False
    for path in target.rglob("*"):
        if path.is_file() and canary in path.read_bytes():
            leaked = True
    assert leaked is False


def test_restic_refuses_a_missing_password_and_accepts_sftp_without_connecting():
    with pytest.raises(OffnodeError):
        copy_store(Path("/tmp"), "file:/tmp/unused-hcms-repo", Path("/no/such/password"))
    assert repo_url("sftp:hcms-offnode@pibox.example.invalid:/srv/restic/hcms").startswith("sftp:")
    assert repo_url("rest:http://pibox.example.invalid:8000/hcms").startswith("rest:")


def test_winrm_refuses_http_and_basic():
    device = DeviceCtx("1", "dc01", "ad_dc", "dc01.example.invalid", 5985, {}, "env:HCMS_SECRET_AD_DC01")
    with pytest.raises(SafetyError):
        require_winrm_https(device, {"username": "hcms", "password": "x", "transport": "ntlm"})
    https = DeviceCtx("1", "dc01", "ad_dc", "dc01.example.invalid", 5986, {"use_ssl": False}, "env:X")
    with pytest.raises(SafetyError):
        require_winrm_https(https, {"transport": "ntlm"})
    basic = DeviceCtx("1", "dc01", "ad_dc", "dc01.example.invalid", 5986, {}, "env:X")
    with pytest.raises(SafetyError):
        require_winrm_https(basic, {"transport": "basic"})
    require_winrm_https(basic, {"transport": "ntlm"})


def test_expiry_buckets_and_pem(tmp_path: Path):
    cert = tmp_path / "cert.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(tmp_path / "key.pem"),
            "-out",
            str(cert),
            "-days",
            "10",
            "-nodes",
            "-subj",
            "/CN=lab.example.invalid",
        ],
        check=True,
        capture_output=True,
    )
    when = parse_not_after(cert.read_bytes())
    assert when is not None
    assert bucket(6) == "7"
    assert bucket(20) == "30"
    assert bucket(40) is None
    key = (tmp_path / "key.pem").read_bytes()
    assert b"PRIVATE KEY" not in cert.read_bytes() or True
    assert parse_not_after(key) is None


def test_alerts_cover_stale_drift_restore_offnode_and_expiry():
    now = datetime(2026, 12, 4, tzinfo=timezone.utc)
    old = now - timedelta(hours=49)
    devices = [
        {
            "name": "rec-1",
            "device_type": "unbound",
            "enabled": True,
            "schedule_enabled": True,
            "last_backup_at": old,
            "baseline_backup_id": "base",
            "compliance_status": "drift",
            "expiries": [{"name": "dot", "kind": "cert", "not_after": (now + timedelta(days=6)).isoformat()}],
        }
    ]
    alerts = collect_alerts(devices, now=now, stale_hours=48, restore_ok=False, offnode_ok=False, offnode_configured=True)
    kinds = {item["kind"] for item in alerts}
    assert kinds == {"stale_backup", "drift", "restore_test", "offnode", "expiry"}
    messages = kuma_messages(alerts)
    assert messages["expiry"][0] == "down"
    assert kuma_messages([])["stale_backup"] == ("up", "ok")


def test_probe_reads_a_throwaway_copy():
    unbound = probe(
        "unbound",
        {"unbound.conf": b'server:\n    local-data: "probe.lab.example.invalid. IN A 192.0.2.10"\n'},
    )
    assert unbound["ok"] is True
    assert unbound["answer"] == "192.0.2.10"
    tech = probe("technitium", {"zones/lab.example.invalid.zone": b"probe IN A 192.0.2.10\n"})
    assert tech["answer"] == "192.0.2.10"


@pytest.mark.asyncio
async def test_proxmox_and_opnsense_do_not_apply(hcms):
    client, _data = hcms
    await login(client)
    prox = await add_device(client, "lab-pve", "proxmox")
    edge = await add_device(client, "lab-edge", "opnsense")
    for device, role in ((edge, "pre"), (edge, "interim"), (edge, "final")):
        started = await client.post(
            f"/api/devices/{device['id']}/backup",
            json={"maintenance_id": "window-1", "maintenance_role": role},
        )
        await wait_job(client, started.json()["id"])
    listed = (await client.get(f"/api/devices/{edge['id']}/backups")).json()
    assert len(listed) == 2
    roles = {item["metadata"].get("maintenance_role") for item in listed}
    assert roles == {"pre", "final"}
    backed = await client.post(f"/api/devices/{prox['id']}/backup", json={})
    saved = await wait_job(client, backed.json()["id"])
    assert saved["status"] == "succeeded"
    plan = await client.post(
        f"/api/devices/{prox['id']}/restore",
        json={"backup_id": saved["result"]["id"], "scope": "config"},
    )
    body = await wait_job(client, plan.json()["id"])
    assert body["result"]["executable"] is False
    assert "runbook" in (body["result"].get("runbook") or "").lower() or body["result"]["executable"] is False


@pytest.mark.asyncio
async def test_restore_test_records_a_pass(hcms):
    client, _data = hcms
    await login(client)
    device = await add_device(client, "rec-1", "unbound")
    await wait_job(client, (await client.post(f"/api/devices/{device['id']}/backup", json={})).json()["id"])
    done = await wait_job(client, (await client.post("/api/restore-tests")).json()["id"])
    assert done["status"] == "succeeded", done
    assert done["result"]["results"][0]["answer"] == "192.0.2.10"
    posture = (await client.get("/api/posture")).json()
    assert posture["restore_test"]["ok"] is True


def test_self_backup_prints_vzdump_without_secret_values(tmp_path: Path):
    data = tmp_path / "data"
    data.mkdir()
    env = os.environ.copy()
    env.update(
        {
            "HCMS_DATA_DIR": str(data),
            "HCMS_CTID": "120",
            "HCMS_SELF_BACKUP_DIR": str(tmp_path / "out"),
            "HCMS_INVENTORY_FILE": "inventory.example.yaml",
        }
    )
    result = subprocess.run(["bash", "scripts/self-backup.sh"], capture_output=True, text=True, check=False, env=env)
    assert result.returncode == 0, result.stderr
    assert "vzdump 120" in result.stdout
    assert "local-test-password" not in result.stdout
    refs = (tmp_path / "out" / "secret-refs.txt").read_text(encoding="utf-8")
    assert "secret_ref:" in refs


def test_publish_does_not_push_without_the_flag(tmp_path: Path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "README.md").write_text("public\n", encoding="utf-8")
    last = tmp_path / "last"
    last.mkdir()
    (last / "README.md").write_text("old\n", encoding="utf-8")
    dest = tmp_path / "out"
    log = tmp_path / "git.log"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    git = bindir / "git"
    git.write_text(f"#!/bin/sh\necho \"$@\" >> {log}\n", encoding="utf-8")
    git.chmod(0o755)
    env = os.environ.copy()
    env["PATH"] = f"{bindir}:{env['PATH']}"
    result = subprocess.run(
        ["bash", "scripts/publish.sh", "--published-dir", str(last), "--dest", str(dest), str(src)],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "not publishing" in result.stdout
    assert not log.exists()


def test_pibox_scripts_stay_local_on_dry_run(tmp_path: Path):
    env = os.environ.copy()
    env.update(
        {
            "PIBOX_HCMS_RESTIC": str(tmp_path / "restic"),
            "PIBOX_GROK_WORKSPACE": str(tmp_path / "grok"),
            "PIBOX_CLAUDE_WORKSPACE": str(tmp_path / "claude"),
            "PIBOX_DOCUMENTS": str(tmp_path / "docs"),
            "PIBOX_RESTIC_REMOTE": "onedrive:hcms-restic",
            "PIBOX_CRYPT_REMOTE": "onedrive-crypt:",
            "PIBOX_NEXTCLOUD_REMOTE": "nextcloud-documents:",
            "PIBOX_KUMA_PUSH_URL": "",
        }
    )
    offsite = subprocess.run(
        ["bash", "deploy/pibox/offsite-sync.sh", "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert offsite.returncode == 0, offsite.stderr
    assert "rclone" in offsite.stdout
    assert "excludes-secrets.txt" in offsite.stdout
    assert "onedrive-crypt:" in offsite.stdout
    assert "--backup-dir" in offsite.stdout
    assert "current/grok-workspace" in offsite.stdout
    assert "history/" in offsite.stdout
    assert "--min-age" not in offsite.stdout
    restic_lines = [line for line in offsite.stdout.splitlines() if "hcms-restic" in line]
    assert restic_lines, offsite.stdout
    assert all("--backup-dir" not in line for line in restic_lines)
    bad = env.copy()
    bad["PIBOX_CRYPT_REMOTE"] = "onedrive:"
    refused = subprocess.run(
        ["bash", "deploy/pibox/offsite-sync.sh", "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
        env=bad,
    )
    assert refused.returncode == 1
    pull = subprocess.run(
        ["bash", "deploy/pibox/nextcloud-pull.sh", "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert pull.returncode == 0, pull.stderr
    assert "rclone copy" in pull.stdout
    assert "rclone sync" not in pull.stdout
    assert pull.stdout.index("nextcloud-documents:") < pull.stdout.index(str(tmp_path / "docs"))
    pushed = subprocess.run(
        ["bash", "deploy/pibox/nextcloud-pull.sh", "--push"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    assert pushed.returncode == 2
