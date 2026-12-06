from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import add_device, login, wait_job


@pytest.mark.asyncio
async def test_linux_is_compliance_only_and_todos_show_needs_setup(hcms):
    client, _data = hcms
    await login(client)
    created = await client.post(
        "/api/devices",
        json={
            "name": "lab-proxy",
            "device_type": "linux",
            "address": "lab-proxy.example.invalid",
            "secret_ref": "sim:local",
            "metadata": {"simulate": True},
            "todo": ["allow SSH from this node"],
        },
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["backup_capable"] is True
    assert body["setup_status"] == "needs_setup"
    assert body["todo"] == ["allow SSH from this node"]
    started = await client.post(f"/api/devices/{body['id']}/backup", json={})
    assert started.status_code == 202, started.text
    mikrotik = await add_device(client, "edge", "mikrotik")
    health = await client.post("/api/devices/health")
    assert health.status_code == 202, health.text
    report = await wait_job(client, health.json()["id"])
    assert report["status"] == "succeeded", report
    names = {item["device"] for item in report["result"]["health"]}
    assert "lab-proxy" in names and "edge" in names
    assert all(item["up"] for item in report["result"]["health"])
    listing = await client.get("/api/devices")
    proxy = next(item for item in listing.json() if item["name"] == "lab-proxy")
    assert proxy["health"]["up"] is True


@pytest.mark.asyncio
async def test_backup_everything_includes_linux(hcms):
    client, _data = hcms
    await login(client)
    await add_device(client, "edge", "mikrotik")
    await add_device(client, "files", "linux")
    started = await client.post("/api/backups/run")
    done = await wait_job(client, started.json()["id"])
    assert done["status"] == "succeeded", done
    backed = {item["device"] for item in done["result"]["backups"]}
    assert backed == {"edge", "files"}
    edge = next(item for item in (await client.get("/api/devices")).json() if item["name"] == "edge")
    files = next(item for item in (await client.get("/api/devices")).json() if item["name"] == "files")
    assert edge["last_backup_at"]
    assert files["last_backup_at"]
    assert files["backup_capable"] is True


def test_brought_over_scripts_stay_non_authoritative():
    backup = Path("scripts/powershell/Backup-DC.ps1").read_text(encoding="utf-8")
    restore = Path("scripts/powershell/Restore-GPO.ps1").read_text(encoding="utf-8")
    guide = Path("docs/RESTORE-AD.md").read_text(encoding="utf-8")
    assert "Backup-GPO -All" in backup
    assert "ldifde" in backup
    assert "if ($SystemStateTarget)" in backup
    assert "ntdsutil" not in backup
    assert "ntdsutil" not in restore
    assert "$Apply" in restore
    assert "Directory Services Restore Mode" in guide
    assert "ntdsutil" in guide
    assert "homelab" not in guide.lower()
