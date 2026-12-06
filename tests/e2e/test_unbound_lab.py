"""Real Unbound in a container, driven through the HCMS API over SSH."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import textwrap
import time
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from hcms.config import get_settings
from hcms.db import dispose_db
from hcms.drivers.simlab import get_lab
from hcms.main import create_app
from hcms.secrets import clear_secret_cache
from hcms.security import reset_rate_limits

pytestmark = [pytest.mark.e2e, pytest.mark.skipif(os.environ.get("HCMS_E2E") != "1", reason="set HCMS_E2E=1")]

PASSWORD = "correct-horse-battery"
CONTAINER = "hcms-unbound-e2e"
SSH_PORT = 22222


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["sudo", "docker", *args], check=check, capture_output=True, text=True)


def _wait_port(port: int) -> None:
    deadline = time.time() + 40
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), 1):
                return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError("unbound lab ssh did not open")


@pytest.fixture
async def lab(tmp_path, monkeypatch):
    if _docker("image", "inspect", "hcms-unbound-lab", check=False).returncode != 0:
        pytest.skip("hcms-unbound-lab image is not built")
    key = tmp_path / "id_ed25519"
    subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key), "-q"], check=True)
    _docker("rm", "-f", CONTAINER, check=False)
    _docker(
        "run", "-d", "--name", CONTAINER,
        "-p", f"127.0.0.1:{SSH_PORT}:22",
        "-v", f"{key}.pub:/bootstrap/authorized_keys:ro",
        "hcms-unbound-lab",
    )
    try:
        _wait_port(SSH_PORT)
        time.sleep(1)
        data = tmp_path / "data"
        data.mkdir()
        monkeypatch.setenv("HCMS_DATA_DIR", str(data))
        monkeypatch.setenv("HCMS_SECRET_KEY", "e2e-secret-key-not-for-production")
        monkeypatch.setenv("HCMS_ADMIN_PASSWORD", PASSWORD)
        monkeypatch.setenv("HCMS_MODE", "simulate")
        monkeypatch.setenv("HCMS_SEED_SIMULATORS", "0")
        monkeypatch.setenv("HCMS_SCHEDULER", "0")
        monkeypatch.setenv("HCMS_ALLOW_INSECURE_SSH", "1")
        monkeypatch.setenv(
            "HCMS_SECRET_UNBOUND_LAB",
            json.dumps({"username": "hcms", "private_key": key.read_text(encoding="utf-8")}),
        )
        get_settings.cache_clear()
        clear_secret_cache()
        reset_rate_limits()
        get_lab().reset()
        app = create_app()
        transport = ASGITransport(app=app)
        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=transport, base_url="http://hcms.test") as client:
                yield client
    finally:
        _docker("rm", "-f", CONTAINER, check=False)
        get_settings.cache_clear()
        await dispose_db()


def _conf() -> str:
    return _docker("exec", CONTAINER, "cat", "/etc/unbound/unbound.conf").stdout


def _write_conf(text: str) -> None:
    path = Path("/tmp/hcms-unbound-e2e.conf")
    path.write_text(text, encoding="utf-8")
    _docker("cp", str(path), f"{CONTAINER}:/etc/unbound/unbound.conf")


def _dig() -> str:
    result = _docker(
        "exec", CONTAINER, "dig", "+time=2", "+tries=1", "@127.0.0.1", "probe.lab.example.invalid", "A", "+short",
        check=False,
    )
    return result.stdout.strip()


async def _login(client: AsyncClient) -> None:
    response = await client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD})
    assert response.status_code == 200, response.text


async def _wait(client: AsyncClient, job_id: str) -> dict:
    last = None
    for _ in range(40):
        response = await client.get(f"/api/jobs/{job_id}")
        last = response.json()
        if last["status"] in {"succeeded", "failed", "cancelled"}:
            return last
        await asyncio.sleep(0.5)
    raise AssertionError(last)


@pytest.mark.asyncio
async def test_unbound_backup_restore_and_rollback(lab: AsyncClient):
    client = lab
    await _login(client)
    created = await client.post(
        "/api/devices",
        json={
            "name": "rec-lab",
            "device_type": "unbound",
            "address": "127.0.0.1",
            "port": SSH_PORT,
            "secret_ref": "env:HCMS_SECRET_UNBOUND_LAB",
            "metadata": {
                "simulate": False,
                "probe_name": "probe.lab.example.invalid",
                "dns_port": 53,
                "sudo": True,
            },
        },
    )
    assert created.status_code == 201, created.text
    device_id = created.json()["id"]
    original = _conf()
    assert "192.0.2.10" in original

    started = await client.post(f"/api/devices/{device_id}/backup", json={})
    first = await _wait(client, started.json()["id"])
    assert first["status"] == "succeeded", first
    listed = await client.get(f"/api/devices/{device_id}/backups")
    assert listed.status_code == 200
    assert listed.json()[0]["version"] == 1
    assert listed.json()[0]["content_hash"]

    _write_conf(original.replace("192.0.2.10", "192.0.2.20"))
    assert "192.0.2.20" in _conf()
    plan = await client.post(
        f"/api/devices/{device_id}/restore",
        json={"backup_id": first["result"]["id"], "scope": "config"},
    )
    dry = await _wait(client, plan.json()["id"])
    assert dry["status"] == "succeeded", dry
    assert dry["result"]["executable"] is True
    joined = "\n".join(item["diff"] for item in dry["result"]["diffs"])
    assert "192.0.2.20" in joined
    assert "192.0.2.20" in _conf()

    applied = await client.post(
        f"/api/devices/{device_id}/restore/confirm",
        json={"plan_job_id": dry["id"], "confirm_text": "RESTORE rec-lab"},
    )
    done = await _wait(client, applied.json()["id"])
    assert done["status"] == "succeeded", done
    assert "192.0.2.10" in _conf()
    assert _dig() == "192.0.2.10"

    shifted = original.replace("access-control: 127.0.0.0/8 allow", "access-control: 127.0.0.0/8 refuse")
    _write_conf(shifted)
    bad_backup = await client.post(f"/api/devices/{device_id}/backup", json={})
    bad = await _wait(client, bad_backup.json()["id"])
    assert bad["status"] == "succeeded", bad
    restore_good = await client.post(
        f"/api/devices/{device_id}/restore",
        json={"backup_id": first["result"]["id"], "scope": "config"},
    )
    good_plan = await _wait(client, restore_good.json()["id"])
    good_apply = await client.post(
        f"/api/devices/{device_id}/restore/confirm",
        json={"plan_job_id": good_plan["id"], "confirm_text": "RESTORE rec-lab"},
    )
    assert (await _wait(client, good_apply.json()["id"]))["status"] == "succeeded"
    assert _dig() == "192.0.2.10"

    broken = original.replace("server:", "server:\n    not-a-directive: yes", 1)
    _write_conf(broken)
    broken_job = await _wait(client, (await client.post(f"/api/devices/{device_id}/backup", json={})).json()["id"])
    back = await client.post(
        f"/api/devices/{device_id}/restore",
        json={"backup_id": first["result"]["id"], "scope": "config"},
    )
    back_plan = await _wait(client, back.json()["id"])
    assert (await _wait(client, (await client.post(
        f"/api/devices/{device_id}/restore/confirm",
        json={"plan_job_id": back_plan["id"], "confirm_text": "RESTORE rec-lab"},
    )).json()["id"]))["status"] == "succeeded"
    refused = await client.post(
        f"/api/devices/{device_id}/restore",
        json={"backup_id": broken_job["result"]["id"], "scope": "config"},
    )
    refused_job = await _wait(client, refused.json()["id"])
    assert refused_job["result"]["executable"] is False
    assert "not-a-directive" not in _conf()

    rollback_plan = await client.post(
        f"/api/devices/{device_id}/restore",
        json={"backup_id": bad["result"]["id"], "scope": "config"},
    )
    ready = await _wait(client, rollback_plan.json()["id"])
    assert ready["result"]["executable"] is True, ready
    rollback = await client.post(
        f"/api/devices/{device_id}/restore/confirm",
        json={"plan_job_id": ready["id"], "confirm_text": "RESTORE rec-lab"},
    )
    outcome = await _wait(client, rollback.json()["id"])
    assert outcome["status"] == "failed", outcome
    assert outcome["result"]["rolled_back"] is True
    assert "not-a-directive" not in _conf()
    assert "interface: 0.0.0.0" in _conf()
    assert _dig() == "192.0.2.10"


def test_helper_script_documents_its_commands():
    text = Path("deploy/target/hcms-unbound-apply").read_text(encoding="utf-8")
    assert textwrap.dedent(text).startswith("#!/bin/bash")
    for word in ("fetch", "check", "apply", "rollback", "unbound-checkconf", "unbound-control"):
        assert word in text
