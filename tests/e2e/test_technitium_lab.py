"""Technitium DNS Server official image, driven through the HCMS API."""

from __future__ import annotations

import asyncio
import io
import json
import os
import subprocess
import time
import zipfile

import httpx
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
CONTAINER = "hcms-technitium-e2e"
API_PORT = 15380


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["sudo", "docker", *args], check=check, capture_output=True, text=True)


def _admin_password() -> str:
    """Current official image boots as admin/admin and does not print a password.

    Older images printed one. Accept either.
    """
    deadline = time.time() + 90
    while time.time() < deadline:
        logs = _docker("logs", CONTAINER, check=False).stdout + _docker("logs", CONTAINER, check=False).stderr
        for line in logs.splitlines():
            lowered = line.lower()
            if "password" in lowered and ":" in line:
                candidate = line.split(":", 1)[1].strip()
                if candidate and " " not in candidate and len(candidate) >= 8:
                    return candidate
        try:
            response = httpx.get(
                f"http://127.0.0.1:{API_PORT}/api/user/login",
                params={"user": "admin", "pass": "admin", "includeInfo": "true"},
                timeout=5,
            )
            if response.status_code == 200 and response.json().get("status") == "ok":
                return "admin"
        except httpx.HTTPError:
            pass
        time.sleep(2)
    raise RuntimeError("Technitium API did not accept the default admin login")


@pytest.fixture
async def lab(tmp_path, monkeypatch):
    if _docker("image", "inspect", "technitium/dns-server:latest", check=False).returncode != 0:
        pytest.skip("technitium/dns-server image is not available")
    _docker("rm", "-f", CONTAINER, check=False)
    _docker(
        "run", "-d", "--name", CONTAINER,
        "-p", f"127.0.0.1:{API_PORT}:5380",
        "technitium/dns-server:latest",
    )
    try:
        admin_password = _admin_password()
        token = _login(admin_password)
        _prepare_zone(token, "192.0.2.10")
        _wait_for_zone_on_disk(token, "192.0.2.10")
        data = tmp_path / "data"
        data.mkdir()
        monkeypatch.setenv("HCMS_DATA_DIR", str(data))
        monkeypatch.setenv("HCMS_SECRET_KEY", "e2e-secret-key-not-for-production")
        monkeypatch.setenv("HCMS_ADMIN_PASSWORD", PASSWORD)
        monkeypatch.setenv("HCMS_MODE", "simulate")
        monkeypatch.setenv("HCMS_SEED_SIMULATORS", "0")
        monkeypatch.setenv("HCMS_SCHEDULER", "0")
        monkeypatch.setenv("HCMS_SECRET_TECHNITIUM_LAB", json.dumps({"token": token}))
        get_settings.cache_clear()
        clear_secret_cache()
        reset_rate_limits()
        get_lab().reset()
        app = create_app()
        transport = ASGITransport(app=app)
        async with app.router.lifespan_context(app):
            async with AsyncClient(transport=transport, base_url="http://hcms.test") as client:
                yield client, token
    finally:
        _docker("rm", "-f", CONTAINER, check=False)
        get_settings.cache_clear()
        await dispose_db()


def _login(password: str) -> str:
    deadline = time.time() + 60
    last = ""
    while time.time() < deadline:
        try:
            response = httpx.get(
                f"http://127.0.0.1:{API_PORT}/api/user/login",
                params={"user": "admin", "pass": password, "tokenName": "hcms", "includeInfo": "true"},
                timeout=10,
            )
            last = response.text[:200]
            if response.status_code == 200 and response.json().get("status") == "ok":
                return str(response.json()["token"])
        except httpx.HTTPError as exc:
            last = str(exc)
        time.sleep(2)
    raise RuntimeError(f"Technitium login failed: {last}")


def _api(token: str, path: str, **params: str) -> httpx.Response:
    return httpx.get(
        f"http://127.0.0.1:{API_PORT}{path}",
        params={"token": token, **params},
        timeout=30,
    )


def _prepare_zone(token: str, ip: str) -> None:
    _api(token, "/api/zones/create", zone="lab.example.invalid", type="Primary")
    _api(
        token, "/api/zones/records/add",
        domain="probe.lab.example.invalid", zone="lab.example.invalid",
        type="A", ttl="60", ipAddress=ip, overwrite="true",
    )


def _wait_for_zone_on_disk(token: str, ip: str) -> None:
    deadline = time.time() + 90
    while time.time() < deadline:
        response = httpx.get(
            f"http://127.0.0.1:{API_PORT}/api/settings/backup",
            params={"token": token, "zones": "true", "dnsSettings": "true"},
            timeout=60,
        )
        found = ""
        try:
            found = _record_ip(token)
        except RuntimeError:
            found = ""
        wanted = bytes(int(part) for part in ip.split("."))
        has_ip = False
        if response.status_code == 200 and response.content.startswith(b"PK"):
            try:
                with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
                    has_ip = any(wanted in archive.read(info) for info in archive.infolist() if not info.is_dir())
            except zipfile.BadZipFile:
                has_ip = False
        if has_ip and found == ip:
            return
        time.sleep(3)
    raise RuntimeError("Technitium backup did not include the probe record")


def _record_ip(token: str) -> str:
    response = _api(
        token, "/api/zones/records/get",
        domain="probe.lab.example.invalid", zone="lab.example.invalid", listZone="true",
    )
    body = response.json()

    def walk(node):
        if isinstance(node, dict):
            name = str(node.get("name") or node.get("domain") or "")
            rdata = node.get("rData") if isinstance(node.get("rData"), dict) else {}
            ip = node.get("ipAddress") or rdata.get("ipAddress")
            if ip and (not name or "probe" in name):
                return str(ip)
            for value in node.values():
                found = walk(value)
                if found:
                    return found
        elif isinstance(node, list):
            for item in node:
                found = walk(item)
                if found:
                    return found
        return None

    found = walk(body)
    if not found:
        raise RuntimeError(f"probe record missing: {body}")
    return found


async def _wait(client: AsyncClient, job_id: str) -> dict:
    last = None
    for _ in range(60):
        response = await client.get(f"/api/jobs/{job_id}")
        last = response.json()
        if last["status"] in {"succeeded", "failed", "cancelled"}:
            return last
        await asyncio.sleep(0.5)
    raise AssertionError(last)


@pytest.mark.asyncio
async def test_technitium_backup_dry_run_and_restore(lab):
    client, token = lab
    login = await client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD})
    assert login.status_code == 200, login.text
    created = await client.post(
        "/api/devices",
        json={
            "name": "tech-lab",
            "device_type": "technitium",
            "address": "127.0.0.1",
            "port": API_PORT,
            "secret_ref": "env:HCMS_SECRET_TECHNITIUM_LAB",
            "metadata": {
                "simulate": False,
                "scheme": "http",
                "zone": "lab.example.invalid",
                "probe_name": "probe.lab.example.invalid",
            },
        },
    )
    assert created.status_code == 201, created.text
    device_id = created.json()["id"]
    first = await _wait(client, (await client.post(f"/api/devices/{device_id}/backup", json={})).json()["id"])
    assert first["status"] == "succeeded", first
    listed = await client.get(f"/api/devices/{device_id}/backups")
    assert listed.json()[0]["version"] == 1
    assert any(item["path"] == "backup.zip" for item in listed.json()[0]["files"])

    _api(
        token, "/api/zones/records/add",
        domain="probe.lab.example.invalid", zone="lab.example.invalid",
        type="A", ttl="60", ipAddress="192.0.2.20", overwrite="true",
    )
    _wait_for_zone_on_disk(token, "192.0.2.20")
    assert _record_ip(token) == "192.0.2.20"

    plan = await client.post(
        f"/api/devices/{device_id}/restore",
        json={"backup_id": first["result"]["id"], "scope": "settings"},
    )
    dry = await _wait(client, plan.json()["id"])
    assert dry["status"] == "succeeded", dry
    assert dry["result"]["executable"] is True
    assert dry["result"]["diffs"], dry["result"]
    assert _record_ip(token) == "192.0.2.20"

    applied = await client.post(
        f"/api/devices/{device_id}/restore/confirm",
        json={"plan_job_id": dry["id"], "confirm_text": "RESTORE tech-lab"},
    )
    done = await _wait(client, applied.json()["id"])
    assert done["status"] == "succeeded", done
    assert _record_ip(token) == "192.0.2.10"

    _api(
        token, "/api/zones/records/add",
        domain="probe.lab.example.invalid", zone="lab.example.invalid",
        type="A", ttl="60", ipAddress="192.0.2.30", overwrite="true",
    )
    _wait_for_zone_on_disk(token, "192.0.2.30")
    changed = await _wait(client, (await client.post(f"/api/devices/{device_id}/backup", json={})).json()["id"])
    assert changed["status"] == "succeeded", changed
    restore_original = await client.post(
        f"/api/devices/{device_id}/restore",
        json={"backup_id": first["result"]["id"], "scope": "settings"},
    )
    original_plan = await _wait(client, restore_original.json()["id"])
    restored = await _wait(client, (await client.post(
        f"/api/devices/{device_id}/restore/confirm",
        json={"plan_job_id": original_plan["id"], "confirm_text": "RESTORE tech-lab"},
    )).json()["id"])
    assert restored["status"] == "succeeded", restored
    assert _record_ip(token) == "192.0.2.10"
    bring_back = await client.post(
        f"/api/devices/{device_id}/restore",
        json={"backup_id": changed["result"]["id"], "scope": "settings"},
    )
    back_plan = await _wait(client, bring_back.json()["id"])
    rolled = await _wait(client, (await client.post(
        f"/api/devices/{device_id}/restore/confirm",
        json={"plan_job_id": back_plan["id"], "confirm_text": "RESTORE tech-lab"},
    )).json()["id"])
    assert rolled["status"] == "succeeded", rolled
    assert _record_ip(token) == "192.0.2.30"
