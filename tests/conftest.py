from __future__ import annotations

import asyncio

import pytest
from httpx import ASGITransport, AsyncClient

from hcms.config import get_settings
from hcms.db import dispose_db
from hcms.drivers.simlab import get_lab
from hcms.main import create_app
from hcms.secrets import clear_secret_cache
from hcms.security import reset_rate_limits

PASSWORD = "correct-horse-battery"


@pytest.fixture
async def hcms(tmp_path, monkeypatch):
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("HCMS_DATA_DIR", str(data))
    monkeypatch.setenv("HCMS_SECRET_KEY", "test-secret-key-not-for-production")
    monkeypatch.setenv("HCMS_ADMIN_USER", "admin")
    monkeypatch.setenv("HCMS_ADMIN_PASSWORD", PASSWORD)
    monkeypatch.setenv("HCMS_MODE", "simulate")
    monkeypatch.setenv("HCMS_SEED_SIMULATORS", "0")
    monkeypatch.setenv("HCMS_SCHEDULER", "0")
    monkeypatch.setenv("HCMS_COOKIE_SECURE", "0")
    monkeypatch.delenv("HCMS_SECRETS_FILE", raising=False)
    monkeypatch.delenv("HCMS_LDAP_URI", raising=False)
    get_settings.cache_clear()
    clear_secret_cache()
    reset_rate_limits()
    get_lab().reset()
    app = create_app()
    transport = ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=transport, base_url="http://hcms.test") as client:
            yield client, data
    get_settings.cache_clear()
    clear_secret_cache()
    reset_rate_limits()
    get_lab().reset()
    await dispose_db()


async def login(client: AsyncClient, username: str = "admin", password: str = PASSWORD) -> dict:
    response = await client.post("/api/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return response.json()


async def wait_job(client: AsyncClient, job_id: str, timeout: float = 6) -> dict:
    last = None
    for _ in range(int(timeout / 0.05)):
        response = await client.get(f"/api/jobs/{job_id}")
        assert response.status_code == 200, response.text
        last = response.json()
        if last["status"] in {"succeeded", "failed", "cancelled"}:
            return last
        await asyncio.sleep(0.05)
    raise AssertionError(f"job did not finish: {last}")


async def add_device(client: AsyncClient, name: str, device_type: str, **extra) -> dict:
    body = {
        "name": name,
        "device_type": device_type,
        "address": f"{name}.example.invalid",
        "secret_ref": "sim:local",
        "metadata": {"simulate": True},
    }
    body.update(extra)
    response = await client.post("/api/devices", json=body)
    assert response.status_code == 201, response.text
    return response.json()
