"""Trusted-header SSO from NPM + Authelia (docs/adr/0021)."""
from __future__ import annotations

import pytest

from hcms.config import get_settings

SECRET = "s" * 48
H = {"Remote-User": "alice", "X-HCMS-SSO-Secret": SECRET}


@pytest.fixture
async def sso(hcms, monkeypatch):
    monkeypatch.setenv("HCMS_SSO_USERS", "alice:admin,viewer1:viewer")
    monkeypatch.setenv("HCMS_SSO_PROXY_SECRET", SECRET)
    get_settings.cache_clear()
    yield hcms
    get_settings.cache_clear()


async def test_sso_signs_in_and_sets_cookie(sso):
    client, _ = sso
    r = await client.get("/api/auth/me", headers=H)
    assert r.status_code == 200, r.text
    assert r.json()["username"] == "alice" and r.json()["role"] == "admin" and r.json()["auth_source"] == "sso"
    assert "hcms_session" in r.cookies
    r2 = await client.get("/api/auth/me")            # cookie alone now
    assert r2.status_code == 200 and r2.json()["username"] == "alice"


async def test_wrong_or_missing_secret_is_rejected(sso):
    client, _ = sso
    for h in ({"Remote-User": "alice"}, {"Remote-User": "alice", "X-HCMS-SSO-Secret": "x" * 48},
              {"Remote-User": "alice", "X-HCMS-SSO-Secret": SECRET[:-1]}):
        client.cookies.clear()
        assert (await client.get("/api/auth/me", headers=h)).status_code == 401


async def test_unlisted_user_is_rejected(sso):
    client, _ = sso
    r = await client.get("/api/auth/me", headers={"Remote-User": "mallory", "X-HCMS-SSO-Secret": SECRET})
    assert r.status_code == 401


async def test_existing_local_account_is_never_taken_over(sso):
    client, _ = sso
    r = await client.get("/api/auth/me", headers={"Remote-User": "admin", "X-HCMS-SSO-Secret": SECRET})
    assert r.status_code == 401


async def test_sso_account_cannot_password_login(sso):
    client, _ = sso
    await client.get("/api/auth/me", headers=H)
    client.cookies.clear()
    r = await client.post("/api/auth/login", json={"username": "alice", "password": ""})
    assert r.status_code in (401, 422)


async def test_off_without_secret(hcms, monkeypatch):
    client, _ = hcms
    monkeypatch.setenv("HCMS_SSO_USERS", "alice:admin")
    get_settings.cache_clear()
    r = await client.get("/api/auth/me", headers={"Remote-User": "alice", "X-HCMS-SSO-Secret": ""})
    assert r.status_code == 401
    get_settings.cache_clear()
