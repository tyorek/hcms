"""Agent tokens, baseline triage, and triage-gated approval (docs/adr/0029)."""

from __future__ import annotations

import json

from hcms.drivers.simlab import get_lab
from hcms.triage import summary, triage_diff
from tests.conftest import add_device, login, wait_job


async def _backup(client, device_id: str) -> dict:
    queued = await client.post(f"/api/devices/{device_id}/backup", json={})
    assert queued.status_code == 202, queued.text
    done = await wait_job(client, queued.json()["id"])
    assert done["status"] == "succeeded", done
    return done["result"]


async def _token(client, name: str = "grok", scopes: list[str] | None = None) -> str:
    body = {"name": name}
    if scopes is not None:
        body["scopes"] = scopes
    response = await client.post("/api/agent-tokens", json=body)
    assert response.status_code == 201, response.text
    token = response.json()["token"]
    assert token.startswith("hcmsa_")
    return token


async def _audit(client) -> list[dict]:
    response = await client.get("/api/audit")
    assert response.status_code == 200, response.text
    body = response.json()
    return body["items"] if isinstance(body, dict) else body


async def _setup(client):
    await login(client)
    device = await add_device(client, "web", "linux")
    first = await _backup(client, device["id"])
    approved = await client.post(f"/api/backups/{first['id']}/baseline")
    assert approved.status_code == 200, approved.text
    return device, first


def _agent(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


# ---------- pure triage ----------

def test_triage_categories_volatile_config_security_unclassified():
    base = {
        "etc/hosts": b"127.0.0.1 localhost\n",
        "etc/ssh/sshd_config": b"PermitRootLogin no\n",
        "etc/app.conf": b"# generated 2026-12-01 10:00:00\nworkers=2\n",
        "metadata/collected-at.txt": b"2026-12-01\n",
        "blob.bin": b"\x00\x01\x02",
    }
    noise = dict(base, **{"metadata/collected-at.txt": b"2026-12-02\n",
                          "etc/app.conf": b"# generated 2026-12-02 11:00:00\nworkers=2\n"})
    report = triage_diff("linux", base, noise)
    assert report["verdict"] == "agent_approvable"
    assert {f["category"] for f in report["files"]} == {"volatile"}

    config = dict(base, **{"etc/app.conf": b"# generated 2026-12-01 10:00:00\nworkers=4\n"})
    report = triage_diff("linux", base, config)
    assert report["verdict"] == "agent_approvable"
    assert report["counts"]["config"] == 1

    security = dict(base, **{"etc/ssh/sshd_config": b"PermitRootLogin yes\n"})
    report = triage_diff("linux", base, security)
    assert report["verdict"] == "needs_admin"
    assert report["files"][0]["category"] == "security"

    user = dict(base, **{"etc/app.conf": b"# generated 2026-12-01 10:00:00\nworkers=2\nadmin_password=x\n"})
    assert triage_diff("linux", base, user)["verdict"] == "needs_admin"

    binary = dict(base, **{"blob.bin": b"\x00\x09\x09"})
    report = triage_diff("linux", base, binary)
    assert report["verdict"] == "needs_admin"
    assert report["files"][0]["category"] == "unclassified"


def test_triage_mikrotik_firewall_is_security_and_first_baseline_needs_admin():
    base = {"export.rsc": b"/ip firewall filter\nadd action=accept chain=input\n/ip dns\nset servers=192.0.2.1\n"}
    fw = {"export.rsc": base["export.rsc"] + b"/ip firewall filter\nadd action=accept chain=input src-address=0.0.0.0/0\n"}
    assert triage_diff("mikrotik", base, fw)["verdict"] == "needs_admin"
    dns = {"export.rsc": base["export.rsc"].replace(b"192.0.2.1", b"192.0.2.9")}
    assert triage_diff("mikrotik", base, dns)["verdict"] == "agent_approvable"
    first = triage_diff("mikrotik", None, base)
    assert first["verdict"] == "needs_admin" and "first baseline" in first["reason"]


def test_triage_secret_content_never_shown_and_summary_has_no_lines():
    base = {"etc/app.conf": b"password=old-value-1234\n"}
    new = {"etc/app.conf": b"password=new-value-5678\n"}
    report = triage_diff("linux", base, new, secret_paths={"etc/app.conf"})
    text = json.dumps(report)
    assert "new-value-5678" not in text and "old-value-1234" not in text
    assert report["verdict"] == "needs_admin"
    assert "examples" not in json.dumps(summary(report))


# ---------- API ----------

async def test_agent_token_cannot_use_other_endpoints(hcms):
    client, _ = hcms
    device, _first = await _setup(client)
    token = await _token(client)
    client.cookies.clear()
    h = _agent(token)
    assert (await client.get("/api/auth/me", headers=h)).json()["role"] == "agent"
    for method, path in [
        ("get", "/api/devices"),
        ("get", "/api/audit"),
        ("get", "/api/users"),
        ("get", f"/api/devices/{device['id']}/backups"),
        ("post", f"/api/devices/{device['id']}/backup"),
        ("post", f"/api/devices/{device['id']}/compliance"),
        ("get", "/api/agent-tokens"),
        ("post", "/api/upgrades"),
    ]:
        kwargs = {"json": {}} if method == "post" else {}
        response = await getattr(client, method)(path, headers=h, **kwargs)
        assert response.status_code in {403, 422}, (path, response.status_code)
        assert response.status_code == 403 or method == "post", path
    latest = (await client.get("/api/baselines/pending", headers=h)).json()
    assert latest == []  # nothing newer than the baseline yet
    bad = await client.get("/api/baselines/pending", headers=_agent(token[:-3] + "xyz"))
    assert bad.status_code == 401


async def test_agent_approves_benign_diff_with_audit(hcms):
    client, _ = hcms
    device, first = await _setup(client)
    token = await _token(client)
    node = get_lab().nodes["web"]
    node.files["host.txt"] = node.files["host.txt"] + b"# tuning note\nworkers=4\n"
    second = await _backup(client, device["id"])
    client.cookies.clear()
    h = _agent(token)
    pending = (await client.get("/api/baselines/pending", headers=h)).json()
    assert [p["candidate_backup_id"] for p in pending] == [second["id"]]
    triage = (await client.get(f"/api/backups/{second['id']}/triage", headers=h)).json()
    assert triage["verdict"] == "agent_approvable", triage
    short = await client.post(f"/api/backups/{second['id']}/baseline/triage-approve", headers=h, json={"reason": "ok"})
    assert short.status_code == 422
    done = await client.post(f"/api/backups/{second['id']}/baseline/triage-approve", headers=h,
                             json={"reason": "worker count change from tuning ticket", "expected_triage_hash": triage["triage_hash"]})
    assert done.status_code == 200, done.text
    assert done.json()["approved"] is True
    await login(client)
    events = [e for e in await _audit(client) if e["action"] == "baseline.triage_approved"]
    assert events and events[0]["actor"] == "agent:grok"
    detail = events[0]["detail"] if isinstance(events[0].get("detail"), dict) else json.loads(events[0].get("detail_json") or "{}")
    assert detail["reason"].startswith("worker count") and detail["triage"]["verdict"] == "agent_approvable"
    assert detail["from_version"] == first["version"]
    device_row = next(d for d in (await client.get("/api/devices")).json() if d["id"] == device["id"])
    assert device_row["baseline_backup_id"] == second["id"]


async def test_agent_refused_on_security_change_and_override_needs_scope(hcms):
    client, _ = hcms
    device, first = await _setup(client)
    plain = await _token(client, "dani")
    strong = await _token(client, "tim", ["baseline:triage", "baseline:approve", "baseline:override"])
    node = get_lab().nodes["web"]
    node.files["sshd.txt"] = b"permitrootlogin yes\npasswordauthentication no\n"
    second = await _backup(client, device["id"])
    client.cookies.clear()
    refused = await client.post(f"/api/backups/{second['id']}/baseline/triage-approve", headers=_agent(plain),
                                json={"reason": "looks fine to me honestly", "override": True})
    assert refused.status_code == 409
    assert "baseline:override" in json.dumps(refused.json())
    plain_try = await client.post(f"/api/backups/{second['id']}/baseline/triage-approve", headers=_agent(plain),
                                  json={"reason": "looks fine to me honestly"})
    assert plain_try.status_code == 409
    over = await client.post(f"/api/backups/{second['id']}/baseline/triage-approve", headers=_agent(strong),
                             json={"reason": "the admin approved root login change in chat", "override": True})
    assert over.status_code == 200, over.text
    assert over.json()["override"] is True
    await login(client)
    actions = [e["action"] for e in await _audit(client)]
    assert actions.count("baseline.triage_refused") == 2
    assert "baseline.override_approved" in actions
    del first


async def test_first_baseline_and_sensitive_need_admin_and_revoke_works(hcms):
    client, _ = hcms
    await login(client)
    device = await add_device(client, "web", "linux")
    first = await _backup(client, device["id"])
    token = await _token(client)
    client.cookies.clear()
    r = await client.post(f"/api/backups/{first['id']}/baseline/triage-approve", headers=_agent(token),
                          json={"reason": "first ever backup of web"})
    assert r.status_code == 409
    admin_only = await client.post(f"/api/backups/{first['id']}/baseline", headers=_agent(token))
    assert admin_only.status_code == 403
    await login(client)
    tokens = (await client.get("/api/agent-tokens")).json()
    assert tokens[0]["name"] == "grok" and "token" not in tokens[0] and tokens[0]["last_used_at"]
    assert (await client.delete(f"/api/agent-tokens/{tokens[0]['id']}")).status_code == 200
    client.cookies.clear()
    assert (await client.get("/api/baselines/pending", headers=_agent(token))).status_code == 401
    await login(client)
    events = await _audit(client)
    assert not any("hcmsa_" in json.dumps(e) and token.split("_")[-1] in json.dumps(e) for e in events)
    # admin approval path is unchanged
    assert (await client.post(f"/api/backups/{first['id']}/baseline")).status_code == 200


async def test_triage_scope_only_token_cannot_approve_and_bad_scope_rejected(hcms):
    client, _ = hcms
    device, _first = await _setup(client)
    bad = await client.post("/api/agent-tokens", json={"name": "x1", "scopes": ["devices:write"]})
    assert bad.status_code == 400
    token = await _token(client, "reader", ["baseline:triage"])
    node = get_lab().nodes["web"]
    node.files["host.txt"] = node.files["host.txt"] + b"workers=4\n"
    second = await _backup(client, device["id"])
    client.cookies.clear()
    r = await client.post(f"/api/backups/{second['id']}/baseline/triage-approve", headers=_agent(token),
                          json={"reason": "benign tuning change only"})
    assert r.status_code == 403


def test_cli_agent_token_roundtrip(tmp_path, monkeypatch, capsys):
    from hcms import cli
    from hcms.config import get_settings

    data = tmp_path / "data"
    data.mkdir()
    env = tmp_path / "hcms.env"
    env.write_text(f"HCMS_DATA_DIR={data}\nHCMS_SECRET_KEY=test-secret-key-not-for-production\n")
    monkeypatch.delenv("HCMS_DATA_DIR", raising=False)
    import pytest
    with pytest.raises(SystemExit):  # never creates a fresh DB by accident
        cli.main(["--env-file", str(env), "agent-token", "list"])
    import asyncio
    from hcms.db import dispose_db, init_db
    monkeypatch.setenv("HCMS_DATA_DIR", str(data))
    get_settings.cache_clear()
    asyncio.run(init_db(get_settings().database_url))
    asyncio.run(dispose_db())
    monkeypatch.delenv("HCMS_DATA_DIR", raising=False)
    cli.main(["--env-file", str(env), "agent-token", "create", "grok"])
    out = capsys.readouterr()
    token = out.out.strip()
    assert token.startswith("hcmsa_") and token not in out.err
    cli.main(["--env-file", str(env), "agent-token", "list"])
    listed = capsys.readouterr().out
    assert '"name": "grok"' in listed and token not in listed
    cli.main(["--env-file", str(env), "agent-token", "revoke", "grok"])
    assert "revoked grok" in capsys.readouterr().out
    get_settings.cache_clear()
