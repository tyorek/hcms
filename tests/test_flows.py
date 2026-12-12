from __future__ import annotations

import asyncio

import pytest

from hcms.drivers.base import DeviceCtx
from hcms.drivers.simlab import get_lab
from tests.conftest import PASSWORD, add_device, login, wait_job


async def _backup(client, device_id: str):
    response = await client.post(f"/api/devices/{device_id}/backup", json={})
    assert response.status_code == 202, response.text
    job = await wait_job(client, response.json()["id"])
    assert job["status"] == "succeeded", job
    return job


@pytest.mark.asyncio
async def test_login_roles_and_backup_permissions(hcms):
    client, _data = hcms
    assert (await client.get("/api/devices")).status_code == 401
    await login(client)
    created = await client.post(
        "/api/users",
        json={"username": "viewer1", "password": "viewer-password-1", "role": "viewer"},
    )
    assert created.status_code == 201, created.text
    created = await client.post(
        "/api/users",
        json={"username": "operator1", "password": "operator-password-1", "role": "operator"},
    )
    assert created.status_code == 201, created.text
    device = await add_device(client, "edge", "mikrotik")

    await login(client, "viewer1", "viewer-password-1")
    denied = await client.post(f"/api/devices/{device['id']}/backup", json={})
    assert denied.status_code == 403

    await login(client, "operator1", "operator-password-1")
    job = await _backup(client, device["id"])
    assert job["result"]["version"] == 1
    sensitive = await client.post(f"/api/devices/{device['id']}/backup", json={"sensitive": True})
    assert sensitive.status_code == 403

    bad = await client.post("/api/auth/login", json={"username": "admin", "password": "not-the-password"})
    assert bad.status_code == 401
    assert "not-the-password" not in bad.text


@pytest.mark.asyncio
async def test_backup_store_diff_and_restore_round_trip(hcms):
    client, data = hcms
    await login(client)
    device = await add_device(client, "edge", "mikrotik")
    first = await _backup(client, device["id"])
    second = await _backup(client, device["id"])
    assert first["result"]["content_hash"] == second["result"]["content_hash"]
    assert second["result"]["version"] == 2
    blobs = [path for path in (data / "store" / "blobs").rglob("*") if path.is_file()]
    assert len(blobs) == 2
    manifests = list((data / "store" / "tree").rglob("manifest.json"))
    assert len(manifests) == 2
    history = data / "store" / "history"
    assert (history / ".git").exists()

    node = get_lab().nodes["edge"]
    node.files["export.rsc"] = node.files["export.rsc"].replace(b"disabled=yes", b"disabled=no", 1)
    changed = await _backup(client, device["id"])
    assert changed["result"]["content_hash"] != first["result"]["content_hash"]
    listed = await client.get(f"/api/devices/{device['id']}/backups")
    assert listed.status_code == 200
    assert listed.json()[0]["version"] == 3
    diff = await client.post(
        "/api/backups/diff",
        json={"left_id": first["result"]["id"], "right_id": changed["result"]["id"]},
    )
    assert diff.status_code == 200, diff.text
    text = "\n".join(item["diff"] for item in diff.json()["diffs"])
    assert "disabled=no" in text or "disabled=yes" in text

    before = bytes(get_lab().nodes["edge"].files["export.rsc"])
    plan = await client.post(
        f"/api/devices/{device['id']}/restore",
        json={"backup_id": first["result"]["id"], "scope": "rsc"},
    )
    assert plan.status_code == 202, plan.text
    plan_job = await wait_job(client, plan.json()["id"])
    assert plan_job["status"] == "succeeded", plan_job
    assert plan_job["result"]["executable"] is True
    assert plan_job["result"]["confirm_phrase"] == "RESTORE edge"
    assert plan_job["result"]["already_applied"] is False, plan_job["result"]["summary"]
    assert "does not delete items" in " ".join(plan_job["result"]["warnings"])
    assert get_lab().nodes["edge"].files["export.rsc"] == before

    await login(client)  # still admin, but create an operator session on a second logical user
    operator = await client.post(
        "/api/users",
        json={"username": "operator1", "password": "operator-password-1", "role": "operator"},
    )
    assert operator.status_code == 201
    await login(client, "operator1", "operator-password-1")
    blocked = await client.post(
        f"/api/devices/{device['id']}/restore/confirm",
        json={"plan_job_id": plan_job["id"], "confirm_text": "RESTORE edge"},
    )
    assert blocked.status_code == 403

    await login(client)
    wrong = await client.post(
        f"/api/devices/{device['id']}/restore/confirm",
        json={"plan_job_id": plan_job["id"], "confirm_text": "restore edge"},
    )
    assert wrong.status_code == 400
    assert get_lab().nodes["edge"].files["export.rsc"] == before

    applied = await client.post(
        f"/api/devices/{device['id']}/restore/confirm",
        json={"plan_job_id": plan_job["id"], "confirm_text": "RESTORE edge"},
    )
    assert applied.status_code == 202, applied.text
    done = await wait_job(client, applied.json()["id"])
    assert done["status"] == "succeeded", done
    assert done["result"].get("changed") is True, done
    text = get_lab().nodes["edge"].files["export.rsc"]
    assert b"set telnet disabled=yes" in text
    replay = await client.post(
        f"/api/devices/{device['id']}/restore/confirm",
        json={"plan_job_id": plan_job["id"], "confirm_text": "RESTORE edge"},
    )
    assert replay.status_code == 409


@pytest.mark.asyncio
async def test_unbound_precheck_and_rollback(hcms):
    client, _data = hcms
    await login(client)
    device = await add_device(client, "rec", "unbound")
    good = await _backup(client, device["id"])
    original = bytes(get_lab().nodes["rec"].files["unbound.conf"])

    broken = original.replace(b"server:", b"server:\n    not-a-directive: yes")
    get_lab().nodes["rec"].files["unbound.conf"] = broken
    bad = await _backup(client, device["id"])

    restore_good = await client.post(
        f"/api/devices/{device['id']}/restore",
        json={"backup_id": good["result"]["id"]},
    )
    plan = await wait_job(client, restore_good.json()["id"])
    confirmed = await client.post(
        f"/api/devices/{device['id']}/restore/confirm",
        json={"plan_job_id": plan["id"], "confirm_text": "RESTORE rec"},
    )
    done = await wait_job(client, confirmed.json()["id"])
    assert done["status"] == "succeeded", done
    assert get_lab().nodes["rec"].files["unbound.conf"] == original

    bad_plan = await client.post(
        f"/api/devices/{device['id']}/restore",
        json={"backup_id": bad["result"]["id"]},
    )
    bad_job = await wait_job(client, bad_plan.json()["id"])
    assert bad_job["result"]["executable"] is False
    assert any(not item["ok"] for item in bad_job["result"]["checks"])
    refused = await client.post(
        f"/api/devices/{device['id']}/restore/confirm",
        json={"plan_job_id": bad_job["id"], "confirm_text": "RESTORE rec"},
    )
    assert refused.status_code == 409
    assert get_lab().nodes["rec"].files["unbound.conf"] == original

    shifted = original.replace(b"interface: 0.0.0.0", b"interface: 192.0.2.50")
    get_lab().nodes["rec"].files["unbound.conf"] = shifted
    shifted_backup = await _backup(client, device["id"])
    back = await client.post(
        f"/api/devices/{device['id']}/restore",
        json={"backup_id": good["result"]["id"]},
    )
    back_plan = await wait_job(client, back.json()["id"])
    back_apply = await client.post(
        f"/api/devices/{device['id']}/restore/confirm",
        json={"plan_job_id": back_plan["id"], "confirm_text": "RESTORE rec"},
    )
    assert (await wait_job(client, back_apply.json()["id"]))["status"] == "succeeded"
    assert get_lab().nodes["rec"].files["unbound.conf"] == original

    risky = await client.post(
        f"/api/devices/{device['id']}/restore",
        json={"backup_id": shifted_backup["result"]["id"]},
    )
    risky_plan = await wait_job(client, risky.json()["id"])
    assert risky_plan["result"]["executable"] is True
    risky_apply = await client.post(
        f"/api/devices/{device['id']}/restore/confirm",
        json={"plan_job_id": risky_plan["id"], "confirm_text": "RESTORE rec"},
    )
    risky_done = await wait_job(client, risky_apply.json()["id"])
    assert risky_done["status"] == "failed", risky_done
    assert risky_done["result"]["rolled_back"] is True
    assert get_lab().nodes["rec"].files["unbound.conf"] == original


@pytest.mark.asyncio
async def test_ad_restore_is_not_one_click(hcms):
    client, _data = hcms
    await login(client)
    device = await add_device(client, "dc01", "ad_dc")
    job = await _backup(client, device["id"])
    before = dict(get_lab().nodes["dc01"].files)
    plan = await client.post(
        f"/api/devices/{device['id']}/restore",
        json={"backup_id": job["result"]["id"], "scope": "system_state"},
    )
    plan_job = await wait_job(client, plan.json()["id"])
    assert plan_job["result"]["executable"] is False
    runbook = plan_job["result"]["runbook"]
    assert "Directory Services Restore Mode" in runbook
    assert "not executed by HCMS" in runbook
    assert "ntdsutil" in runbook
    assert "authoritative" in runbook.lower()
    confirm = await client.post(
        f"/api/devices/{device['id']}/restore/confirm",
        json={"plan_job_id": plan_job["id"], "confirm_text": "RESTORE dc01"},
    )
    assert confirm.status_code == 409
    assert get_lab().nodes["dc01"].files == before

    gpo_plan = await client.post(
        f"/api/devices/{device['id']}/restore",
        json={"backup_id": job["result"]["id"], "scope": "gpo"},
    )
    gpo_job = await wait_job(client, gpo_plan.json()["id"])
    assert "does not run ntdsutil" in " ".join(gpo_job["result"]["warnings"]).lower()
    inf = "gpo/{11111111-2222-3333-4444-555555555555}/DomainSysvol/GPO/Machine/microsoft/windows nt/SecEdit/GptTmpl.inf"
    get_lab().nodes["dc01"].files[inf] = b"[System Access]\r\nMinimumPasswordLength = 0\r\n"
    changed = await _backup(client, device["id"])
    restore = await client.post(
        f"/api/devices/{device['id']}/restore",
        json={"backup_id": job["result"]["id"], "scope": "gpo"},
    )
    ready = await wait_job(client, restore.json()["id"])
    applied = await client.post(
        f"/api/devices/{device['id']}/restore/confirm",
        json={"plan_job_id": ready["id"], "confirm_text": "RESTORE dc01"},
    )
    done = await wait_job(client, applied.json()["id"])
    assert done["status"] == "succeeded", done
    restored = get_lab().nodes["dc01"].files[inf]
    assert b"MinimumPasswordLength = 14" in restored
    assert changed["result"]["version"] == 2


@pytest.mark.asyncio
async def test_compliance_baseline_and_serial_upgrade(hcms):
    client, _data = hcms
    await login(client)
    device = await add_device(client, "edge", "mikrotik")
    first = await _backup(client, device["id"])
    approved = await client.post(f"/api/backups/{first['result']['id']}/baseline")
    assert approved.status_code == 200, approved.text
    listed_before = (await client.get(f"/api/devices/{device['id']}/backups")).json()
    scan = await client.post(f"/api/devices/{device['id']}/compliance")
    report = await wait_job(client, scan.json()["id"])
    assert report["result"]["status"] == "compliant", report["result"]
    assert report["result"].get("stored") is False
    listed_after = (await client.get(f"/api/devices/{device['id']}/backups")).json()
    assert [row["id"] for row in listed_after] == [row["id"] for row in listed_before]
    assert [row["version"] for row in listed_after] == [row["version"] for row in listed_before]

    node = get_lab().nodes["edge"]
    node.files["export.rsc"] = node.files["export.rsc"].replace(b"set telnet disabled=yes", b"set telnet disabled=no")
    drifted = await client.post(f"/api/devices/{device['id']}/compliance")
    drifted_job = await wait_job(client, drifted.json()["id"])
    assert drifted_job["result"]["status"] == "drift"
    assert any(item["check_id"] == "mikrotik.service_telnet" and not item["passed"] for item in drifted_job["result"]["findings"])

    names = []
    for name in ("a", "b", "c"):
        created = await add_device(client, name, "unbound")
        names.append(created)
        lab = get_lab().ensure(
            DeviceCtx(created["id"], name, "unbound", created["address"], created["port"], {"simulate": True}, "sim:local")
        )
        lab.facts["version"] = "1.0.0"
        lab.facts["latest"] = "1.1.0"
        lab.facts["updates_pending"] = 4
    plan = await client.post("/api/upgrades", json={"device_ids": [item["id"] for item in names]})
    plan_job = await wait_job(client, plan.json()["id"])
    assert plan_job["result"]["confirm_phrase"] == "UPGRADE 3 DEVICES"
    assert plan_job["result"]["executable"] is True
    # b turns unhealthy after the dry-run, so the rollout itself has to stop there.
    await client.patch(f"/api/devices/{names[1]['id']}", json={"metadata": {"simulate": True, "inject": "health_fail"}})
    blocked = await client.post("/api/upgrades", json={"device_ids": [item["id"] for item in names]})
    blocked_job = await wait_job(client, blocked.json()["id"])
    assert blocked_job["result"]["executable"] is False
    assert [item["device"] for item in blocked_job["result"]["failures"]] == ["b"]
    operator = await client.post(
        "/api/users",
        json={"username": "operator1", "password": "operator-password-1", "role": "operator"},
    )
    assert operator.status_code == 201
    await login(client, "operator1", "operator-password-1")
    denied = await client.post(
        "/api/upgrades/confirm",
        json={"plan_job_id": plan_job["id"], "confirm_text": "UPGRADE 3 DEVICES"},
    )
    assert denied.status_code == 403
    await login(client)
    confirmed = await client.post(
        "/api/upgrades/confirm",
        json={"plan_job_id": plan_job["id"], "confirm_text": "UPGRADE 3 DEVICES"},
    )
    done = await wait_job(client, confirmed.json()["id"])
    assert done["status"] == "failed", done
    assert done["result"]["stopped"] == "b"
    assert get_lab().nodes["a"].facts["version"] == "1.1.0"
    assert get_lab().nodes["a"].facts["updates_pending"] == 0
    assert get_lab().nodes["b"].facts["version"] == "1.0.0"
    assert get_lab().nodes["c"].facts["version"] == "1.0.0"
    audit = await client.get("/api/audit")
    actions = {item["action"] for item in audit.json()}
    assert "upgrade.confirmed" in actions
    assert "upgrade.stopped" in actions


@pytest.mark.asyncio
async def test_device_validation_schedule_and_job_progress(hcms):
    client, _data = hcms
    await login(client)
    rejected = await client.post(
        "/api/devices",
        json={
            "name": "edge",
            "device_type": "mikrotik",
            "address": "edge.example.invalid",
            "secret_ref": "password=hunter2",
            "metadata": {},
        },
    )
    assert rejected.status_code == 400
    secretish = await client.post(
        "/api/devices",
        json={
            "name": "edge",
            "device_type": "mikrotik",
            "address": "edge.example.invalid",
            "secret_ref": "env:HCMS_SECRET_EDGE",
            "metadata": {"password": "nope"},
        },
    )
    assert secretish.status_code == 400
    bad_cron = await client.post(
        "/api/devices",
        json={
            "name": "edge2",
            "device_type": "unbound",
            "address": "edge2.example.invalid",
            "secret_ref": "sim:local",
            "schedule_cron": "not a cron",
        },
    )
    assert bad_cron.status_code == 400

    created = await add_device(client, "slow", "unbound", metadata={"simulate": True, "delay_ms": 600})
    response = await client.post(f"/api/devices/{created['id']}/backup", json={})
    job_id = response.json()["id"]
    saw_running = False
    terminal = None
    for _ in range(40):
        current = (await client.get(f"/api/jobs/{job_id}")).json()
        if current["status"] == "running":
            saw_running = True
        if current["status"] in {"succeeded", "failed", "cancelled"}:
            terminal = current
            break
        await asyncio.sleep(0.05)
    assert saw_running
    assert terminal and terminal["status"] == "succeeded"
    async with client.stream("GET", f"/api/jobs/{job_id}/events") as stream:
        assert stream.headers["content-type"].startswith("text/event-stream")
        body = ""
        async for line in stream.aiter_lines():
            body += line
            if line.startswith("data:"):
                break
    assert "succeeded" in body
    logs = await client.get(f"/api/jobs/{job_id}/logs")
    assert logs.status_code == 200
    assert logs.json()


@pytest.mark.asyncio
async def test_backup_zip_download_and_auto_baseline(hcms):
    import io
    import zipfile

    client, _data = hcms
    await login(client)
    await client.post("/api/users", json={"username": "op2", "password": "operator-password-2", "role": "operator"})
    await client.post("/api/users", json={"username": "view2", "password": "viewer-password-2", "role": "viewer"})
    device = await add_device(client, "edge", "mikrotik")
    first = await _backup(client, device["id"])

    await login(client, "view2", "viewer-password-2")
    response = await client.get(f"/api/backups/{first['result']['id']}/download")
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/zip"
    assert "edge-v1-" in response.headers["content-disposition"]
    names = zipfile.ZipFile(io.BytesIO(response.content)).namelist()
    assert names and all(not name.startswith("/") for name in names)
    assert (await client.get("/api/backups/nope/download")).status_code == 404

    await login(client, "op2", "operator-password-2")
    denied = await client.post(f"/api/devices/{device['id']}/backup", json={"auto_baseline": True})
    assert denied.status_code == 403

    await login(client)
    meta = {**device.get("metadata", {}), "auto_baseline": True}
    patched = await client.patch(f"/api/devices/{device['id']}", json={"metadata": meta})
    assert patched.status_code == 200, patched.text

    await login(client, "op2", "operator-password-2")
    response = await client.post(f"/api/devices/{device['id']}/backup", json={"auto_baseline": True})
    assert response.status_code == 202, response.text
    job = await wait_job(client, response.json()["id"])
    assert job["status"] == "succeeded", job
    assert job["result"]["baseline"] is True
    listed = (await client.get(f"/api/devices/{device['id']}/backups")).json()
    approved = [row for row in listed if row["approved"]]
    assert [row["id"] for row in approved] == [job["result"]["id"]]
    assert approved[0]["metadata"]["auto_baseline"] is True
    rows = (await client.get("/api/devices")).json()
    rows = rows.get("devices", rows) if isinstance(rows, dict) else rows
    assert next(row for row in rows if row["id"] == device["id"])["baseline_backup_id"] == job["result"]["id"]
