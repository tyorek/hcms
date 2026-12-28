from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import add_device, login, wait_job


def test_confirm_upgrade_button_is_not_silently_disabled_on_phrase_mismatch():
    page = Path("frontend/src/pages.tsx").read_text(encoding="utf-8")
    css = Path("frontend/src/styles.css").read_text(encoding="utf-8")
    assert "function confirmationMatches" in page
    assert 'disabled={phrase !== expected || busy === "confirm"}' not in page
    assert 'disabled={busy === "confirm"} onClick={() => void confirm()}>Confirm upgrade</button>' in page
    assert "Nothing was sent. Typed text is" in page
    assert "Typed text is {phrase.trim()}" in page
    assert "confirmNote" in page
    assert "confirm_text: expected" in page
    assert ".btn-danger:disabled" in css


@pytest.mark.asyncio
async def test_confirm_multi_device_mikrotik_fabric_upgrade(hcms):
    client, _ = hcms
    await login(client)
    devices = []
    for name in ("ag01", "ag02", "ag03", "rb5009"):
        devices.append(await add_device(client, name, "mikrotik"))
    ids = [item["id"] for item in devices]
    plan = await client.post("/api/upgrades", json={"device_ids": ids})
    assert plan.status_code == 202, plan.text
    plan_job = await wait_job(client, plan.json()["id"])
    assert plan_job["status"] == "succeeded", plan_job
    assert plan_job["result"]["executable"] is True
    assert plan_job["result"]["confirm_phrase"] == "UPGRADE 4 DEVICES"
    assert plan_job["result"]["device_names"] == ["ag01", "ag02", "ag03", "rb5009"]

    wrong = await client.post(
        "/api/upgrades/confirm",
        json={"plan_job_id": plan_job["id"], "confirm_text": "UPGRADE ag01"},
    )
    assert wrong.status_code == 400, wrong.text

    confirmed = await client.post(
        "/api/upgrades/confirm",
        json={"plan_job_id": plan_job["id"], "confirm_text": "UPGRADE 4 DEVICES"},
    )
    assert confirmed.status_code == 202, confirmed.text
    done = await wait_job(client, confirmed.json()["id"], timeout=20)
    assert done["status"] == "succeeded", done
    assert done["kind"] == "upgrade_apply"
    steps = done["result"]["steps"]
    assert [step["device"] for step in steps] == ["ag01", "ag02", "ag03", "rb5009"]
    assert all(step["ok"] for step in steps)


def test_index_html_is_revalidated():
    text = Path("src/hcms/main.py").read_text(encoding="utf-8")
    assert 'Cache-Control": "no-cache"' in text
