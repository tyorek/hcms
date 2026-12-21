"""The /isaac button (docs/adr/0033): HCMS asks the agent box over a forced-command ssh key and shows what comes back. Offline: the ssh call is faked."""

from __future__ import annotations

import asyncio
import json
import subprocess
import threading
from types import SimpleNamespace

import pytest

from hcms import isaac_button
from hcms.config import get_settings
from tests.conftest import add_device, login, wait_job

SET = SimpleNamespace(isaac_ssh_host="192.0.2.107", isaac_ssh_user="agent", isaac_ssh_key="/k/id", isaac_known_hosts="/k/kh")
REPORT = {
    "verdict": "Can't tell", "device": "web", "backup_id": "b1", "time": "t", "evidence": ["integrity OK"], "reasons": [], "by": "admin",
    "integrity": {"ok": True, "hash_ok": True, "archive_readable": True, "files_expected": 2, "files_found": 2, "secret": "drop-me"},
    "triage": {"verdict": "needs_admin", "hash": "h1", "security": [{"path": "etc/shadow", "category": "security", "change": "changed"}], "security_total": 1},
    "approval": {"status": "approved", "approved": True, "text": "Approved web baseline v2", "by": "admin", "triage_hash": "h1", "override": True},
    "version_verdict": "Version verdict: NOT GOOD.", "narrative": "Noticed etc/shadow changed with no change window recorded.", "summary": ["Security change: etc/shadow", "Why it was made: no reason is recorded", "Approved"], "token": "must-not-pass",
}


class Proc:
    def __init__(self, out="", rc=0, err=""):
        self.stdout, self.returncode, self.stderr = out, rc, err


def test_ssh_argv_sends_three_validated_words_and_pins_the_host():
    argv = isaac_button.ssh_argv(SET, "dc01", "b-1:x", "Ops Admin")
    assert argv[-1] == "button dc01 b-1:x Ops_Admin" and argv[-2] == "agent@192.0.2.107"
    assert "StrictHostKeyChecking=yes" in argv and "BatchMode=yes" in argv and "UserKnownHostsFile=/k/kh" in argv
    for device, backup in (("a b", "b1"), ("a;id", "b1"), ("..", "b1"), ("dc01", "b1;id"), ("dc01", "$(id)"), ("dc01", ""), ("", "b1")):
        with pytest.raises(ValueError):
            isaac_button.ssh_argv(SET, device, backup, "ops")
    assert isaac_button.clean_who("a$(b)\n") == "a__b__" and isaac_button.clean_who("") == "unknown"


def test_scan_keeps_only_known_fields_and_reports_every_failure():
    report, err = isaac_button.scan(SET, "web", "b1", "admin", lambda *a, **k: Proc("noise\n" + json.dumps(REPORT)))
    assert err == "" and report["approval"]["approved"] is True and "token" not in report and "secret" not in report["integrity"]
    assert report["triage"]["security"][0]["path"] == "etc/shadow" and "etc/shadow" in report["narrative"] and report["version_verdict"].startswith("Version verdict:")
    for runner, expect in (
        (lambda *a, **k: Proc("", 255, "Permission denied (publickey)"), "ssh exit 255"),
        (lambda *a, **k: Proc("not json", 0), "no report"),
        (lambda *a, **k: Proc(json.dumps({"error": "rejected: the only request is: button"}), 3), "rejected"),
        (lambda *a, **k: Proc(json.dumps({"verdict": "Ours"}), 0), "no report"),
    ):
        report, err = isaac_button.scan(SET, "web", "b1", "admin", runner)
        assert report is None and expect in err, err

    def slow(*a, **k):
        raise subprocess.TimeoutExpired("ssh", 1)

    assert "did not answer" in isaac_button.scan(SET, "web", "b1", "admin", slow)[1]
    assert "could not start" in isaac_button.scan(SET, "bad dev", "b1", "admin", slow)[1]


@pytest.fixture
def wired(monkeypatch):
    monkeypatch.setenv("HCMS_ISAAC_SSH_HOST", "192.0.2.107")
    monkeypatch.setenv("HCMS_ISAAC_SSH_KEY", "/k/id")
    monkeypatch.setenv("HCMS_ISAAC_KNOWN_HOSTS", "/k/kh")
    get_settings.cache_clear()
    isaac_button.RUNS.clear()
    isaac_button.LATEST.clear()


async def _backup(client, device_id):
    queued = await client.post(f"/api/devices/{device_id}/backup", json={})
    done = await wait_job(client, queued.json()["id"])
    assert done["status"] == "succeeded", done
    return done["result"]


async def _poll(client, device_id):
    for _ in range(100):
        run = (await client.get(f"/api/devices/{device_id}/isaac")).json()
        if run["status"] != "running":
            return run
        await asyncio.sleep(0.05)
    raise AssertionError("run did not finish")


async def test_button_needs_wiring_admin_and_a_backup(hcms, monkeypatch):
    client, _ = hcms
    await login(client)
    device = await add_device(client, "web", "linux")
    assert (await client.get("/api/ui-config")).json() == {"isaac_button": False, "ana_button": False}
    assert (await client.post(f"/api/devices/{device['id']}/isaac")).status_code == 503
    monkeypatch.setenv("HCMS_ISAAC_SSH_HOST", "192.0.2.107")
    monkeypatch.setenv("HCMS_ISAAC_SSH_KEY", "/k/id")
    monkeypatch.setenv("HCMS_ISAAC_KNOWN_HOSTS", "/k/kh")
    get_settings.cache_clear()
    assert (await client.get("/api/ui-config")).json() == {"isaac_button": True, "ana_button": True}
    assert (await client.post(f"/api/devices/{device['id']}/isaac")).status_code == 409      # no backup yet
    assert (await client.post("/api/devices/nope/isaac")).status_code == 404
    for name, role in (("op1", "operator"), ("view1", "viewer")):
        made = await client.post("/api/users", json={"username": name, "password": f"{name}-password-1", "role": role})
        assert made.status_code == 201, made.text
    for name in ("op1", "view1"):
        await login(client, name, f"{name}-password-1")
        assert (await client.post(f"/api/devices/{device['id']}/isaac")).status_code == 403
        assert (await client.get(f"/api/devices/{device['id']}/isaac")).status_code == 403


async def test_button_runs_in_the_background_shows_the_report_and_audits_it(hcms, wired, monkeypatch):
    client, _ = hcms
    await login(client)
    device = await add_device(client, "web", "linux")
    backup = await _backup(client, device["id"])
    release, calls = threading.Event(), []

    def fake(settings, name, backup_id, who, runner=None):
        calls.append((name, backup_id, who))
        release.wait(5)
        return dict(REPORT, device=name), ""

    monkeypatch.setattr(isaac_button, "scan", fake)
    assert (await client.get(f"/api/devices/{device['id']}/isaac")).json() == {"status": "none"}
    first = await client.post(f"/api/devices/{device['id']}/isaac")
    assert first.status_code == 202 and first.json()["status"] == "running" and first.json()["backup_id"] == backup["id"]
    again = await client.post(f"/api/devices/{device['id']}/isaac")
    assert again.json()["id"] == first.json()["id"]                                          # one run at a time per device
    release.set()
    done = await _poll(client, device["id"])
    assert done["status"] == "done" and done["report"]["approval"]["approved"] is True and calls == [("web", backup["id"], "admin")]
    audit = [a for a in (await client.get("/api/audit")).json() if a["action"] == "isaac.button"]
    assert len(audit) == 1 and audit[0]["actor"] == "admin" and audit[0]["target_id"] == backup["id"]
    assert audit[0]["detail"]["approved"] is True and audit[0]["detail"]["security"] == ["etc/shadow"] and audit[0]["detail"]["explained"] is False


async def test_button_scans_the_chosen_backup_not_just_the_newest(hcms, wired, monkeypatch):
    client, _ = hcms
    await login(client)
    device = await add_device(client, "web", "linux")
    older = await _backup(client, device["id"])
    newest = await _backup(client, device["id"])
    calls = []

    def fake(settings, name, backup_id, who, runner=None):
        calls.append(backup_id)
        return dict(REPORT, device=name), ""

    monkeypatch.setattr(isaac_button, "scan", fake)
    assert (await client.post(f"/api/devices/{device['id']}/isaac?backup_id=nope")).status_code == 404
    first = await client.post(f"/api/devices/{device['id']}/isaac?backup_id={older['id']}")
    assert first.status_code == 202 and first.json()["backup_id"] == older["id"] and first.json()["version"] == older["version"]
    await _poll(client, device["id"])
    second = await client.post(f"/api/devices/{device['id']}/isaac")                       # no choice: the newest
    assert second.json()["backup_id"] == newest["id"]
    await _poll(client, device["id"])
    assert calls == [older["id"], newest["id"]]


async def test_a_failed_run_is_shown_as_an_error(hcms, wired, monkeypatch):
    client, _ = hcms
    await login(client)
    device = await add_device(client, "web", "linux")
    await _backup(client, device["id"])
    monkeypatch.setattr(isaac_button, "scan", lambda *a, **k: (None, "the agent box gave no report (ssh exit 255): Permission denied"))
    assert (await client.post(f"/api/devices/{device['id']}/isaac")).status_code == 202
    done = await _poll(client, device["id"])
    assert done["status"] == "error" and "Permission denied" in done["error"] and done["report"] is None


async def test_backup_history_walks_versions_down_to_the_baseline(hcms):
    """docs/adr/0037: per-version verdicts for the /isaac button, newest first, ending at the approved baseline."""
    client, _ = hcms
    await login(client)
    device = await add_device(client, "web", "linux")
    v1 = await _backup(client, device["id"])
    v2 = await _backup(client, device["id"])
    v3 = await _backup(client, device["id"])
    assert (await client.post(f"/api/backups/{v1['id']}/baseline")).status_code == 200
    got = await client.get(f"/api/devices/{device['id']}/backup-history?start={v3['id']}")
    assert got.status_code == 200, got.text
    body = got.json()
    assert [v["backup_id"] for v in body["versions"]] == [v3["id"], v2["id"], v1["id"]]       # newest first, baseline last
    assert [v["version"] for v in body["versions"]] == [v3["version"], v2["version"], v1["version"]]
    assert body["baseline_backup_id"] == v1["id"] and body["truncated"] is False
    assert [v["baseline"] for v in body["versions"]] == [False, False, True]
    for v in body["versions"]:
        assert set(v) >= {"backup_id", "version", "created_at", "baseline", "intact", "integrity_notes", "triage_verdict", "security_total", "good"}
        assert v["good"] == (v["intact"] and v["security_total"] == 0)
    assert body["versions"][-1]["triage_verdict"] == "agent_approvable" and body["versions"][-1]["security_total"] == 0

    # start filter: a start in the middle skips the newer versions
    mid = (await client.get(f"/api/devices/{device['id']}/backup-history?start={v2['id']}")).json()
    assert [v["backup_id"] for v in mid["versions"]] == [v2["id"], v1["id"]] and mid["start_backup_id"] == v2["id"]
    # limit cuts the walk short and says so
    short = (await client.get(f"/api/devices/{device['id']}/backup-history?start={v3['id']}&limit=2")).json()
    assert [v["backup_id"] for v in short["versions"]] == [v3["id"], v2["id"]] and short["truncated"] is True

    # unknown start, another device's backup, and a missing start all fail cleanly
    assert (await client.get(f"/api/devices/{device['id']}/backup-history?start=nope")).status_code == 404
    other = await add_device(client, "web2", "linux")
    foreign = await _backup(client, other["id"])
    assert (await client.get(f"/api/devices/{device['id']}/backup-history?start={foreign['id']}")).status_code == 404
    assert (await client.get(f"/api/devices/{device['id']}/backup-history")).status_code == 422
    assert (await client.get(f"/api/devices/nope/backup-history?start={v1['id']}")).status_code == 404


async def test_backup_history_marks_a_version_with_a_security_change_not_good(hcms):
    client, data = hcms
    await login(client)
    device = await add_device(client, "web", "linux")
    v1 = await _backup(client, device["id"])
    assert (await client.post(f"/api/backups/{v1['id']}/baseline")).status_code == 200
    # no baseline difference: the baseline itself is good
    body = (await client.get(f"/api/devices/{device['id']}/backup-history?start={v1['id']}")).json()
    assert [v["good"] for v in body["versions"]] == [True]
    # a device with no baseline yet is never good (the first baseline is an admin decision)
    fresh = await add_device(client, "web3", "linux")
    f1 = await _backup(client, fresh["id"])
    first = (await client.get(f"/api/devices/{fresh['id']}/backup-history?start={f1['id']}")).json()
    assert first["baseline_backup_id"] is None and first["versions"][0]["good"] is False and first["versions"][0]["security_total"] > 0
