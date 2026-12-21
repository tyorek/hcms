"""HCMS auto-triage hook (lab-automation-plan 0040)."""
from __future__ import annotations

import json

import pytest
import subprocess
from types import SimpleNamespace

from sqlalchemy import func, select

from hcms import auto_triage
from hcms.config import get_settings
from hcms.db import session_scope
from hcms.models import Backup, Device, Job


def _settings(tmp_path, **kw):
    base = dict(data_dir=str(tmp_path), isaac_ssh_host="agentbox", isaac_ssh_user="agent", isaac_ssh_key="/k",
                isaac_known_hosts="/kh", auto_triage_enabled=True, auto_triage_cooldown_minutes=360)
    base.update(kw)
    return SimpleNamespace(**base)


class Proc:
    def __init__(self, out, code=0, err=""):
        self.stdout, self.returncode, self.stderr = out, code, err


def test_ssh_argv_uses_only_the_non_approving_auto_verbs(tmp_path):
    s = _settings(tmp_path)
    ana = auto_triage.ssh_argv(s, "ana", "pibox", "24", "job-1")
    isaac = auto_triage.ssh_argv(s, "isaac", "bauth", "b-1", "flagged-bauth-b-1")
    assert ana[-1] == "auto-ana pibox 24 job-1" and isaac[-1] == "auto-isaac bauth b-1 flagged-bauth-b-1"
    assert "button " not in ana[-1] and "button " not in isaac[-1] and "StrictHostKeyChecking=yes" in isaac
    for bad in (("ana", "..", "24", "k"), ("ana", "a b", "24", "k"), ("isaac", "web", "x;y", "k"), ("ana", "web", "999", "k"),
                ("ana", "web", "24", "k k")):
        try:
            auto_triage.ssh_argv(s, *bad)
            raise AssertionError(bad)
        except ValueError:
            pass


def test_disabled_or_unconfigured_is_off(tmp_path):
    assert auto_triage.enabled(_settings(tmp_path))
    assert not auto_triage.enabled(_settings(tmp_path, auto_triage_enabled=False))
    assert not auto_triage.enabled(_settings(tmp_path, isaac_ssh_host=""))


def test_dedup_and_per_device_cooldown(tmp_path):
    s = _settings(tmp_path)
    e1 = {"route": "ana", "device": "pibox", "key": "job-1"}
    assert auto_triage.admit(s, e1, now=1000) == ""
    assert auto_triage.admit(s, e1, now=1001) == "duplicate"
    assert auto_triage.admit(s, {"route": "ana", "device": "pibox", "key": "job-2"}, now=1002) == "cooldown"
    assert auto_triage.admit(s, {"route": "ana", "device": "caddy", "key": "job-3"}, now=1002) == ""
    assert auto_triage.admit(s, {"route": "isaac", "device": "pibox", "key": "flagged-1"}, now=1002) == ""
    later = 1000 + 361 * 60
    assert auto_triage.admit(s, {"route": "ana", "device": "pibox", "key": "job-4"}, now=later) == ""
    assert auto_triage.admit(_settings(tmp_path, auto_triage_cooldown_minutes=0), e1, now=1003) == "duplicate"


def test_call_parses_reply_and_reports_failures(tmp_path):
    s = _settings(tmp_path)
    ok = json.dumps({"route": "ana", "approval_id": "a1", "duplicate": False})
    reply, err = auto_triage.call_agent_box(s, "ana", "web", "24", "job-1", lambda *a, **k: Proc("noise\n" + ok))
    assert err == "" and reply["approval_id"] == "a1"
    reply, err = auto_triage.call_agent_box(s, "ana", "web", "24", "job-1", lambda *a, **k: Proc("", 255, "Permission denied"))
    assert reply is None and "ssh exit 255" in err

    def boom(*a, **k):
        raise subprocess.TimeoutExpired("ssh", 1)
    assert "did not finish" in auto_triage.call_agent_box(s, "ana", "web", "24", "job-1", boom)[1]


async def _device(name):
    async with session_scope() as session:
        return await session.scalar(select(Device).where(Device.name == name))


async def _counts():
    async with session_scope() as session:
        return (await session.scalar(select(func.count(Backup.id))),
                await session.scalar(select(func.count(Device.id)).where(Device.baseline_backup_id.is_not(None))))


@pytest.fixture(autouse=True)
def _no_live_hook(monkeypatch):
    """The hook's finish_job task may run after a test configures the agent box; never let tests reach CT 107."""
    monkeypatch.setenv("HCMS_AUTO_TRIAGE_ENABLED", "false")
    get_settings.cache_clear()
    yield
    auto_triage.wait_idle()


def _hook_on(monkeypatch):
    monkeypatch.setenv("HCMS_AUTO_TRIAGE_ENABLED", "true")
    monkeypatch.setenv("HCMS_ISAAC_SSH_HOST", "agentbox")
    monkeypatch.setenv("HCMS_ISAAC_SSH_KEY", "/k")
    monkeypatch.setenv("HCMS_ISAAC_KNOWN_HOSTS", "/kh")
    get_settings.cache_clear()


async def test_failed_job_routes_to_ana_and_flagged_backup_to_isaac_read_only(hcms, monkeypatch):
    client, data = hcms
    calls = []

    def fake(argv, **kw):
        calls.append(argv[-1])
        return Proc(json.dumps({"route": argv[-1].split()[0][5:], "approval_id": f"ap{len(calls)}", "duplicate": False}))

    monkeypatch.setattr(auto_triage.subprocess, "run", fake)
    _hook_on(monkeypatch)
    async with session_scope() as session:
        dev = (await session.execute(select(Device).limit(1))).scalar()
        if dev is None:
            dev = Device(id="d1", name="sim-fw", device_type="opnsense", address="192.0.2.1", port=22, secret_ref="none")
            session.add(dev)
        failed = Job(id="jfail", kind="backup", device_id=dev.id, status="failed", message="ssh timeout", created_by="scheduler")
        session.add(failed)
        await session.commit()
        dev_id, dev_name = dev.id, dev.name
    before = await _counts()
    events = await auto_triage.events_for_job("jfail")
    assert [e["route"] for e in events] == ["ana"] and events[0]["device"] == dev_name and events[0]["key"] == "job-jfail"
    auto_triage.dispatch(get_settings(), events)
    auto_triage.wait_idle()
    assert calls == [f"auto-ana {dev_name} 24 job-jfail"]
    # same failure again: deduplicated, no second call
    auto_triage.dispatch(get_settings(), await auto_triage.events_for_job("jfail"))
    auto_triage.wait_idle()
    assert len(calls) == 1
    assert await _counts() == before


async def test_finish_job_hook_never_raises(hcms):
    from hcms.orchestrator import finish_job
    async with session_scope() as session:
        session.add(Job(id="j2", kind="offnode", status="running", created_by="scheduler"))
        await session.commit()
    await finish_job("j2", "failed", "restic failed", {"verified": False})
    events = await auto_triage.events_for_job("j2")
    assert events and events[0]["route"] == "ana" and events[0]["device"] == "hcms"


async def test_pending_first_baseline_is_flagged_to_isaac_and_compliance_drift_too(hcms, monkeypatch):
    from tests.conftest import add_device, login, wait_job
    from tests.test_flows import _backup

    client, data = hcms
    calls = []

    def fake(argv, **kw):
        calls.append(argv[-1])
        return Proc(json.dumps({"route": argv[-1].split()[0][5:], "approval_id": f"ap{len(calls)}", "duplicate": False}))

    await login(client)
    device = await add_device(client, "edge", "mikrotik")
    job = await _backup(client, device["id"])
    backup_id = job["result"]["id"]
    # hook disabled while unconfigured: nothing dispatched by the backup above
    assert calls == []
    monkeypatch.setattr(auto_triage.subprocess, "run", fake)
    _hook_on(monkeypatch)
    before = await _counts()
    events = await auto_triage.events_for_job(job["id"])
    assert [e["route"] for e in events] == ["isaac"] and events[0]["backup_id"] == backup_id
    auto_triage.dispatch(get_settings(), events)
    auto_triage.wait_idle()
    assert calls == [f"auto-isaac edge {backup_id} flagged-edge-{backup_id}"]
    # approving it as the baseline ends the pending state: no event
    assert (await client.post(f"/api/backups/{backup_id}/baseline")).status_code == 200
    assert await auto_triage.events_for_job(job["id"]) == []
    drift = [{"device": "edge", "status": "drift", "drift": True, "backup_id": backup_id}]
    await auto_triage.check_compliance_results(drift)
    auto_triage.wait_idle()
    assert len(calls) == 1                                    # same device within the cooldown: not re-investigated
    state = json.loads((data / "auto-triage-state.json").read_text())
    assert state["events"][f"drift-edge-{backup_id}"]["status"] == "cooldown"
    await auto_triage.check_compliance_results(drift)          # repeated scan: deduplicated
    auto_triage.wait_idle()
    assert len(calls) == 1
    # once the cooldown has passed, drift on the device is investigated read-only
    state["devices"]["isaac:edge"] -= 7 * 3600
    (data / "auto-triage-state.json").write_text(json.dumps(state))
    await auto_triage.check_compliance_results([{"device": "edge", "drift": True, "backup_id": backup_id}])
    auto_triage.wait_idle()
    assert len(calls) == 1                                    # same drift event already recorded: duplicate
    await auto_triage.check_compliance_results([{"device": "edge", "drift": True, "backup_id": backup_id + "x"}])
    auto_triage.wait_idle()
    assert len(calls) == 2 and calls[-1].startswith("auto-isaac edge ")
    after = await _counts()
    assert after[0] == before[0]                                  # SR-074: no backup created
