"""Offline fixture tests for the read-only `hcms audit-events` CLI, API endpoint, and SSH wrapper."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from hcms.audit_events import audit_events
from hcms.cli import main as cli_main
from tests.conftest import PASSWORD, add_device, login, wait_job

REPO = Path(__file__).resolve().parents[1]
WRAPPER = REPO / "deploy" / "ssh" / "hcms-verify-forced-cmd.sh"
SENTINEL = "PLANTED-SENTINEL-9f3a-do-not-leak"
SOURCE_IP = "203.0.113.77"

KEYS = {"device", "since", "events", "truncated"}
EVENT_KEYS = {"created_at", "actor", "action", "target_type", "target_id", "detail"}


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _db_stamp(dt: datetime) -> str:
    # SQLAlchemy's SQLite DateTime storage format (naive UTC, space separator).
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")


def _init_db(data_dir: Path) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    db = data_dir / "hcms.db"
    conn = sqlite3.connect(db)
    conn.executescript(
        """
        CREATE TABLE devices (id TEXT PRIMARY KEY, name TEXT UNIQUE, device_type TEXT, deleted_at TEXT);
        CREATE TABLE backups (id TEXT PRIMARY KEY, device_id TEXT, version INTEGER, created_at TEXT);
        CREATE TABLE audit_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, actor TEXT, action TEXT,
            target_type TEXT, target_id TEXT, detail_json TEXT, source_ip TEXT
        );
        INSERT INTO devices VALUES ('dev001', 'fw-edge', 'opnsense', NULL);
        INSERT INTO devices VALUES ('dev002', 'sw-core', 'mikrotik', NULL);
        INSERT INTO devices VALUES ('dev003', 'old-box', 'linux', '2026-01-01 00:00:00');
        INSERT INTO backups VALUES ('bakA1', 'dev001', 1, '2026-12-18 00:00:00');
        INSERT INTO backups VALUES ('bakB1', 'dev002', 1, '2026-12-18 00:00:00');
        """
    )
    conn.commit()
    conn.close()
    return db


def _event(db: Path, when: datetime, actor: str, action: str, ttype: str, tid: str, detail, ip: str = SOURCE_IP) -> None:
    conn = sqlite3.connect(db)
    conn.execute(
        "INSERT INTO audit_events (created_at, actor, action, target_type, target_id, detail_json, source_ip) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (_db_stamp(when), actor, action, ttype, tid, detail if isinstance(detail, str) else json.dumps(detail), ip),
    )
    conn.commit()
    conn.close()


def _run_cli(argv: list[str], capsys) -> tuple[dict, int, str, str]:
    code = 0
    try:
        # Never read the host's /etc/hcms/hcms.env: it would leak live settings into later tests.
        cli_main(["--env-file", "/nonexistent", *argv])
    except SystemExit as exc:
        code = int(exc.code or 0)
    out = capsys.readouterr()
    return json.loads(out.out), code, out.out, out.err


@pytest.fixture
def seeded(tmp_path: Path):
    db = _init_db(tmp_path)
    now = _now()
    h = lambda hours: now - timedelta(hours=hours)  # noqa: E731
    # fw-edge events (expected), inserted out of order on purpose
    _event(db, h(5), "admin", "device.updated", "device", "dev001", {"name": "fw-edge"})
    _event(db, h(2), "agent:isaac", "baseline.triage_approved", "backup", "bakA1", {"device": "fw-edge", "version": 2})
    _event(db, h(3), "admin", "baseline.approved", "backup", "bakA1", {"device": "fw-edge", "version": 1})
    _event(db, h(1), "worker", "job.finished", "job", "job77", {"device_id": "dev001", "nested": {"who": ["x", "fw-edge"]}})
    # old event outside default 48 h window
    _event(db, h(72), "admin", "device.created", "device", "dev001", {"name": "fw-edge"})
    # other device events (must not be returned)
    _event(db, h(2), "admin", "device.updated", "device", "dev002", {"name": "sw-core"})
    _event(db, h(2), "admin", "baseline.approved", "backup", "bakB1", {"device": "sw-core"})
    # raw-text substring only: device name appears inside a longer string / inside a key, not as a JSON value
    _event(db, h(2), "admin", "inventory.imported", "inventory", "", {"note": "fw-edge-backup and dev001x", "fw-edge": "other"})
    _event(db, h(2), "admin", "inventory.imported", "inventory", "", "not json fw-edge")
    return tmp_path, db, now


def test_matching_events_newest_first_and_other_devices_excluded(seeded):
    data, _, _ = seeded
    report, code = audit_events(data, "fw-edge")
    assert code == 0
    assert set(report) == KEYS
    assert report["device"] == "fw-edge"
    assert report["truncated"] is False
    actions = [(e["actor"], e["action"]) for e in report["events"]]
    assert actions == [
        ("worker", "job.finished"),
        ("agent:isaac", "baseline.triage_approved"),
        ("admin", "baseline.approved"),
        ("admin", "device.updated"),
    ]
    for e in report["events"]:
        assert set(e) == EVENT_KEYS
    times = [e["created_at"] for e in report["events"]]
    assert times == sorted(times, reverse=True)
    # by id works the same
    by_id, code = audit_events(data, "dev001")
    assert code == 0 and by_id["events"] == report["events"]
    # the other device sees only its own
    other, code = audit_events(data, "sw-core")
    assert code == 0
    assert sorted(e["target_id"] for e in other["events"]) == ["bakB1", "dev002"]


def test_since_until_limit_and_truncated(seeded):
    data, _, now = seeded
    since = (now - timedelta(hours=4)).isoformat()
    report, code = audit_events(data, "fw-edge", since=since)
    assert code == 0 and report["since"] == since
    assert [e["action"] for e in report["events"]] == ["job.finished", "baseline.triage_approved", "baseline.approved"]

    until = (now - timedelta(hours=2, minutes=30)).isoformat()
    report, code = audit_events(data, "fw-edge", until=until)
    assert code == 0
    assert [e["action"] for e in report["events"]] == ["baseline.approved", "device.updated"]

    # offset form is converted to UTC correctly
    since_local = (now - timedelta(hours=4)).astimezone(timezone(timedelta(hours=-6))).isoformat()
    report, _ = audit_events(data, "fw-edge", since=since_local)
    assert len(report["events"]) == 3

    # older window includes the 72 h old event
    report, _ = audit_events(data, "fw-edge", since=(now - timedelta(hours=100)).isoformat())
    assert len(report["events"]) == 5

    report, code = audit_events(data, "fw-edge", limit=2)
    assert code == 0 and len(report["events"]) == 2 and report["truncated"] is True
    report, code = audit_events(data, "fw-edge", limit="4")
    assert code == 0 and len(report["events"]) == 4 and report["truncated"] is False
    report, code = audit_events(data, "fw-edge", limit=999)
    assert code == 0 and len(report["events"]) == 4  # clamped to 500
    for bad in ("0", "-3", "abc"):
        report, code = audit_events(data, "fw-edge", limit=bad)
        assert code == 1 and report["events"] == [] and report["notes"]
    report, code = audit_events(data, "fw-edge", since="yesterday")
    assert code == 1 and report["notes"]
    report, code = audit_events(data, "fw-edge", until="2026-13-99")
    assert code == 1 and report["notes"]


def test_cli_output_and_redaction(seeded, capsys):
    data, db, now = seeded
    detail = {
        "device": "fw-edge",
        "api_token": SENTINEL,
        "Password": SENTINEL,
        "client_SECRET": SENTINEL,
        "ssh_key": SENTINEL,
        "triage_hash": SENTINEL,
        "Authorization": SENTINEL,
        "nested": {"access_token": SENTINEL, "deep": {"PrivateKey": SENTINEL, "ok": "yes"}},
        "note": f"password={SENTINEL} and Bearer {SENTINEL}",
        "config": SENTINEL,
        "long": "x" * 300,
        "items": list(range(15)),
        "objs": [{"token": SENTINEL, "a": 1}],
        "count": 3,
        "flag": True,
        "nothing": None,
    }
    _event(db, now - timedelta(minutes=5), "admin", "baseline.override_approved", "backup", "bakA1", detail)
    report, code, out, err = _run_cli(["audit-events", "fw-edge", "--data-dir", str(data)], capsys)
    assert code == 0
    assert SENTINEL not in out and SENTINEL not in err
    assert SOURCE_IP not in out and "source_ip" not in out
    top = report["events"][0]
    assert top["action"] == "baseline.override_approved"
    d = top["detail"]
    for k in ("api_token", "Password", "client_SECRET", "ssh_key", "triage_hash", "Authorization", "config"):
        assert k not in d
    assert not any("token" in k.lower() or "key" in k.lower() for k in d)
    assert d["nested.deep.ok"] == "yes"
    assert all(not isinstance(v, dict) for v in d.values())
    assert len(d["long"]) == 120
    assert len(d["items"]) == 10
    assert d["count"] == 3 and d["flag"] is True and d["nothing"] is None
    assert "[redacted]" in d["note"]
    assert isinstance(d["objs"][0], str) and SENTINEL not in d["objs"][0]


def test_unknown_device_deleted_device_missing_db_and_bad_args(seeded, tmp_path_factory, capsys):
    data, _, _ = seeded
    for dev in ("nope", "old-box"):
        report, code, out, _ = _run_cli(["audit-events", dev, "--data-dir", str(data)], capsys)
        assert code == 1 and report["events"] == [] and any("device not found" in n for n in report["notes"])
    empty = tmp_path_factory.mktemp("nodb")
    report, code, out, _ = _run_cli(["audit-events", "fw-edge", "--data-dir", str(empty)], capsys)
    assert code == 1 and set(report) == KEYS | {"notes"}
    report, code, out, _ = _run_cli(
        ["audit-events", "fw-edge", "--data-dir", str(data), "--since", "../x"], capsys
    )
    assert code == 1 and report["notes"]


def test_read_only_permissions_and_db_unchanged(seeded):
    data, db, _ = seeded
    before = hashlib.sha256(db.read_bytes()).hexdigest()
    mtime = db.stat().st_mtime_ns
    listing = sorted(p.name for p in data.iterdir())
    changed: list[tuple[Path, int]] = []
    try:
        for p in sorted(data.rglob("*"), reverse=True):
            changed.append((p, p.stat().st_mode & 0o777))
            os.chmod(p, 0o555 if p.is_dir() else 0o444)
        changed.append((data, data.stat().st_mode & 0o777))
        os.chmod(data, 0o555)
        report, code = audit_events(data, "fw-edge")
        assert code == 0 and len(report["events"]) == 4
    finally:
        for p, mode in reversed(changed):
            os.chmod(p, mode)
    assert hashlib.sha256(db.read_bytes()).hexdigest() == before
    assert db.stat().st_mtime_ns == mtime
    assert sorted(p.name for p in data.iterdir()) == listing


def _wrapper_env(data: Path, shim: Path) -> dict:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HCMS_BIN": str(shim),
        "HCMS_ENV_FILE": "/nonexistent",
        "HCMS_DATA_DIR": str(data),
    }


def test_wrapper_audit_events_and_rejections(seeded, tmp_path_factory):
    data, _, now = seeded
    shim_dir = tmp_path_factory.mktemp("shim")
    shim = shim_dir / "hcms-shim"
    shim.write_text(f'#!/usr/bin/env bash\nexec {sys.executable} -m hcms.cli "$@"\n', encoding="utf-8")
    os.chmod(shim, 0o755)
    env = _wrapper_env(data, shim)
    src = str(REPO / "src")
    env["PYTHONPATH"] = src

    def run(cmd: str):
        return subprocess.run(["bash", str(WRAPPER)], env={**env, "SSH_ORIGINAL_COMMAND": cmd},
                              capture_output=True, text=True)

    since = (now - timedelta(hours=4)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for cmd in (
        "audit-events fw-edge",
        f"audit-events fw-edge --since {since}",
        f"audit-events dev001 --since {since} --until {now.strftime('%Y-%m-%dT%H:%M:%S+00:00')} --limit 2",
        "audit-events fw-edge --limit 10",
    ):
        res = run(cmd)
        assert res.returncode == 0, (cmd, res.stderr)
        body = json.loads(res.stdout)
        assert body["device"] == "fw-edge" and set(body) == KEYS
    assert len(json.loads(run("audit-events fw-edge --limit 2").stdout)["events"]) == 2
    assert json.loads(run("audit-events fw-edge --limit 2").stdout)["truncated"] is True
    assert len(json.loads(run(f"audit-events fw-edge --since {since}").stdout)["events"]) == 3

    # old verify-backup forms still reach the CLI (device has no backups -> exit 1 JSON, not "rejected")
    for cmd in ("verify-backup fw-edge", "verify-backup fw-edge --backup bakA1"):
        res = run(cmd)
        assert "rejected" not in res.stderr, cmd
        assert json.loads(res.stdout)["device"] == "fw-edge"
    res = run("verify-backup fw-edge; id")
    assert res.returncode == 1 and "rejected" in res.stderr

    bad = [
        "",
        "audit-events fw-edge; id",
        "audit-events $(id)",
        "audit-events fw-edge | cat",
        "audit-events fw-edge\nid",
        "audit-events fw-edge --since ../x",
        "audit-events fw-edge --limit 99999",
        "audit-events",
        "audit-events ..",
        "audit-events fw-edge --data-dir /tmp",
        "audit-events fw-edge --since 2026-12-19T00:00:00Z --since 2026-12-19T00:00:00Z",
        "audit-events fw-edge --limit 5 --since 2026-12-19T00:00:00Z",
        "audit-events fw-edge --backup bakA1",
        "audit-events 'fw-edge'",
        "audit-events fw-edge & id",
        "audit-events fw-edge > /tmp/x",
        "agent-token create rogue",
        "bash -c whoami",
        "verify-backup fw-edge | cat",
    ]
    for cmd in bad:
        res = run(cmd)
        assert res.returncode == 1, f"should reject: {cmd!r}"
        assert "rejected" in res.stderr, cmd
        assert res.stdout == ""


@pytest.mark.asyncio
async def test_api_device_audit_events(hcms):
    client, data_dir = hcms
    assert (await client.get("/api/devices/nonexistent/audit-events")).status_code == 401
    await login(client)
    dev = await add_device(client, "rtr-test", "mikrotik")
    job = await wait_job(client, (await client.post(f"/api/devices/{dev['id']}/backup", json={})).json()["id"])
    assert job["status"] == "succeeded"
    await client.post("/api/users", json={"username": "viewer2", "password": PASSWORD, "role": "viewer"})
    await client.post("/api/auth/logout")
    await login(client, username="viewer2", password=PASSWORD)

    r = await client.get(f"/api/devices/{dev['id']}/audit-events")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == KEYS and body["device"] == "rtr-test"
    assert any(e["action"] == "device.created" for e in body["events"])
    assert "source_ip" not in r.text
    r = await client.get("/api/devices/rtr-test/audit-events?limit=1")
    assert r.status_code == 200
    r = await client.get("/api/devices/does-not-exist/audit-events")
    assert r.status_code == 404
    r = await client.get("/api/devices/rtr-test/audit-events?since=bad")
    assert r.status_code == 422
