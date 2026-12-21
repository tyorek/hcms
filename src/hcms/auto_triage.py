"""HCMS auto-triage hook (lab-automation-plan 0040; supersedes 0003).

When an HCMS job fails (backup, backup_all, restore, restore test, offnode copy, upgrade, compliance run),
/ana investigates it on the agent box (CT 107). When a stored backup leaves a pending baseline whose diff
HCMS triages as not agent_approvable, or a compliance result shows drift, /isaac investigates it read-only.
Both run in a background worker thread, never inside the job runner, the scheduler or a request.

Approval first: the hook never uses the approving /isaac button verb ("button ...", which approves an intact
baseline). It sends only the "auto-ana" / "auto-isaac" verbs, which CT 107 runs read-only (--diagnose-only /
no --approve) and whose proposed fix is queued in Supervisor Approvals for the admin. Nothing is applied here.

Guardrails: HCMS_AUTO_TRIAGE_ENABLED (default on), a per-device cooldown and per-event deduplication kept in
<data_dir>/auto-triage-state.json, one investigation at a time. Strictly read-only on backups and baselines
(SR-074): it reads job, backup and compliance rows and never stores a backup, baseline or restic snapshot.
"""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import json
import logging
import os
import re
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from sqlalchemy import select

from hcms.config import Settings, get_settings
from hcms.db import session_scope
from hcms.models import AuditEvent, Backup, ComplianceResult, Device, Job
from hcms.redact import redact
from hcms.store import load_files
from hcms.triage import triage_diff
from hcms.util import dumps, loads

log = logging.getLogger("hcms.auto_triage")

RUN_TIMEOUT = 300
WHO = "hcms-auto-triage"
DEVICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
BACKUP_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")
FAILED_KINDS = {"backup", "backup_all", "restore_test", "restore_apply", "offnode", "upgrade_apply", "compliance"}
GLOBAL_DEVICE = "hcms"          # /ana host label for jobs that belong to no single device (offnode, restore test)
KEEP_EVENTS = 500

_LOCK = threading.Lock()
_QUEUE: list[dict[str, Any]] = []
_WORKER: threading.Thread | None = None
_TASKS: set[asyncio.Task] = set()


def enabled(settings: Settings) -> bool:
    return bool(settings.auto_triage_enabled and settings.isaac_ssh_host and settings.isaac_ssh_key
                and settings.isaac_known_hosts)


def event_key(text: str) -> str:
    key = re.sub(r"[^A-Za-z0-9._:-]", "-", text)[:80]
    return key if KEY_RE.fullmatch(key) else hashlib.sha256(text.encode()).hexdigest()[:32]


def ssh_argv(settings: Settings, route: str, device: str, arg: str, key: str) -> list[str]:
    """auto-ana DEVICE HOURS KEY | auto-isaac DEVICE BACKUP_ID KEY, every word validated; CT 107 validates again."""
    if route not in ("ana", "isaac") or not (DEVICE_RE.fullmatch(device) and device not in (".", "..")):
        raise ValueError("bad route or device")
    if route == "ana":
        if not (arg.isdigit() and 1 <= int(arg) <= 168):
            raise ValueError("bad hours")
    elif not BACKUP_RE.fullmatch(arg):
        raise ValueError("bad backup id")
    if not KEY_RE.fullmatch(key):
        raise ValueError("bad event key")
    return ["ssh", "-i", settings.isaac_ssh_key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={settings.isaac_known_hosts}",
            "-o", "IdentitiesOnly=yes", f"{settings.isaac_ssh_user}@{settings.isaac_ssh_host}",
            f"auto-{route} {device} {arg} {key}"]


def call_agent_box(settings: Settings, route: str, device: str, arg: str, key: str,
                   runner=None) -> tuple[dict[str, Any] | None, str]:
    runner = runner or subprocess.run
    try:
        proc = runner(ssh_argv(settings, route, device, arg, key), capture_output=True, text=True,
                      timeout=RUN_TIMEOUT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, f"the agent box did not finish within {RUN_TIMEOUT} s"
    except (OSError, ValueError) as exc:
        return None, f"could not start the investigation: {type(exc).__name__}"
    lines = (proc.stdout or "").strip().splitlines()
    reply = loads(lines[-1], None) if lines else None
    if isinstance(reply, dict) and reply.get("route"):
        return reply, ""
    why = reply.get("error") if isinstance(reply, dict) else None
    return None, f"the agent box gave no auto-triage reply (ssh exit {proc.returncode}): {why or redact((proc.stderr or '').strip()[-200:]) or 'no output'}"


# ------------------------------------------------------------------ state (cooldown + dedup)

def _state_path(settings: Settings) -> Path:
    return Path(settings.data_dir) / "auto-triage-state.json"


class _State:
    def __init__(self, settings: Settings):
        self.path = _state_path(settings)
        self.lock_fh = open(str(self.path) + ".lock", "a+")
        fcntl.flock(self.lock_fh, fcntl.LOCK_EX)
        try:
            self.data = json.loads(self.path.read_text()) if self.path.exists() else {}
        except (OSError, ValueError):
            self.data = {}
        self.data.setdefault("events", {})
        self.data.setdefault("devices", {})

    def close(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=1, sort_keys=True))
        os.replace(tmp, self.path)
        fcntl.flock(self.lock_fh, fcntl.LOCK_UN)
        self.lock_fh.close()


def admit(settings: Settings, event: dict[str, Any], now: float | None = None) -> str:
    """'' when the event may run, else why it is skipped ('duplicate' or 'cooldown'). Records admitted events."""
    now = time.time() if now is None else now
    cooldown = max(0, int(settings.auto_triage_cooldown_minutes)) * 60
    st = _State(settings)
    try:
        events, devices = st.data["events"], st.data["devices"]
        prev = events.get(event["key"])
        if prev is not None and (prev.get("status") in ("queued", "running") or now - prev.get("at", 0) < cooldown):
            return "duplicate"
        dev_key = f"{event['route']}:{event['device']}"
        last = devices.get(dev_key)
        if last is not None and now - last < cooldown:
            events[event["key"]] = {"at": now, "status": "cooldown", "device": event["device"], "route": event["route"]}
            return "cooldown"
        events[event["key"]] = {"at": now, "status": "queued", "device": event["device"], "route": event["route"]}
        devices[dev_key] = now
        if len(events) > KEEP_EVENTS:
            for k in sorted(events, key=lambda k: events[k].get("at", 0))[: len(events) - KEEP_EVENTS]:
                events.pop(k, None)
        return ""
    finally:
        st.close()


def _mark(settings: Settings, key: str, status: str, **extra: Any) -> None:
    st = _State(settings)
    try:
        st.data["events"].setdefault(key, {}).update(status=status, **extra)
    finally:
        st.close()


# ------------------------------------------------------------------ event discovery (read-only)

async def events_for_job(job_id: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    async with session_scope() as session:
        job = await session.get(Job, job_id)
        if job is None or job.status not in ("succeeded", "failed"):
            return out
        device = await session.get(Device, job.device_id) if job.device_id else None
        name = device.name if device else GLOBAL_DEVICE
        result = loads(job.result_json, {}) or {}
        if job.status == "failed" and job.kind in FAILED_KINDS and not job.dry_run:
            out.append({"route": "ana", "device": name, "device_id": job.device_id, "key": event_key(f"job-{job.id}"),
                        "why": f"{job.kind} job {job.id} failed: {job.message}"[:300], "target": job.id})
            return out
        if job.kind == "backup_all":
            for item in result.get("backups") or []:
                if isinstance(item, dict) and not item.get("ok") and item.get("device"):
                    out.append({"route": "ana", "device": str(item["device"]), "device_id": None,
                                "key": event_key(f"job-{job.id}-{item['device']}"),
                                "why": f"backup_all job {job.id}: backup of {item['device']} failed"[:300], "target": job.id})
        if job.kind == "backup" and job.status == "succeeded" and device is not None and result.get("id"):
            ev = await _flagged_backup(session, device, str(result["id"]))
            if ev:
                out.append(ev)
        elif job.kind == "backup_all":
            for item in result.get("backups") or []:
                if isinstance(item, dict) and item.get("ok") and item.get("id"):
                    dev = await session.scalar(select(Device).where(Device.name == item.get("device"), Device.deleted_at.is_(None)))
                    ev = await _flagged_backup(session, dev, str(item["id"])) if dev else None
                    if ev:
                        out.append(ev)
        elif job.kind == "compliance" and job.status == "succeeded" and device is not None:
            if result.get("drift") or result.get("status") == "drift":
                rid = str(result.get("result_id") or job.id)
                backup_id = await _latest_backup_id(session, device)
                if backup_id:
                    out.append({"route": "isaac", "device": device.name, "device_id": device.id, "backup_id": backup_id,
                                "key": event_key(f"drift-{device.name}-{rid}"),
                                "why": f"compliance scan of {device.name} found drift", "target": rid})
    return out


async def _latest_backup_id(session, device: Device) -> str | None:
    row = await session.scalar(select(Backup).where(Backup.device_id == device.id, Backup.sensitive.is_(False))
                               .order_by(Backup.version.desc()).limit(1))
    return row.id if row else None


async def _flagged_backup(session, device: Device, backup_id: str) -> dict[str, Any] | None:
    """A pending baseline (newest non-sensitive backup, not the approved baseline) triaged not agent_approvable."""
    row = await session.get(Backup, backup_id)
    if row is None or row.sensitive or row.device_id != device.id or backup_id == device.baseline_backup_id:
        return None
    newest = await _latest_backup_id(session, device)
    if newest != backup_id:
        return None
    base = await session.get(Backup, device.baseline_backup_id) if device.baseline_backup_id else None
    if base is not None and not base.approved:
        base = None
    manifest = loads(row.manifest_json, {})
    secret_paths = {str(i.get("path")) for i in manifest.get("files", []) if i.get("secret")}
    baseline_files = None
    if base is not None:
        bm = loads(base.manifest_json, {})
        secret_paths |= {str(i.get("path")) for i in bm.get("files", []) if i.get("secret")}
        baseline_files = load_files(bm)
    report = triage_diff(device.device_type, baseline_files, load_files(manifest), secret_paths)
    if report.get("verdict") == "agent_approvable":
        return None
    return {"route": "isaac", "device": device.name, "device_id": device.id, "backup_id": backup_id,
            "key": event_key(f"flagged-{device.name}-{backup_id}"),
            "why": f"{device.name} v{row.version} is pending and triaged {report.get('verdict')}: {str(report.get('reason'))[:160]}",
            "target": backup_id}


# ------------------------------------------------------------------ dispatch

async def _audit(event: dict[str, Any], outcome: str, detail: dict[str, Any]) -> None:
    try:
        async with session_scope() as session:
            session.add(AuditEvent(actor=WHO, action=f"auto_triage.{event['route']}", target_type="job" if event["route"] == "ana" else "backup",
                                   target_id=str(event.get("target") or "")[:64],
                                   detail_json=dumps({"device": event["device"], "event": event["key"], "why": event["why"],
                                                      "outcome": outcome, **detail})))
            await session.commit()
    except Exception:
        pass


def _run_event(settings: Settings, event: dict[str, Any], runner) -> dict[str, Any]:
    skip = admit(settings, event)
    if skip:
        return {"outcome": skip}
    _mark(settings, event["key"], "running")
    arg = "24" if event["route"] == "ana" else event["backup_id"]
    reply, error = call_agent_box(settings, event["route"], event["device"], arg, event["key"], runner)
    outcome = "error" if error else ("duplicate_pending" if reply.get("duplicate") else "queued" if reply.get("approval_id") else "no_approval")
    _mark(settings, event["key"], outcome, approval_id=(reply or {}).get("approval_id"), error=error or None)
    return {"outcome": outcome, "approval_id": (reply or {}).get("approval_id"), "error": error or None,
            "verdict": (reply or {}).get("verdict")}


def _worker() -> None:
    while True:
        with _LOCK:
            if not _QUEUE:
                global _WORKER
                _WORKER = None
                return
            settings, event, runner = _QUEUE.pop(0)
        try:
            res = _run_event(settings, event, runner)
        except Exception as exc:  # never let the worker die on one event
            res = {"outcome": "error", "error": type(exc).__name__}
        try:
            asyncio.run(_audit(event, res["outcome"], {k: v for k, v in res.items() if k != "outcome"}))
        except Exception:
            pass
        log.info("auto-triage %s %s %s: %s", event["route"], event["device"], event["key"], res["outcome"])


def dispatch(settings: Settings, events: list[dict[str, Any]], runner=None) -> int:
    """Queue events for the single background worker (one investigation at a time)."""
    global _WORKER
    if not events:
        return 0
    with _LOCK:
        _QUEUE.extend((settings, e, runner) for e in events)
        if _WORKER is None or not _WORKER.is_alive():
            _WORKER = threading.Thread(target=_worker, name="hcms-auto-triage", daemon=True)
            _WORKER.start()
    return len(events)


def wait_idle(timeout: float = 30) -> None:
    end = time.time() + timeout
    while time.time() < end:
        with _LOCK:
            if not _QUEUE and (_WORKER is None or not _WORKER.is_alive()):
                return
        time.sleep(0.05)


async def _handle_job(job_id: str) -> None:
    try:
        settings = get_settings()
        if not enabled(settings):
            return
        dispatch(settings, await events_for_job(job_id))
    except Exception as exc:
        log.warning("auto-triage skipped job %s: %s", job_id, type(exc).__name__)


def schedule_job(job_id: str) -> None:
    """Called by finish_job. Returns at once; discovery and the investigation run in the background."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    try:
        if not enabled(get_settings()):     # decided when the job finishes, not when the task gets to run
            return
    except Exception:
        return
    task = loop.create_task(_handle_job(job_id))
    _TASKS.add(task)
    task.add_done_callback(_TASKS.discard)


async def check_compliance_results(results: list[dict[str, Any]]) -> None:
    """Stored-backup compliance recompute (read-only, SR-074): drift -> read-only /isaac."""
    try:
        settings = get_settings()
        if not enabled(settings):
            return
        events = []
        async with session_scope() as session:
            for item in results:
                if not (item.get("drift") or item.get("status") == "drift") or not item.get("backup_id"):
                    continue
                dev = await session.scalar(select(Device).where(Device.name == item.get("device"), Device.deleted_at.is_(None)))
                if dev is None:
                    continue
                events.append({"route": "isaac", "device": dev.name, "device_id": dev.id, "backup_id": item["backup_id"],
                               "key": event_key(f"drift-{dev.name}-{item['backup_id']}"),
                               "why": f"compliance recompute found drift on {dev.name}", "target": item["backup_id"]})
        dispatch(settings, events)
    except Exception as exc:
        log.warning("auto-triage skipped compliance recompute: %s", type(exc).__name__)
