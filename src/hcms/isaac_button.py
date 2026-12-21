"""The /isaac button (lab-automation-plan 0035, docs/adr/0033).

Pressing /isaac for a device starts a background run: HCMS asks the agent box (CT 107) over one restricted ssh key,
forced to `bin/isaac-button` there, to scan the device's pending backup and approve the baseline when the backup is
intact. The agent box does the scan and the approving (supervisor/baselines.py, the override token stays on CT 107);
HCMS only sends three validated words, waits, shows the report and writes an audit row. Nothing here approves anything.

Runs live in memory (the report is also in HCMS's audit log and on the agent box); a restart forgets a run in progress.
"""

from __future__ import annotations

import asyncio
import re
import subprocess
from collections.abc import Callable
from typing import Any

from hcms.config import Settings
from hcms.db import session_scope
from hcms.models import AuditEvent
from hcms.redact import redact
from hcms.security import new_id
from hcms.util import dumps, iso, loads, utcnow

RUN_TIMEOUT = 240
DEVICE_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
BACKUP_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
WHO_BAD = re.compile(r"[^A-Za-z0-9._@-]")
KEEP = ("verdict", "version_verdict", "narrative", "device", "backup_id", "time", "evidence", "reasons", "summary", "by")
INTEGRITY_KEYS = ("ok", "hash_ok", "archive_readable", "files_expected", "files_found", "missing", "unexpected", "notes", "unavailable")
RUNS: dict[str, dict[str, Any]] = {}
LATEST: dict[str, str] = {}          # device id -> newest run id
_TASKS: set[asyncio.Task] = set()


def configured(settings: Settings) -> bool:
    return bool(settings.isaac_ssh_host and settings.isaac_ssh_key and settings.isaac_known_hosts)


def clean_who(name: str) -> str:
    return (WHO_BAD.sub("_", name or "") or "unknown")[:40]


def ssh_argv(settings: Settings, device: str, backup_id: str, who: str) -> list[str]:
    """The whole command line. Every variable word is validated first; the remote side validates them again."""
    if not (DEVICE_RE.fullmatch(device) and BACKUP_RE.fullmatch(backup_id) and device not in (".", "..")):
        raise ValueError("device or backup id has characters the button does not send")
    return ["ssh", "-i", settings.isaac_ssh_key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
            "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={settings.isaac_known_hosts}",
            "-o", "IdentitiesOnly=yes", f"{settings.isaac_ssh_user}@{settings.isaac_ssh_host}",
            f"button {device} {backup_id} {clean_who(who)}"]


def tidy(report: dict[str, Any]) -> dict[str, Any]:
    """Only the fields the page shows, so nothing unexpected from the far side is stored or rendered."""
    out = {k: report[k] for k in KEEP if k in report}
    integrity = report.get("integrity") if isinstance(report.get("integrity"), dict) else {}
    out["integrity"] = {k: integrity[k] for k in INTEGRITY_KEYS if k in integrity}
    if isinstance(report.get("triage"), dict):
        out["triage"] = report["triage"]
    approval = report.get("approval") if isinstance(report.get("approval"), dict) else {}
    out["approval"] = {k: approval.get(k) for k in ("status", "approved", "text", "by", "triage_hash", "override")}
    return out


def scan(settings: Settings, device: str, backup_id: str, who: str,
         runner: Callable[..., Any] = subprocess.run) -> tuple[dict[str, Any] | None, str]:
    """(report, error). Blocking: called in a thread."""
    try:
        argv = ssh_argv(settings, device, backup_id, who)
        proc = runner(argv, capture_output=True, text=True, timeout=RUN_TIMEOUT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, f"the agent box did not answer within {RUN_TIMEOUT} s"
    except (OSError, ValueError) as exc:
        return None, f"could not start the scan: {type(exc).__name__}"
    lines = (proc.stdout or "").strip().splitlines()
    try:
        report = loads(lines[-1], None) if lines else None
    except Exception:
        report = None
    if isinstance(report, dict) and isinstance(report.get("approval"), dict):
        return tidy(report), ""
    why = (report or {}).get("error") if isinstance(report, dict) else None
    tail = redact((proc.stderr or "").strip()[-200:])
    return None, f"the agent box gave no report (ssh exit {proc.returncode}): {why or tail or 'no output'}"


def public(run: dict[str, Any]) -> dict[str, Any]:
    return {k: run.get(k) for k in ("id", "device_id", "device", "backup_id", "version", "by", "status", "started_at", "finished_at", "report", "error")}


async def _finish(run: dict[str, Any], settings: Settings, runner: Callable[..., Any]) -> None:
    report, error = await asyncio.to_thread(scan, settings, run["device"], run["backup_id"], run["by"], runner)
    run.update(report=report, error=error or None, status="done" if report else "error", finished_at=iso(utcnow()))
    approval = (report or {}).get("approval") or {}
    triage = (report or {}).get("triage") or {}
    detail = {"device": run["device"], "version": run["version"], "run": run["id"], "result": run["status"],
              "verdict": (report or {}).get("verdict"), "approval": approval.get("status"), "approved": bool(approval.get("approved")),
              "security": [f.get("path") for f in triage.get("security", [])][:10], "explained": bool((report or {}).get("reasons")),
              "error": error or None}
    try:
        async with session_scope() as session:
            session.add(AuditEvent(actor=run["by"], action="isaac.button", target_type="backup", target_id=run["backup_id"], detail_json=dumps(detail)))
            await session.commit()
    except Exception:                       # the report on the page and on CT 107 stands even if this row cannot be written
        pass


def start(settings: Settings, device_id: str, device: str, backup_id: str, version: int, who: str,
          runner: Callable[..., Any] = subprocess.run) -> dict[str, Any]:
    """Start a background run, or return the one already running for this device."""
    current = RUNS.get(LATEST.get(device_id, ""))
    if current and current["status"] == "running":
        return current
    run = {"id": new_id(), "device_id": device_id, "device": device, "backup_id": backup_id, "version": version, "by": clean_who(who),
           "status": "running", "started_at": iso(utcnow()), "finished_at": None, "report": None, "error": None}
    RUNS[run["id"]] = run
    LATEST[device_id] = run["id"]
    for old in list(RUNS)[:-50]:
        RUNS.pop(old, None)
    task = asyncio.create_task(_finish(run, settings, runner))
    _TASKS.add(task)
    task.add_done_callback(_TASKS.discard)
    return run


def latest(device_id: str) -> dict[str, Any] | None:
    return RUNS.get(LATEST.get(device_id, ""))
