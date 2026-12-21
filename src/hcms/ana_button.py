"""The /ana Analyse button (lab-automation-plan 0004, 0039).

Pressing Analyse for a device starts a read-only background run: HCMS asks the agent box (CT 107)
over the same restricted ssh key (forced to bin/isaac-button, which accepts the 'ana DEVICE HOURS USER'
verb) to build a cited evidence pack and run local Qwen4 on CT 210 for an explanation-first RCA +
concrete solution readout. Nothing is mutated on click or page load.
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
WHO_BAD = re.compile(r"[^A-Za-z0-9._@-]")
KEEP = ("query", "host", "hours", "report", "pack_chars", "pack_seconds", "llm_seconds", "seconds", "finish_reason", "allowlisted_hints")
RUNS: dict[str, dict[str, Any]] = {}
LATEST: dict[str, str] = {}
_TASKS: set[asyncio.Task] = set()


def configured(settings: Settings) -> bool:
    return bool(settings.isaac_ssh_host and settings.isaac_ssh_key and settings.isaac_known_hosts)


def clean_who(name: str) -> str:
    return (WHO_BAD.sub("_", name or "") or "unknown")[:40]


def clamp_hours(hours: int | None) -> int:
    try:
        h = int(hours if hours is not None else 24)
    except (TypeError, ValueError):
        h = 24
    return max(1, min(h, 168))


def ssh_argv(settings: Settings, device: str, hours: int, who: str) -> list[str]:
    """Validate every word before handing to ssh; the remote forced command validates them again."""
    if not (DEVICE_RE.fullmatch(device) and device not in (".", "..")):
        raise ValueError("device name has characters the Analyse button does not send")
    h = clamp_hours(hours)
    return [
        "ssh", "-i", settings.isaac_ssh_key,
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=8",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={settings.isaac_known_hosts}",
        "-o", "IdentitiesOnly=yes",
        f"{settings.isaac_ssh_user}@{settings.isaac_ssh_host}",
        f"ana {device} {h} {clean_who(who)}",
    ]


def tidy(report: dict[str, Any], device: str) -> dict[str, Any]:
    out = {k: report[k] for k in KEEP if k in report}
    if "allowlisted_hints" not in out:
        out["allowlisted_hints"] = [
            f"/ana run rerun-backup {device}",
            "/ana actions",
        ]
    return out


def analyse(settings: Settings, device: str, hours: int, who: str,
            runner: Callable[..., Any] = subprocess.run) -> tuple[dict[str, Any] | None, str]:
    """(report, error). Blocking: called in a thread."""
    try:
        argv = ssh_argv(settings, device, hours, who)
        proc = runner(argv, capture_output=True, text=True, timeout=RUN_TIMEOUT, stdin=subprocess.DEVNULL)
    except subprocess.TimeoutExpired:
        return None, f"the agent box did not finish /ana within {RUN_TIMEOUT} s"
    except (OSError, ValueError) as exc:
        return None, f"could not start /ana: {type(exc).__name__}"
    raw = (proc.stdout or "").strip()
    report = loads(raw, None) if raw else None
    if not isinstance(report, dict):
        lines = raw.splitlines()
        report = loads(lines[-1], None) if lines else None
    if isinstance(report, dict) and isinstance(report.get("report"), str) and report["report"].strip():
        return tidy(report, device), ""
    why = (report or {}).get("error") if isinstance(report, dict) else None
    tail = redact((proc.stderr or "").strip()[-200:])
    return None, f"the agent box gave no /ana report (ssh exit {proc.returncode}): {why or tail or 'no output'}"


def public(run: dict[str, Any]) -> dict[str, Any]:
    return {k: run.get(k) for k in ("id", "device_id", "device", "hours", "by", "status", "started_at", "finished_at", "report", "error")}


async def _finish(run: dict[str, Any], settings: Settings, runner: Callable[..., Any]) -> None:
    report, error = await asyncio.to_thread(analyse, settings, run["device"], run["hours"], run["by"], runner)
    run.update(report=report, error=error or None, status="done" if report else "error", finished_at=iso(utcnow()))
    detail = {
        "device": run["device"],
        "hours": run["hours"],
        "run": run["id"],
        "result": run["status"],
        "pack_chars": (report or {}).get("pack_chars"),
        "llm_seconds": (report or {}).get("llm_seconds"),
        "error": error or None,
    }
    try:
        async with session_scope() as session:
            session.add(AuditEvent(actor=run["by"], action="ana.button", target_type="device", target_id=run["device_id"], detail_json=dumps(detail)))
            await session.commit()
    except Exception:
        pass


def start(settings: Settings, device_id: str, device: str, hours: int, who: str,
          runner: Callable[..., Any] = subprocess.run) -> dict[str, Any]:
    """Start a read-only background /ana run, or return the one already running for this device."""
    current = RUNS.get(LATEST.get(device_id, ""))
    if current and current["status"] == "running":
        return current
    run = {
        "id": new_id(),
        "device_id": device_id,
        "device": device,
        "hours": clamp_hours(hours),
        "by": clean_who(who),
        "status": "running",
        "started_at": iso(utcnow()),
        "finished_at": None,
        "report": None,
        "error": None,
    }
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
