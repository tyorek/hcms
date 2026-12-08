"""Uptime Kuma push decisions. Empty URLs are not called."""

from __future__ import annotations

from datetime import datetime, timedelta

from hcms.config import get_settings
from hcms.expiry import bucket, days_until, ignore_patterns, ignored
from hcms.inventory import is_backup_capable
from hcms.util import aware


def stale_devices(devices: list[dict], now: datetime, *, hours: int) -> list[dict]:
    cutoff = aware(now) - timedelta(hours=hours)
    found = []
    for device in devices:
        if not device.get("enabled", True):
            continue
        if not device.get("schedule_enabled"):
            continue
        if not is_backup_capable(str(device.get("device_type") or "")):
            continue
        last = device.get("last_backup_at")
        if last is None:
            found.append(device)
            continue
        when = last if isinstance(last, datetime) else datetime.fromisoformat(str(last))
        if aware(when) < cutoff:
            found.append(device)
    return found


def collect_alerts(
    devices: list[dict],
    *,
    now: datetime,
    stale_hours: int,
    restore_ok: bool | None,
    offnode_ok: bool | None,
    offnode_configured: bool,
) -> list[dict]:
    alerts = []
    for device in stale_devices(devices, now, hours=stale_hours):
        alerts.append(
            {
                "kind": "stale_backup",
                "device": device.get("name"),
                "detail": f"no successful backup in {stale_hours}h",
            }
        )
    for device in devices:
        if device.get("baseline_backup_id") and device.get("compliance_status") == "drift":
            alerts.append({"kind": "drift", "device": device.get("name"), "detail": "drift from the approved baseline"})
    if restore_ok is False:
        alerts.append({"kind": "restore_test", "device": "", "detail": "restore test failed"})
    if offnode_configured and offnode_ok is False:
        alerts.append({"kind": "offnode", "device": "", "detail": "off-node restic copy failed"})
    skip = ignore_patterns(get_settings().expiry_ignore)
    for device in devices:
        for item in device.get("expiries") or []:
            if ignored(item.get("name"), skip):
                continue
            raw = item.get("not_after")
            if not raw:
                continue
            try:
                when = datetime.fromisoformat(str(raw))
            except ValueError:
                continue
            remaining = days_until(when, now)
            window = bucket(remaining)
            if window is None:
                continue
            alerts.append(
                {
                    "kind": "expiry",
                    "device": device.get("name"),
                    "detail": f"{item.get('name') or item.get('kind')} expires in {remaining} days",
                    "bucket": window,
                }
            )
    return alerts


def kuma_messages(alerts: list[dict]) -> dict[str, tuple[str, str]]:
    """Map a push name to (status, message). Missing kinds are up."""
    by_kind: dict[str, list[dict]] = {}
    for alert in alerts:
        by_kind.setdefault(alert["kind"], []).append(alert)
    messages = {}
    for kind in ("stale_backup", "drift", "restore_test", "offnode", "expiry"):
        rows = by_kind.get(kind) or []
        if not rows:
            messages[kind] = ("up", "ok")
        else:
            messages[kind] = ("down", rows[0]["detail"])
    return messages
