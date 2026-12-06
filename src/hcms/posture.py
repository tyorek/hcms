"""Dashboard posture: off-node copy, restore tests, drift, stale backups, expiry."""

from __future__ import annotations

from sqlalchemy import select

from hcms.alerts import collect_alerts, kuma_messages
from hcms.config import get_settings
from hcms.models import Backup, ComplianceResult, Device, Job
from hcms.util import aware, iso, loads, utcnow


async def build_posture(session) -> dict:
    settings = get_settings()
    now = utcnow()
    rows = (await session.execute(select(Device).where(Device.deleted_at.is_(None)).order_by(Device.name))).scalars().all()
    ids = [row.id for row in rows]
    latest_backup: dict[str, Backup] = {}
    if ids:
        backups = (
            await session.execute(select(Backup).where(Backup.device_id.in_(ids)).order_by(Backup.created_at.desc()))
        ).scalars().all()
        for item in backups:
            latest_backup.setdefault(item.device_id, item)
    states: dict[str, str] = {}
    if ids:
        compliance = (
            await session.execute(
                select(ComplianceResult).where(ComplianceResult.device_id.in_(ids)).order_by(ComplianceResult.created_at.desc())
            )
        ).scalars().all()
        for item in compliance:
            states.setdefault(item.device_id, item.status)
    slim = []
    for row in rows:
        meta = loads(row.meta_json, {})
        backup = latest_backup.get(row.id)
        slim.append(
            {
                "name": row.name,
                "device_type": row.device_type,
                "enabled": row.enabled,
                "schedule_enabled": row.schedule_enabled,
                "last_backup_at": aware(backup.created_at) if backup else None,
                "baseline_backup_id": row.baseline_backup_id,
                "compliance_status": states.get(row.id, "unknown"),
                "expiries": meta.get("expiries") or [],
            }
        )
    offnode = await session.scalar(select(Job).where(Job.kind == "offnode").order_by(Job.created_at.desc()).limit(1))
    restore = await session.scalar(select(Job).where(Job.kind == "restore_test").order_by(Job.created_at.desc()).limit(1))
    off_ok = None if offnode is None else offnode.status == "succeeded"
    restore_ok = None if restore is None else restore.status == "succeeded"
    alerts = collect_alerts(
        slim,
        now=now,
        stale_hours=settings.backup_stale_hours,
        restore_ok=restore_ok,
        offnode_ok=off_ok,
        offnode_configured=bool(settings.offnode_target),
    )
    return {
        "generated_at": iso(now),
        "stale_hours": settings.backup_stale_hours,
        "offnode": {
            "configured": bool(settings.offnode_target),
            "target_kind": (settings.offnode_target.split(":", 1)[0] if settings.offnode_target else ""),
            "ok": off_ok,
            "detail": offnode.message if offnode else "not run",
            "cron": settings.offnode_cron,
        },
        "restore_test": {
            "ok": restore_ok,
            "detail": restore.message if restore else "not run",
            "cron": settings.restore_test_cron,
        },
        "alerts": alerts,
        "kuma": kuma_messages(alerts),
    }
