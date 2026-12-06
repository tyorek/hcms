from __future__ import annotations

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from sqlalchemy import select

from hcms.config import get_settings
from hcms.db import session_scope
from hcms.models import Device
from hcms.queue import queue_job

_scheduler: AsyncIOScheduler | None = None


async def _enqueue(kind: str, action: str) -> None:
    from hcms.runner import get_runner

    async with session_scope() as session:
        job = await queue_job(
            session,
            kind=kind,
            device_id=None,
            actor="scheduler",
            payload={},
            dry_run=False,
            source_ip="scheduler",
            action=action,
        )
        await session.commit()
        job_id = job.id
    await get_runner().submit(job_id)


async def scheduled_offnode() -> None:
    await _enqueue("offnode", "offnode.requested")


async def scheduled_restore_test() -> None:
    await _enqueue("restore_test", "restore_test.requested")


async def scheduled_backup(device_id: str) -> None:
    from hcms.runner import get_runner

    async with session_scope() as session:
        device = await session.get(Device, device_id)
        if device is None or device.deleted_at is not None or not device.enabled or not device.schedule_enabled:
            return
        job = await queue_job(
            session,
            kind="backup",
            device_id=device.id,
            actor="scheduler",
            payload={"sensitive": False, "reason": "schedule"},
            dry_run=False,
            source_ip="scheduler",
            action="backup.requested",
        )
        await session.commit()
        job_id = job.id
    await get_runner().submit(job_id)


def _configure(scheduler: AsyncIOScheduler, device_id: str, cron: str | None, enabled: bool) -> None:
    job_id = f"backup-{device_id}"
    existing = scheduler.get_job(job_id)
    if enabled and cron:
        scheduler.add_job(
            scheduled_backup,
            CronTrigger.from_crontab(cron),
            args=[device_id],
            id=job_id,
            replace_existing=True,
            coalesce=True,
            max_instances=1,
        )
    elif existing is not None:
        scheduler.remove_job(job_id)


def configure_device(device_id: str, cron: str | None, enabled: bool) -> None:
    if _scheduler is None:
        return
    _configure(_scheduler, device_id, cron, enabled)


async def start_scheduler() -> AsyncIOScheduler:
    global _scheduler
    scheduler = AsyncIOScheduler()
    async with session_scope() as session:
        rows = (await session.execute(select(Device).where(Device.deleted_at.is_(None)))).scalars().all()
        snapshot = [(row.id, row.schedule_cron, row.schedule_enabled and row.enabled) for row in rows]
    for device_id, cron, enabled in snapshot:
        _configure(scheduler, device_id, cron, enabled)
    settings = get_settings()
    scheduler.add_job(
        scheduled_offnode,
        CronTrigger.from_crontab(settings.offnode_cron),
        id="offnode-copy",
        replace_existing=True,
        coalesce=True,
        max_instances=1,
    )
    scheduler.add_job(
        scheduled_restore_test,
        CronTrigger.from_crontab(settings.restore_test_cron),
        id="restore-test",
        replace_existing=True,
        coalesce=True,
        max_instances=1,
    )
    scheduler.start()
    _scheduler = scheduler
    return scheduler


def shutdown_scheduler() -> None:
    global _scheduler
    if _scheduler is not None:
        _scheduler.shutdown(wait=False)
        _scheduler = None
