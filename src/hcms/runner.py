from __future__ import annotations

import asyncio

from sqlalchemy import select

from hcms.db import session_scope
from hcms.models import Job
from hcms.orchestrator import HANDLERS, audit, finish_job
from hcms.redact import redact
from hcms.util import utcnow

_runner: "JobRunner | None" = None


class JobRunner:
    def __init__(self) -> None:
        self.queue: asyncio.Queue[str] = asyncio.Queue()
        self._stop = False

    def stop(self) -> None:
        self._stop = True

    async def submit(self, job_id: str) -> None:
        await self.queue.put(job_id)

    async def recover(self) -> None:
        async with session_scope() as session:
            running = (await session.execute(select(Job).where(Job.status == "running"))).scalars().all()
            for job in running:
                job.status = "failed"
                job.message = "interrupted by process restart"
                job.finished_at = utcnow()
            queued = (
                await session.execute(select(Job).where(Job.status == "queued").order_by(Job.created_at))
            ).scalars().all()
            ids = [job.id for job in queued]
            await session.commit()
        for job_id in ids:
            await self.queue.put(job_id)

    async def loop(self) -> None:
        while not self._stop:
            job_id = await self.queue.get()
            try:
                await self.execute(job_id)
            finally:
                self.queue.task_done()

    async def execute(self, job_id: str) -> None:
        async with session_scope() as session:
            job = await session.get(Job, job_id)
            if job is None or job.status != "queued":
                return
            kind = job.kind
            job.status = "running"
            job.started_at = utcnow()
            job.progress = 5
            await session.commit()
        handler = HANDLERS.get(kind)
        if handler is None:
            await finish_job(job_id, "failed", f"unknown job kind {kind}", {})
            return
        try:
            await handler(job_id)
        except Exception as exc:
            async with session_scope() as session:
                current = await session.get(Job, job_id)
                if current is not None and current.status in {"succeeded", "failed", "cancelled"}:
                    return
            message = redact(f"{type(exc).__name__}: {exc}")
            await finish_job(job_id, "failed", message, {"error": message})
            await audit("worker", f"{kind}.failed", "job", job_id, {"error": message})


def set_runner(runner: JobRunner) -> None:
    global _runner
    _runner = runner


def get_runner() -> JobRunner:
    if _runner is None:
        raise RuntimeError("job runner is not started")
    return _runner
