from __future__ import annotations

from hcms.models import AuditEvent, Job
from hcms.redact import redact_obj
from hcms.security import new_id
from hcms.util import dumps


async def queue_job(
    session,
    *,
    kind: str,
    device_id: str | None,
    actor: str,
    payload: dict,
    dry_run: bool,
    source_ip: str,
    action: str,
) -> Job:
    job = Job(
        id=new_id(),
        kind=kind,
        device_id=device_id,
        status="queued",
        dry_run=dry_run,
        payload_json=dumps(payload),
        created_by=actor,
        message="queued",
    )
    session.add(job)
    session.add(
        AuditEvent(
            actor=actor,
            action=action,
            target_type="job",
            target_id=job.id,
            detail_json=dumps(redact_obj({"kind": kind, "device_id": device_id, "dry_run": dry_run})),
            source_ip=source_ip,
        )
    )
    await session.flush()
    return job
