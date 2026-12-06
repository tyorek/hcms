"""OPNsense maintenance windows keep the pre-change backup and the final one."""

from __future__ import annotations

from sqlalchemy import select

from hcms.models import Backup
from hcms.util import loads


def window_of(row: Backup) -> tuple[str, str] | None:
    meta = loads(row.manifest_json, {}).get("metadata") or {}
    ident = str(meta.get("maintenance_id") or "")
    role = str(meta.get("maintenance_role") or "")
    if not ident or role not in {"pre", "interim", "final"}:
        return None
    return ident, role


async def prune_window(session, device_id: str, maintenance_id: str) -> list[str]:
    rows = (
        await session.execute(select(Backup).where(Backup.device_id == device_id).order_by(Backup.created_at.asc()))
    ).scalars().all()
    window = []
    for row in rows:
        parsed = window_of(row)
        if parsed and parsed[0] == maintenance_id:
            window.append((row, parsed[1]))
    if not any(role == "final" for _row, role in window):
        return []
    pre = next((row for row, role in window if role == "pre"), None)
    if pre is None:
        pre = window[0][0]
    final = [row for row, role in window if role == "final"][-1]
    keep = {pre.id, final.id}
    removed = []
    for row, _role in window:
        if row.id in keep:
            continue
        await session.delete(row)
        removed.append(row.id)
    return removed
