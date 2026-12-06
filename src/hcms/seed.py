from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path

from sqlalchemy import select

from hcms.config import get_settings
from hcms.db import session_scope
from hcms.inventory import InventoryError
from hcms.models import Device, User
from hcms.security import check_password_policy, hash_password, new_id
from hcms.util import dumps, utcnow

SIM_DEVICES = [
    ("rb5009", "mikrotik", "rb5009.example.invalid", 22, "15 2 * * *", []),
    ("dc01", "ad_dc", "dc01.example.invalid", 5986, "45 2 * * *", []),
    ("dc02", "ad_dc", "dc02.example.invalid", 5986, "15 3 * * *", []),
    ("tech-1", "technitium", "tech-1.example.invalid", 5380, "30 3 * * *", []),
    ("tech-2", "technitium", "tech-2.example.invalid", 5380, "40 3 * * *", []),
    ("rec-1", "unbound", "rec-1.example.invalid", 22, "0 4 * * *", []),
    ("rec-2", "unbound", "rec-2.example.invalid", 22, "10 4 * * *", []),
    ("rec-3", "unbound", "rec-3.example.invalid", 22, "20 4 * * *", []),
    ("rec-4", "unbound", "rec-4.example.invalid", 22, "30 4 * * *", []),
    ("lab-hypervisor", "linux", "lab-hypervisor.example.invalid", 22, None, ["install the automation key"]),
    ("lab-monitor", "linux", "lab-monitor.example.invalid", 22, None, ["install the automation key"]),
    ("lab-agents", "linux", "lab-agents.example.invalid", 22, None, ["install the automation key"]),
    ("lab-status", "linux", "lab-status.example.invalid", 22, None, ["confirm the guest OS, then install the key"]),
    ("lab-board", "linux", "lab-board.example.invalid", 22, None, ["install the automation key"]),
    ("lab-logs", "linux", "lab-logs.example.invalid", 22, None, ["install the automation key"]),
    ("lab-nas", "linux", "lab-nas.example.invalid", 22, None, ["install the automation key"]),
    ("lab-proxy", "linux", "lab-proxy.example.invalid", 22, None, ["allow SSH from this node, then install the key"]),
    ("lab-share", "linux", "lab-share.example.invalid", 22, None, ["confirm the guest OS, then install the key"]),
    ("lab-packages", "linux", "lab-packages.example.invalid", 22, None, ["address not confirmed"]),
    ("lab-pve", "proxmox", "lab-pve.example.invalid", 22, "50 3 * * *", []),
    ("lab-edge", "opnsense", "lab-edge.example.invalid", 443, "55 3 * * *", ["create the API key and secret ref"]),
]


async def ensure_admin() -> None:
    settings = get_settings()
    async with session_scope() as session:
        user = await session.scalar(select(User).where(User.username == settings.admin_user))
        if user and settings.admin_password_reset and settings.admin_password:
            problem = check_password_policy(settings.admin_password)
            if problem:
                raise RuntimeError(problem)
            user.password_hash = hash_password(settings.admin_password)
            user.role = "admin"
            user.disabled = False
            user.auth_source = "local"
            user.token_version += 1
            await session.commit()
            return
        if user:
            return
        password = settings.admin_password
        if not password:
            password = secrets.token_urlsafe(18)
            path = Path(settings.data_dir) / "initial-admin-password"
            path.write_text(password + "\n", encoding="utf-8")
            os.chmod(path, 0o600)
        else:
            problem = check_password_policy(password)
            if problem:
                raise RuntimeError(problem)
        session.add(
            User(
                id=new_id(),
                username=settings.admin_user,
                password_hash=hash_password(password),
                role="admin",
                auth_source="local",
            )
        )
        await session.commit()


async def seed_simulators() -> None:
    async with session_scope() as session:
        existing = await session.scalar(select(Device.id).limit(1))
        if existing:
            return
        for name, device_type, address, port, cron, todo in SIM_DEVICES:
            meta: dict = {"simulate": True}
            if todo:
                meta["todo"] = todo
            if device_type == "linux":
                meta["upgrade"] = name not in {"lab-hypervisor", "lab-nas"}
            if name == "rec-1":
                meta["expiries"] = [
                    {"name": "dot-cert", "kind": "cert", "not_after": (utcnow() + timedelta(days=6)).isoformat()}
                ]
            session.add(
                Device(
                    id=new_id(),
                    name=name,
                    device_type=device_type,
                    address=address,
                    port=port,
                    secret_ref="sim:local",
                    enabled=name != "lab-packages",
                    schedule_cron=cron,
                    schedule_enabled=bool(cron),
                    meta_json=dumps(meta),
                )
            )
        await session.commit()


async def upsert_devices(session, devices: list[dict]) -> dict:
    created = 0
    updated = 0
    for item in devices:
        row = await session.scalar(select(Device).where(Device.name == item["name"]))
        if row is None:
            session.add(
                Device(
                    id=new_id(),
                    name=item["name"],
                    device_type=item["device_type"],
                    address=item["address"],
                    port=item["port"],
                    secret_ref=item["secret_ref"],
                    schedule_cron=item["schedule_cron"],
                    schedule_enabled=item["schedule_enabled"],
                    meta_json=dumps(item["metadata"]),
                    enabled=True,
                )
            )
            created += 1
            continue
        if row.device_type != item["device_type"]:
            raise InventoryError(f"{item['name']}: device type cannot be changed")
        row.address = item["address"]
        row.port = item["port"]
        row.secret_ref = item["secret_ref"]
        row.schedule_cron = item["schedule_cron"]
        row.schedule_enabled = item["schedule_enabled"]
        row.meta_json = dumps(item["metadata"])
        row.deleted_at = None
        row.enabled = True
        row.updated_at = utcnow()
        updated += 1
    await session.flush()
    return {"created": created, "updated": updated}
