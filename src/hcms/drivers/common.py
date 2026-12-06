from __future__ import annotations

import asyncio

from hcms.config import get_settings
from hcms.drivers.base import Check, DeviceCtx, DriverError
from hcms.drivers.simlab import SimNode


def is_simulated(device: DeviceCtx) -> bool:
    flag = device.meta.get("simulate")
    if flag is True:
        return True
    if flag is False:
        return False
    return get_settings().mode == "simulate"


def reject_live_injection(device: DeviceCtx) -> None:
    if device.meta.get("inject") and not is_simulated(device):
        raise DriverError("fault injection is only honored on a simulated device")


async def maybe_delay(device: DeviceCtx) -> None:
    if not is_simulated(device):
        return
    delay = device.meta.get("delay_ms")
    if delay:
        await asyncio.sleep(int(delay) / 1000)


def sim_health(device: DeviceCtx) -> Check:
    if device.meta.get("inject") == "health_fail":
        return Check("health", False, "injected health failure")
    return Check("health", True, f"{device.name} answered in the simulator")


def sim_upgrade(node: SimNode, *, dry_run: bool) -> dict:
    pending = int(node.facts.get("updates_pending") or 0)
    version = node.facts.get("version")
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "updates_pending": pending,
            "version": version,
            "runner": "simulator",
        }
    latest = node.facts.get("latest")
    if latest:
        node.facts["version"] = latest
    node.facts["updates_pending"] = 0
    return {
        "ok": True,
        "dry_run": False,
        "updates_pending": 0,
        "version": node.facts.get("version"),
        "runner": "simulator",
    }
