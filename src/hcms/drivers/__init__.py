from __future__ import annotations

from hcms.drivers.addc import AdDcDriver
from hcms.drivers.base import DriverError
from hcms.drivers.linux import LinuxDriver
from hcms.drivers.mikrotik import MikroTikDriver
from hcms.drivers.opnsense import OpnSenseDriver
from hcms.drivers.proxmox import ProxmoxDriver
from hcms.drivers.technitium import TechnitiumDriver
from hcms.drivers.unbound import UnboundDriver

_DRIVERS = {
    "mikrotik": MikroTikDriver(),
    "ad_dc": AdDcDriver(),
    "technitium": TechnitiumDriver(),
    "unbound": UnboundDriver(),
    "linux": LinuxDriver(),
    "proxmox": ProxmoxDriver(),
    "opnsense": OpnSenseDriver(),
}


def get_driver(device_type: str):
    try:
        return _DRIVERS[device_type]
    except KeyError as exc:
        raise DriverError(f"unknown device type {device_type}") from exc
