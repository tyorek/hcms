from __future__ import annotations

from typing import Any

import yaml
from apscheduler.triggers.cron import CronTrigger

from hcms.util import FORBIDDEN_META_KEYS, NAME_RE, SECRET_REF_RE, dumps, valid_host

DEVICE_TYPES = ("mikrotik", "ad_dc", "technitium", "unbound", "linux", "proxmox", "opnsense")
BACKUP_TYPES = ("mikrotik", "ad_dc", "technitium", "unbound", "linux", "proxmox", "opnsense")
DEFAULT_PORTS = {
    "mikrotik": 22,
    "ad_dc": 5986,
    "technitium": 5380,
    "unbound": 22,
    "linux": 22,
    "proxmox": 22,
    "opnsense": 443,
}
SCOPES = {
    "mikrotik": {"rsc", "binary"},
    "ad_dc": {"gpo", "dns", "system_state"},
    "technitium": {"settings"},
    "unbound": {"config"},
    "linux": {"config"},
    "proxmox": {"config"},
    "opnsense": {"config"},
}


def is_backup_capable(device_type: str) -> bool:
    return device_type in BACKUP_TYPES


class InventoryError(ValueError):
    pass


def validate_cron(expression: str | None) -> str | None:
    if expression is None or expression == "":
        return None
    parts = expression.split()
    if len(parts) != 5:
        raise InventoryError("schedule must be a 5-field cron expression")
    try:
        CronTrigger.from_crontab(expression)
    except ValueError as exc:
        raise InventoryError("schedule is not a valid cron expression") from exc
    return expression


def clean_metadata(metadata: Any) -> dict:
    if metadata is None:
        return {}
    if not isinstance(metadata, dict):
        raise InventoryError("metadata must be an object")
    for key in metadata:
        if str(key).lower() in FORBIDDEN_META_KEYS:
            raise InventoryError(f"put {key} in a secret_ref, not in metadata")
    encoded = dumps(metadata)
    if len(encoded) > 16000:
        raise InventoryError("metadata is too large")
    if "PRIVATE KEY" in encoded or "BEGIN " in encoded:
        raise InventoryError("metadata looks like it contains key material")
    return metadata


def normalize_device(raw: dict, *, existing_type: str | None = None) -> dict:
    if not isinstance(raw, dict):
        raise InventoryError("device entry must be a mapping")
    name = str(raw.get("name") or "")
    if not NAME_RE.match(name):
        raise InventoryError(f"invalid device name {name!r}")
    device_type = str(raw.get("type") or raw.get("device_type") or existing_type or "")
    if device_type not in DEVICE_TYPES:
        raise InventoryError(f"{name}: type must be one of {', '.join(DEVICE_TYPES)}")
    if existing_type and device_type != existing_type:
        raise InventoryError(f"{name}: device type cannot be changed")
    address = str(raw.get("address") or "")
    if not valid_host(address):
        raise InventoryError(f"{name}: address must be a hostname or IPv4 address")
    port = raw.get("port")
    if port is None:
        port = DEFAULT_PORTS[device_type]
    try:
        port = int(port)
    except (TypeError, ValueError) as exc:
        raise InventoryError(f"{name}: port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise InventoryError(f"{name}: port is out of range")
    secret_ref = str(raw.get("secret_ref") or "")
    if not SECRET_REF_RE.match(secret_ref):
        raise InventoryError(f"{name}: secret_ref must look like env:NAME, file:NAME, or sim:local")
    schedule = validate_cron(raw.get("schedule") or raw.get("schedule_cron"))
    schedule_enabled = bool(raw.get("schedule_enabled", bool(schedule)))
    metadata = clean_metadata(raw.get("metadata") if "metadata" in raw else raw.get("meta"))
    if "todo" in raw and raw.get("todo") is not None:
        todo = raw.get("todo")
        if not isinstance(todo, list) or not all(isinstance(item, str) and item.strip() for item in todo):
            raise InventoryError(f"{name}: todo must be a list of steps")
        metadata = {**metadata, "todo": [item.strip() for item in todo]}
    return {
        "name": name,
        "device_type": device_type,
        "address": address,
        "port": port,
        "secret_ref": secret_ref,
        "schedule_cron": schedule,
        "schedule_enabled": schedule_enabled,
        "metadata": metadata,
    }


def parse_inventory(text: str) -> list[dict]:
    try:
        loaded = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise InventoryError("inventory YAML could not be parsed") from exc
    if not isinstance(loaded, dict) or not isinstance(loaded.get("devices"), list):
        raise InventoryError("inventory must contain a devices list")
    return [normalize_device(item) for item in loaded["devices"]]
