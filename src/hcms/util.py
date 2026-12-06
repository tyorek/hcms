from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

HOST_RE = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}"
    r"|localhost"
    r"|[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)$"
)
SECRET_REF_RE = re.compile(r"^(?:(?:env|file):[A-Za-z0-9_.:-]{1,180}|sim:local)$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
PROBE_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")

FORBIDDEN_META_KEYS = {
    "password",
    "passwd",
    "token",
    "api_token",
    "private_key",
    "secret",
    "bind_password",
    "community",
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), default=str, sort_keys=True)


def loads(text: str | None, default: Any) -> Any:
    if not text:
        return default
    return json.loads(text)


def valid_host(value: str) -> bool:
    return bool(value) and len(value) <= 253 and bool(HOST_RE.match(value))


def confirm_phrase(
    action: str,
    device_name: str,
    *,
    scope: str | None = None,
    count: int | None = None,
) -> str:
    if action == "restore":
        if scope == "binary":
            return f"RESTORE BINARY {device_name}"
        if scope == "auth":
            return f"RESTORE AUTH {device_name}"
        return f"RESTORE {device_name}"
    if action == "upgrade":
        if count and count > 1:
            return f"UPGRADE {count} DEVICES"
        return f"UPGRADE {device_name}"
    raise ValueError(f"unknown confirm action {action}")
