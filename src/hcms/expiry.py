"""Certificate and token expiry. Dates come from PEM files or inventory metadata."""

from __future__ import annotations

import fnmatch
import subprocess
from datetime import datetime, timezone

from hcms.util import aware


def parse_not_after(pem: bytes) -> datetime | None:
    if b"BEGIN CERTIFICATE" not in pem:
        return None
    try:
        result = subprocess.run(
            ["openssl", "x509", "-noout", "-enddate"],
            input=pem,
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    if result.returncode != 0:
        return None
    text = result.stdout.decode("utf-8", "replace").strip()
    if not text.startswith("notAfter="):
        return None
    raw = text.split("=", 1)[1].strip()
    try:
        parsed = datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z")
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc)


def ignore_patterns(raw: str | None) -> list[str]:
    return [p.strip() for p in (raw or "").split(",") if p.strip()]


def ignored(name: str | None, patterns: list[str]) -> bool:
    """True when a backed-up certificate path matches an HCMS_EXPIRY_IGNORE pattern (docs/adr/0022)."""
    return bool(name) and any(fnmatch.fnmatch(str(name).lstrip("/"), p.lstrip("/")) for p in patterns)


def scan_files(files: dict[str, bytes], ignore: list[str] | None = None) -> list[dict]:
    found = []
    for path, data in sorted(files.items()):
        if ignored(path, ignore or []):
            continue
        when = parse_not_after(data)
        if when is None:
            continue
        found.append({"name": path, "kind": "cert", "not_after": when.isoformat()})
    return found


def days_until(not_after: datetime, now: datetime) -> int:
    return (aware(not_after).date() - aware(now).date()).days


def bucket(days: int) -> str | None:
    """Alert bucket. The tighter window wins."""
    if days <= 7:
        return "7"
    if days <= 30:
        return "30"
    return None


def nearest(items: list[dict], now: datetime) -> dict | None:
    best: dict | None = None
    best_days: int | None = None
    for item in items:
        raw = item.get("not_after")
        if not raw:
            continue
        try:
            when = datetime.fromisoformat(str(raw))
        except ValueError:
            continue
        remaining = days_until(when, now)
        if best_days is None or remaining < best_days:
            best_days = remaining
            best = {
                "name": item.get("name") or item.get("kind") or "expiry",
                "kind": item.get("kind") or "cert",
                "not_after": aware(when).isoformat(),
                "days": remaining,
                "bucket": bucket(remaining),
            }
    return best
