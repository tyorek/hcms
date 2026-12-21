"""Read-only audit-event listing for one device (/isaac backup attribution, ADR 0008 decision 11).

Lists audit_events rows that belong to one device, strictly read-only, with details reduced to
flat, short, redacted scalars. Never returns source_ip, secrets, or config/file contents.
"""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from hcms.integrity import _open_ro_db
from hcms.redact import redact

DEFAULT_SINCE_HOURS = 48
DEFAULT_LIMIT = 200
MAX_LIMIT = 500
MAX_STRING = 120
MAX_LIST = 10
_DROP_KEY_PARTS = ("token", "secret", "password", "key", "hash", "authorization")
# Detail keys whose values are (or may hold) config or file contents.
_CONTENT_KEYS = {
    "content", "contents", "config", "configuration", "body", "data", "diff", "diffs",
    "patch", "raw", "text", "file", "files", "file_content", "file_contents", "before", "after",
}


def _base(device: str = "", since: str = "") -> dict[str, Any]:
    return {"device": device, "since": since, "events": [], "truncated": False}


def _fail(report: dict[str, Any], note: str) -> tuple[dict[str, Any], int]:
    report.setdefault("notes", []).append(note)
    return report, 1


def _parse_iso(raw: Any) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00").replace("z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _utc_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _drop_key(key: str) -> bool:
    lowered = key.lower()
    if any(part in lowered for part in _DROP_KEY_PARTS):
        return True
    return any(seg in _CONTENT_KEYS for seg in re.split(r"[.\[\]]+", lowered) if seg)


def _scalar(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)[:MAX_STRING]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact(str(value))[:MAX_STRING]


def flatten_detail(detail: Any) -> dict[str, Any]:
    """Reduce a decoded detail_json to a flat dict of short redacted scalars (lists <= 10)."""
    out: dict[str, Any] = {}

    def walk(value: Any, prefix: str) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                name = f"{prefix}.{key}" if prefix else str(key)
                if _drop_key(str(key)) or _drop_key(name):
                    continue
                walk(item, name)
        elif isinstance(value, list):
            if not prefix:
                return
            items = []
            for item in value[:MAX_LIST]:
                if isinstance(item, (dict, list)):
                    items.append(redact(json.dumps(_strip(item), default=str, sort_keys=True))[:MAX_STRING])
                else:
                    items.append(_scalar(item))
            out[prefix] = items
        elif prefix:
            if not _drop_key(prefix):
                out[prefix] = _scalar(value)
        else:
            out["value"] = _scalar(value)

    if isinstance(detail, dict):
        walk(detail, "")
    elif detail not in (None, {}, "", []):
        walk({"value": detail}, "")
    return out


def _strip(value: Any) -> Any:
    """Drop sensitive/content keys inside nested structures before serialising them."""
    if isinstance(value, dict):
        return {k: _strip(v) for k, v in value.items() if not _drop_key(str(k))}
    if isinstance(value, list):
        return [_strip(v) for v in value[:MAX_LIST]]
    return _scalar(value)


def _json_names_device(value: Any, wanted: set[str]) -> bool:
    """True if any scalar JSON value (recursively) equals the device id or name exactly."""
    if isinstance(value, dict):
        return any(_json_names_device(v, wanted) for v in value.values())
    if isinstance(value, list):
        return any(_json_names_device(v, wanted) for v in value)
    if isinstance(value, str):
        return value in wanted
    return False


def _normalize_limit(limit: Any) -> tuple[int | None, str | None]:
    if limit is None or limit == "":
        return DEFAULT_LIMIT, None
    try:
        n = int(str(limit))
    except ValueError:
        return None, f"invalid --limit: {str(limit)[:20]}"
    if n < 1:
        return None, "invalid --limit: must be at least 1"
    return min(n, MAX_LIMIT), None


def audit_events(
    data_dir: str | Path,
    device: str,
    since: str | None = None,
    until: str | None = None,
    limit: Any = None,
) -> tuple[dict[str, Any], int]:
    """Return (report, exit_code): 0 = ok, 1 = could not run. Strictly read-only."""
    report = _base(device=device)
    now = datetime.now(timezone.utc)

    if since:
        since_dt = _parse_iso(since)
        if since_dt is None:
            return _fail(report, "invalid --since: expected ISO-8601 timestamp")
    else:
        since_dt = now - timedelta(hours=DEFAULT_SINCE_HOURS)
    report["since"] = _utc_iso(since_dt)

    until_dt = None
    if until:
        until_dt = _parse_iso(until)
        if until_dt is None:
            return _fail(report, "invalid --until: expected ISO-8601 timestamp")

    max_rows, err = _normalize_limit(limit)
    if err:
        return _fail(report, err)
    assert max_rows is not None

    db_path = Path(data_dir) / "hcms.db"
    if not db_path.is_file():
        return _fail(report, f"database not found at {db_path}")
    try:
        conn = _open_ro_db(db_path)
    except sqlite3.Error as exc:
        return _fail(report, f"cannot open database read-only: {type(exc).__name__}")

    try:
        device_row = conn.execute(
            "SELECT id, name FROM devices WHERE (name = ? OR id = ?) AND deleted_at IS NULL LIMIT 1",
            (device, device),
        ).fetchone()
        if device_row is None:
            return _fail(report, f"device not found: {device}")
        device_id = str(device_row["id"])
        device_name = str(device_row["name"])
        report["device"] = device_name

        backup_ids = {
            str(r["id"]) for r in conn.execute("SELECT id FROM backups WHERE device_id = ?", (device_id,))
        }
        wanted = {device_id, device_name}
        matched: list[tuple[datetime, int, dict[str, Any]]] = []
        for row in conn.execute(
            "SELECT id, created_at, actor, action, target_type, target_id, detail_json FROM audit_events"
        ):
            created = _parse_iso(row["created_at"])
            if created is None or created < since_dt:
                continue
            if until_dt is not None and created > until_dt:
                continue
            target_type = str(row["target_type"] or "")
            target_id = str(row["target_id"] or "")
            hit = (target_type == "device" and target_id == device_id) or target_id in backup_ids
            detail: Any = None
            raw = row["detail_json"]
            if raw:
                try:
                    detail = json.loads(raw)
                except (ValueError, TypeError):
                    detail = None
            if not hit and detail is not None:
                hit = _json_names_device(detail, wanted)
            if not hit:
                continue
            matched.append(
                (
                    created,
                    int(row["id"]),
                    {
                        "created_at": _utc_iso(created),
                        "actor": _scalar(str(row["actor"] or "")),
                        "action": _scalar(str(row["action"] or "")),
                        "target_type": _scalar(target_type),
                        "target_id": _scalar(target_id),
                        "detail": flatten_detail(detail) if detail is not None else {},
                    },
                )
            )
        matched.sort(key=lambda item: (item[0], item[1]), reverse=True)
        report["events"] = [item[2] for item in matched[:max_rows]]
        report["truncated"] = len(matched) > max_rows
        return report, 0
    except sqlite3.Error as exc:
        return _fail(report, f"database read error: {type(exc).__name__}")
    finally:
        conn.close()
