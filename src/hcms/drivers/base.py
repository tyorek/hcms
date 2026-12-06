from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


class DriverError(RuntimeError):
    pass


class SafetyError(DriverError):
    """Raised when a write would bypass the restore safety model."""


@dataclass
class DeviceCtx:
    id: str
    name: str
    device_type: str
    address: str
    port: int
    meta: dict[str, Any]
    secret_ref: str = "sim:local"


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    blocking: bool = True

    def to_dict(self) -> dict:
        return {"name": self.name, "ok": self.ok, "detail": self.detail, "blocking": self.blocking}


@dataclass
class BackupPayload:
    files: dict[str, bytes]
    metadata: dict[str, Any] = field(default_factory=dict)
    sensitive: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass
class RestorePlan:
    checks: list[Check]
    diffs: list[dict]
    warnings: list[str]
    executable: bool
    confirm_phrase: str
    summary: str
    runbook: str | None = None
    already_applied: bool = False

    def to_dict(self) -> dict:
        blocking_failed = any((not item.ok) and item.blocking for item in self.checks)
        return {
            "checks": [item.to_dict() for item in self.checks],
            "diffs": self.diffs,
            "warnings": self.warnings,
            "executable": self.executable and not blocking_failed,
            "confirm_phrase": self.confirm_phrase,
            "summary": self.summary,
            "runbook": self.runbook,
            "already_applied": self.already_applied,
            "blocking_failed": blocking_failed,
        }


@dataclass
class ApplyResult:
    ok: bool
    changed: bool
    rolled_back: bool
    message: str
    details: dict[str, Any] = field(default_factory=dict)


def blocking_failed(checks: list[Check]) -> bool:
    return any((not item.ok) and item.blocking for item in checks)
