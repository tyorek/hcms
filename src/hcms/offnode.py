"""Encrypted restic copy of the local store to pibox.

The repo password is read from a file. It is never placed on the command line.
The target receives restic ciphertext only. A local file: target is for a
rehearsal; production uses sftp: or rest: on pibox.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


class OffnodeError(RuntimeError):
    pass


def repo_url(target: str) -> str:
    if target.startswith("file:"):
        path = target.split(":", 1)[1]
        if not path.startswith("/"):
            raise OffnodeError("file: target must be an absolute path")
        return path
    if target.startswith("sftp:") or target.startswith("rest:"):
        return target
    raise OffnodeError("off-node target must be sftp:, rest:, or file:")


def target_kind(target: str) -> str:
    if target.startswith("file:"):
        return "file"
    if target.startswith("sftp:"):
        return "sftp"
    if target.startswith("rest:"):
        return "rest"
    raise OffnodeError("off-node target must be sftp:, rest:, or file:")


def restic_env(password_file: Path) -> dict[str, str]:
    if not password_file.is_file():
        raise OffnodeError("restic password file is missing")
    secret = password_file.read_text(encoding="utf-8").strip()
    if len(secret) < 8:
        raise OffnodeError("restic password file is empty or too short")
    env = os.environ.copy()
    env.pop("RESTIC_PASSWORD", None)
    env["RESTIC_PASSWORD_FILE"] = str(password_file)
    return env


def _argv(repo: str, *args: str) -> list[str]:
    binary = os.environ.get("HCMS_RESTIC_BIN", "restic")
    return [binary, "-r", repo, *args]


def _run(argv: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    if any(arg.startswith("RESTIC_PASSWORD=") for arg in argv):
        raise OffnodeError("refusing to put the restic password on the command line")
    return subprocess.run(argv, env=env, capture_output=True, text=True, check=False)


def copy_store(
    store: Path,
    target: str,
    password_file: Path,
    *,
    keep_daily: int = 14,
    keep_weekly: int = 8,
    keep_monthly: int = 12,
) -> dict:
    """Backup, prune, and check. Raises if restic would create a plaintext repo."""
    if not store.is_dir():
        raise OffnodeError("backup store directory is missing")
    env = restic_env(password_file)
    repo = repo_url(target)
    kind = target_kind(target)
    probe = _run(_argv(repo, "snapshots", "--json"), env)
    if probe.returncode != 0:
        init = _run(_argv(repo, "init"), env)
        if init.returncode != 0:
            detail = (init.stderr or init.stdout or "restic init failed").strip()
            raise OffnodeError(detail)
    backed = _run(_argv(repo, "backup", str(store), "--tag", "hcms", "--host", "hcms"), env)
    if backed.returncode != 0:
        detail = (backed.stderr or backed.stdout or "restic backup failed").strip()
        raise OffnodeError(detail)
    forgotten = _run(
        _argv(
            repo,
            "forget",
            "--keep-daily",
            str(keep_daily),
            "--keep-weekly",
            str(keep_weekly),
            "--keep-monthly",
            str(keep_monthly),
            "--prune",
        ),
        env,
    )
    if forgotten.returncode != 0:
        detail = (forgotten.stderr or forgotten.stdout or "restic forget failed").strip()
        raise OffnodeError(detail)
    checked = _run(_argv(repo, "check"), env)
    if checked.returncode != 0:
        detail = (checked.stderr or checked.stdout or "restic check failed").strip()
        raise OffnodeError(detail)
    if kind == "file":
        _reject_plaintext(Path(repo), store)
    return {
        "tool": "restic",
        "target_kind": kind,
        "verified": True,
        "keep_daily": keep_daily,
        "keep_weekly": keep_weekly,
        "keep_monthly": keep_monthly,
    }


def _reject_plaintext(repo: Path, store: Path) -> None:
    """The restic repo must not contain a source file's bytes in the clear."""
    needles = []
    for path in store.rglob("*"):
        if not path.is_file():
            continue
        data = path.read_bytes()
        if len(data) >= 12:
            needles.append(data[:48])
        if len(needles) >= 8:
            break
    if not needles:
        return
    for path in repo.rglob("*"):
        if not path.is_file():
            continue
        blob = path.read_bytes()
        for needle in needles:
            if needle in blob:
                raise OffnodeError(f"plaintext from the store was written into the restic repo at {path.name}")
