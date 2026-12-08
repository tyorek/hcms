from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

from hcms.config import get_settings
from hcms.util import dumps, utcnow

GIT_SKIP_SUFFIXES = (".backup", ".zip", ".pfx", ".pem", ".key")


def _path_has_git_dir(path: str) -> bool:
    """True when a collected path would write a nested .git directory into history."""
    return any(part == ".git" for part in path.replace(chr(92), "/").split("/"))


def content_hash(files: dict[str, bytes]) -> str:
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.encode("utf-8"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(files[path]).digest())
        digest.update(b"\0")
    return digest.hexdigest()


def file_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_binary(data: bytes) -> bool:
    return b"\0" in data[:1024]


def is_secret_material(path: str, data: bytes) -> bool:
    lowered = path.lower()
    if lowered.endswith((".key", ".pem", ".pfx")):
        return True
    if b"PRIVATE KEY" in data[:4096] or b"PRIVATE KEY" in data[-4096:]:
        return True
    return False


def _blob_path(root: Path, digest: str) -> Path:
    return root / "blobs" / digest[:2] / digest[2:4] / digest


def write_blob(root: Path, data: bytes) -> str:
    digest = file_sha256(data)
    path = _blob_path(root, digest)
    if path.exists():
        return digest
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(data)
    os.chmod(tmp, 0o640)
    tmp.replace(path)
    return digest


def read_blob(root: Path, digest: str) -> bytes:
    path = _blob_path(root, digest)
    if not path.exists():
        raise FileNotFoundError(digest)
    return path.read_bytes()


def verify_tree(root: Path, manifest: dict) -> list[str]:
    errors: list[str] = []
    files: dict[str, bytes] = {}
    for item in manifest.get("files", []):
        try:
            data = read_blob(root, item["sha256"])
        except FileNotFoundError:
            errors.append(f"missing blob {item['path']}")
            continue
        if file_sha256(data) != item["sha256"]:
            errors.append(f"hash mismatch {item['path']}")
        if len(data) != item["size"]:
            errors.append(f"size mismatch {item['path']}")
        files[item["path"]] = data
    if files and content_hash(files) != manifest.get("content_hash"):
        errors.append("manifest content hash does not match file set")
    return errors


def _git(history: Path, *args: str, text: bool = False, timeout: int = 120) -> subprocess.CompletedProcess:
    # The operator's global git config may sign commits or start fsmonitor.
    # The backup history repo must not block on either.
    # safe.directory=* covers a repo not owned by the current process (e.g. root vs hcms).
    cmd = [
        "git",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "safe.directory=*",
        "-c",
        "user.name=HCMS",
        "-c",
        "user.email=hcms@localhost",
        *args,
    ]
    return subprocess.run(cmd, cwd=history, check=True, capture_output=True, text=text, timeout=timeout)


def _history_commit(history: Path, message: str) -> None:
    git_dir = history / ".git"
    if not git_dir.exists():
        history.mkdir(parents=True, exist_ok=True)
        (history / ".gitignore").write_text("*.backup\n*.zip\n*.pfx\n*.pem\n*.key\n.git/\n", encoding="utf-8")
        _git(history, "init", "-b", "main")
    _git(history, "add", "-A", timeout=300)
    status = _git(history, "status", "--porcelain", text=True, timeout=300)
    if not status.stdout.strip():
        return
    _git(history, "commit", "-m", message, text=True, timeout=300)


def _write_dated_tree(
    root: Path,
    *,
    device_name: str,
    when: datetime,
    digest: str,
    unique: str,
    files: dict[str, bytes],
    manifest: dict,
) -> str:
    del digest
    stamp = when.strftime("%H%M%S")
    rel = Path("tree") / when.strftime("%Y") / when.strftime("%m") / when.strftime("%d") / device_name / f"{stamp}-{unique[:12]}"
    folder = root / rel
    folder.mkdir(parents=True, exist_ok=True)
    for path, data in files.items():
        if _path_has_git_dir(path):
            continue
        target = folder / path
        if path.endswith("/"):
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if is_binary(data) or path.endswith(GIT_SKIP_SUFFIXES) or len(data) > 1_000_000:
            pointer = target.with_suffix(target.suffix + ".sha256")
            pointer.write_text(f"{file_sha256(data)}  {len(data)} bytes\n", encoding="utf-8")
        else:
            target.write_bytes(data)
    (folder / "manifest.json").write_text(dumps(manifest), encoding="utf-8")
    return rel.as_posix()


def _write_history(root: Path, device_name: str, files: dict[str, bytes], manifest: dict, message: str) -> None:
    history = root / "history"
    device_dir = history / device_name
    device_dir.mkdir(parents=True, exist_ok=True)
    for path, data in files.items():
        if _path_has_git_dir(path):
            continue
        target = device_dir / path
        if path.endswith("/"):
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if is_secret_material(path, data) or path.endswith(GIT_SKIP_SUFFIXES) or is_binary(data):
            note = target.with_suffix(target.suffix + ".sha256")
            note.write_text(f"{file_sha256(data)}  {len(data)} bytes\n", encoding="utf-8")
            if target.exists() and target.is_file() and not str(target).endswith(".sha256"):
                target.unlink()
            continue
        target.write_bytes(data)
    (device_dir / "MANIFEST.json").write_text(dumps(manifest), encoding="utf-8")
    _history_commit(history, message)



def repair_nested_git_dirs(history: Path) -> list[str]:
    """Remove nested .git dirs (not the history repo itself) left by earlier collections."""
    removed: list[str] = []
    if not history.exists():
        return removed
    root_git = history / ".git"
    for dirpath, dirnames, _filenames in os.walk(history, topdown=True):
        if ".git" not in dirnames and ".git" not in _filenames:
            # a nested .git may be a file (gitlink)
            continue
        current = Path(dirpath) / ".git"
        if current.resolve() == root_git.resolve():
            dirnames[:] = [d for d in dirnames if d != ".git"]
            continue
        if current.is_dir():
            shutil.rmtree(current)
        elif current.is_file() or current.is_symlink():
            current.unlink()
        else:
            continue
        try:
            removed.append(str(current.relative_to(history)))
        except ValueError:
            removed.append(str(current))
        dirnames[:] = [d for d in dirnames if d != ".git"]
    gitignore = history / ".gitignore"
    if gitignore.exists():
        text = gitignore.read_text(encoding="utf-8")
        if ".git/" not in text.splitlines() and ".git/" not in text:
            gitignore.write_text(text.rstrip() + "\n.git/\n", encoding="utf-8")
    return removed


def backfill_history_commit(root: Path, message: str) -> list[str]:
    """Clean nested git metadata and commit whatever is already in the history tree."""
    history = root / "history"
    removed = repair_nested_git_dirs(history)
    _history_commit(history, message)
    return removed


async def persist_backup(
    *,
    device_name: str,
    device_type: str,
    backup_id: str,
    files: dict[str, bytes],
    metadata: dict,
    sensitive: bool,
    warnings: list[str],
) -> tuple[str, int, str, dict]:
    settings = get_settings()
    root = Path(settings.data_dir) / "store"
    root.mkdir(parents=True, exist_ok=True)
    when = utcnow()
    digest = content_hash(files)
    size = sum(len(data) for data in files.values())
    listed = []
    for path in sorted(files):
        data = files[path]
        listed.append(
            {
                "path": path,
                "sha256": write_blob(root, data),
                "size": len(data),
                "binary": is_binary(data) or path.endswith(GIT_SKIP_SUFFIXES),
                "secret": is_secret_material(path, data),
            }
        )
    manifest = {
        "id": backup_id,
        "device_name": device_name,
        "device_type": device_type,
        "created_at": when.isoformat(),
        "content_hash": digest,
        "sensitive": sensitive,
        "warnings": warnings,
        "metadata": metadata,
        "files": listed,
    }
    rel = await asyncio.to_thread(
        _write_dated_tree,
        root,
        device_name=device_name,
        when=when,
        digest=digest,
        unique=backup_id,
        files=files,
        manifest=manifest,
    )
    try:
        await asyncio.to_thread(
            _write_history,
            root,
            device_name,
            files,
            manifest,
            f"backup {device_name} {digest[:12]}",
        )
    except (OSError, subprocess.SubprocessError, TimeoutError) as exc:
        detail = ""
        if isinstance(exc, subprocess.CalledProcessError):
            err = exc.stderr if isinstance(exc.stderr, str) else (exc.stderr or b"").decode("utf-8", "replace")
            detail = (err or exc.stdout or str(exc)).strip().splitlines()[-1] if (err or exc.stdout) else str(exc)
        else:
            detail = str(exc)
        logging.getLogger("hcms").warning("git history commit failed: %s", detail or exc)
        suffix = f": {detail[:200]}" if detail else ""
        warnings.append("git history commit failed; blob store and dated tree were still written" + suffix)
    return digest, size, rel, manifest


def load_files(manifest: dict) -> dict[str, bytes]:
    root = Path(get_settings().data_dir) / "store"
    files: dict[str, bytes] = {}
    for item in manifest.get("files", []):
        data = read_blob(root, item["sha256"])
        if file_sha256(data) != item["sha256"]:
            raise RuntimeError(f"blob hash mismatch for {item['path']}")
        files[item["path"]] = data
    return files
