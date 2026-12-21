"""Read-only backup integrity verification (Part 1, lab-automation-plan ADR 0008 decision 11).

Checks a single device backup (latest by default, or a specific backup_id) without
modifying the database, store, or any files, and without ever logging or returning
config contents. Only file names, sizes, and hashes are reported.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import tarfile
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

from hcms.store import _path_has_git_dir

_CHUNK_SIZE = 65536
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ZIP_SUFFIXES = (".zip",)
_TAR_GZ_SUFFIXES = (".tar.gz", ".tgz")
_TAR_SUFFIXES = (".tar",)


def _base_report(device: str = "", backup_id: str = "") -> dict[str, Any]:
    return {
        "device": device,
        "backup_id": backup_id,
        "taken_at": "",
        "stored_sha256": "",
        "computed_sha256": "",
        "hash_ok": False,
        "archive_readable": False,
        "files_expected": 0,
        "files_found": 0,
        "missing": [],
        "unexpected": [],
        "ok": False,
        "notes": [],
    }


def _iso_timestamp(raw: Any) -> str:
    if not raw:
        return ""
    text = str(raw).strip()
    if not text:
        return ""
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.isoformat()
    except ValueError:
        return text


def _open_ro_db(db_path: Path) -> sqlite3.Connection:
    """Open SQLite strictly read-only. Falls back to immutable=1 on read-only WAL dirs."""
    encoded = quote(str(db_path.resolve()), safe="/:")
    try:
        conn = sqlite3.connect(f"file:{encoded}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        # Trigger a tiny read to verify WAL/shm access works under mode=ro.
        conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        return conn
    except sqlite3.OperationalError:
        conn = sqlite3.connect(f"file:{encoded}?mode=ro&immutable=1", uri=True)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        return conn


def _stream_blob(path: Path) -> tuple[bytes, str, int]:
    """Stream-read a blob to EOF, returning (raw_digest, hex_digest, byte_size)."""
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(_CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.digest(), h.hexdigest(), size


def _verify_embedded_archive(blob_path: Path, rel_path: str) -> str | None:
    """If rel_path is a zip or tar archive, list and stream-read every member to EOF.

    Returns None if ok (or not an archive), or a safe error string with no file contents.
    """
    lowered = rel_path.lower()
    if lowered.endswith(_ZIP_SUFFIXES):
        try:
            with zipfile.ZipFile(blob_path, "r") as zf:
                for info in zf.infolist():
                    with zf.open(info, "r") as member:
                        while member.read(_CHUNK_SIZE):
                            pass
            return None
        except (zipfile.BadZipFile, EOFError, zlib.error, RuntimeError, OSError) as exc:
            return f"archive unreadable ({rel_path}): {type(exc).__name__}"
    if lowered.endswith(_TAR_GZ_SUFFIXES) or lowered.endswith(_TAR_SUFFIXES):
        mode = "r:gz" if lowered.endswith(_TAR_GZ_SUFFIXES) else "r:"
        try:
            with tarfile.open(blob_path, mode) as tf:
                for member in tf.getmembers():
                    if member.isfile():
                        extracted = tf.extractfile(member)
                        if extracted is None:
                            return f"archive unreadable ({rel_path}): missing member stream"
                        with extracted:
                            while extracted.read(_CHUNK_SIZE):
                                pass
            return None
        except (tarfile.TarError, EOFError, zlib.error, OSError) as exc:
            return f"archive unreadable ({rel_path}): {type(exc).__name__}"
    return None


def _expected_tree_paths(manifest_files: list[dict[str, Any]]) -> set[str]:
    expected: set[str] = {"manifest.json"}
    for item in manifest_files:
        raw_path = str(item.get("path") or "").lstrip("/")
        if not raw_path or raw_path.endswith("/") or _path_has_git_dir(raw_path):
            continue
        expected.add(raw_path)
        p = Path(raw_path)
        pointer = p.with_suffix(p.suffix + ".sha256").as_posix()
        expected.add(pointer)
    return expected


def _find_unexpected_tree_files(store_root: Path, store_relpath: str, manifest_files: list[dict[str, Any]]) -> list[str]:
    if not store_relpath:
        return []
    rel = Path(store_relpath)
    if rel.is_absolute() or ".." in rel.parts:
        return []
    tree_dir = (store_root / rel).resolve()
    try:
        tree_dir.relative_to(store_root.resolve())
    except ValueError:
        return []
    if not tree_dir.is_dir():
        return []
    expected = _expected_tree_paths(manifest_files)
    unexpected: list[str] = []
    for dirpath, _dirnames, filenames in os.walk(tree_dir):
        for fname in filenames:
            full = Path(dirpath) / fname
            rel_posix = full.relative_to(tree_dir).as_posix()
            if rel_posix not in expected:
                unexpected.append(rel_posix)
    return sorted(unexpected)


# Device types whose backups are file trees where empty files are normal. Network device
# configs (opnsense, mikrotik, ...) stay strict: an empty config means a failed collection.
_EMPTY_FILE_OK_TYPES = frozenset({"linux", "proxmox"})  # the store collects both as file trees
_EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()


def _check_backup_row(
    store_root: Path,
    device_name: str,
    row: sqlite3.Row,
    device_type: str | None = None,
) -> tuple[dict[str, Any], int]:
    report = _base_report(device=device_name, backup_id=str(row["id"]))
    report["taken_at"] = _iso_timestamp(row["created_at"])
    stored_sha = str(row["content_hash"] or "")
    report["stored_sha256"] = stored_sha

    notes: list[str] = []
    missing: list[str] = []
    unexpected: list[str] = []
    hash_ok = True
    archive_readable = True
    manifest_error = False
    empty_regular_file = False

    # 1. Parse manifest from DB
    try:
        manifest = json.loads(row["manifest_json"] or "")
    except (ValueError, TypeError):
        manifest = None

    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
        manifest_error = True
        archive_readable = False
        hash_ok = False
        notes.append("database manifest_json is unreadable or corrupt")
        report.update(
            hash_ok=False,
            archive_readable=False,
            ok=False,
            notes=notes,
        )
        return report, 2

    if manifest.get("content_hash") != stored_sha:
        hash_ok = False
        notes.append("database manifest content_hash disagrees with backup row")

    # 2. Check dated-tree manifest.json if present
    store_relpath = str(row["store_relpath"] or "")
    if store_relpath and ".." not in Path(store_relpath).parts and not Path(store_relpath).is_absolute():
        tree_manifest_path = store_root / store_relpath / "manifest.json"
        if tree_manifest_path.exists():
            try:
                tree_manifest = json.loads(tree_manifest_path.read_text(encoding="utf-8"))
                if not isinstance(tree_manifest, dict):
                    raise ValueError("not a JSON object")
                if tree_manifest.get("content_hash") != stored_sha:
                    hash_ok = False
                    notes.append("dated tree manifest.json content_hash disagrees with database")
            except (OSError, ValueError):
                archive_readable = False
                manifest_error = True
                notes.append("dated tree manifest.json is unreadable or corrupt")

    manifest_files: list[dict[str, Any]] = manifest["files"]
    files_expected = len(manifest_files)
    files_found = 0
    found_digests: dict[str, bytes] = {}

    # 3. Verify every expected file's blob (readability, size, sha256, non-empty, embedded archives)
    for item in manifest_files:
        if not isinstance(item, dict):
            manifest_error = True
            archive_readable = False
            notes.append("manifest contains a non-object file entry")
            continue
        rel_path = str(item.get("path") or "")
        expected_sha = str(item.get("sha256") or "").lower()
        expected_size = item.get("size")

        if not rel_path or not _SHA256_RE.match(expected_sha):
            manifest_error = True
            archive_readable = False
            notes.append(f"invalid manifest entry for path {rel_path or '<empty>'}")
            continue

        blob_path = store_root / "blobs" / expected_sha[:2] / expected_sha[2:4] / expected_sha
        if not blob_path.is_file():
            missing.append(rel_path)
            continue

        try:
            raw_digest, actual_sha, actual_size = _stream_blob(blob_path)
        except OSError as exc:
            archive_readable = False
            notes.append(f"blob unreadable for {rel_path}: {type(exc).__name__}")
            continue

        files_found += 1
        found_digests[rel_path] = raw_digest

        if isinstance(expected_size, int) and actual_size != expected_size:
            hash_ok = False
            if actual_size < expected_size:
                archive_readable = False
            notes.append(f"size mismatch for {rel_path}: expected {expected_size}, got {actual_size}")

        if actual_sha != expected_sha:
            hash_ok = False
            notes.append(
                f"sha256 mismatch for {rel_path}: expected {expected_sha[:12]}, got {actual_sha[:12]}"
            )

        if actual_size == 0:
            if rel_path.endswith("/"):
                notes.append(f"empty directory marker allowed: {rel_path}")
            elif (
                device_type in _EMPTY_FILE_OK_TYPES
                and expected_size == 0
                and actual_sha == _EMPTY_SHA256
                and expected_sha == _EMPTY_SHA256
            ):
                # File-tree (Linux host) collections legitimately hold empty files such as
                # etc/apt/sources.list. Allowed only when the manifest itself records the
                # file as 0 bytes with the empty-content hash, so a truncated blob (the
                # manifest expecting data) still fails via the size/sha checks above.
                notes.append(f"empty file recorded as empty in manifest, allowed: {rel_path}")
            else:
                empty_regular_file = True
                notes.append(f"empty file: {rel_path} (0 bytes)")

        archive_err = _verify_embedded_archive(blob_path, rel_path)
        if archive_err is not None:
            archive_readable = False
            notes.append(archive_err)

    # 4. Recompute canonical content hash from actual blob digests
    computed_digest = hashlib.sha256()
    for path_key in sorted(found_digests):
        computed_digest.update(path_key.encode("utf-8"))
        computed_digest.update(b"\0")
        computed_digest.update(found_digests[path_key])
        computed_digest.update(b"\0")
    computed_sha = computed_digest.hexdigest()

    if computed_sha != stored_sha:
        hash_ok = False
        notes.append("computed content_hash does not match stored_sha256")

    # 5. Check dated-tree folder for unexpected extra files
    unexpected = _find_unexpected_tree_files(store_root, store_relpath, manifest_files)
    if unexpected:
        notes.append(f"unexpected file(s) in dated tree: {', '.join(unexpected)}")

    ok = (
        hash_ok
        and archive_readable
        and not missing
        and not unexpected
        and not empty_regular_file
        and not manifest_error
    )

    report.update(
        computed_sha256=computed_sha,
        hash_ok=hash_ok,
        archive_readable=archive_readable,
        files_expected=files_expected,
        files_found=files_found,
        missing=sorted(missing),
        unexpected=unexpected,
        ok=ok,
        notes=notes,
    )
    return report, (0 if ok else 2)


def verify_backup(
    data_dir: str | Path,
    device: str,
    backup_id: str | None = None,
) -> tuple[dict[str, Any], int]:
    """Verify one device's backup (latest by default) strictly read-only.

    Returns (report_dict, exit_code) where exit_code is:
      0 = ok
      2 = integrity check failed
      1 = check could not run (DB/device/backup missing)
    """
    base = Path(data_dir)
    db_path = base / "hcms.db"
    store_root = base / "store"
    report = _base_report(device=device, backup_id=backup_id or "")

    if not db_path.is_file():
        report["notes"].append(f"database not found at {db_path}")
        return report, 1

    try:
        conn = _open_ro_db(db_path)
    except sqlite3.Error as exc:
        report["notes"].append(f"cannot open database read-only: {type(exc).__name__}")
        return report, 1

    try:
        device_row = conn.execute(
            "SELECT id, name, device_type FROM devices WHERE (name = ? OR id = ?) AND deleted_at IS NULL LIMIT 1",
            (device, device),
        ).fetchone()
        if device_row is None:
            report["notes"].append(f"device not found: {device}")
            return report, 1

        device_id = str(device_row["id"])
        device_name = str(device_row["name"])
        report["device"] = device_name

        if backup_id:
            row = conn.execute(
                "SELECT id, device_id, version, created_at, content_hash, size_bytes, manifest_json, store_relpath "
                "FROM backups WHERE id = ?",
                (backup_id,),
            ).fetchone()
            if row is None:
                report["notes"].append(f"backup not found: {backup_id}")
                return report, 1
            if str(row["device_id"]) != device_id:
                report["notes"].append(f"backup {backup_id} does not belong to device {device_name}")
                return report, 1
        else:
            row = conn.execute(
                "SELECT id, device_id, version, created_at, content_hash, size_bytes, manifest_json, store_relpath "
                "FROM backups WHERE device_id = ? ORDER BY created_at DESC, version DESC LIMIT 1",
                (device_id,),
            ).fetchone()
            if row is None:
                report["notes"].append(f"device has no backups: {device_name}")
                return report, 1

        return _check_backup_row(store_root, device_name, row, str(device_row["device_type"] or ""))
    except sqlite3.Error as exc:
        report["notes"].append(f"database read error: {type(exc).__name__}")
        return report, 1
    finally:
        conn.close()


def verify_backup_by_id(data_dir: str | Path, backup_id: str) -> tuple[dict[str, Any], int]:
    """Verify a backup given only its backup_id, strictly read-only."""
    base = Path(data_dir)
    db_path = base / "hcms.db"
    store_root = base / "store"
    report = _base_report(backup_id=backup_id)

    if not db_path.is_file():
        report["notes"].append(f"database not found at {db_path}")
        return report, 1

    try:
        conn = _open_ro_db(db_path)
    except sqlite3.Error as exc:
        report["notes"].append(f"cannot open database read-only: {type(exc).__name__}")
        return report, 1

    try:
        row = conn.execute(
            "SELECT id, device_id, version, created_at, content_hash, size_bytes, manifest_json, store_relpath "
            "FROM backups WHERE id = ?",
            (backup_id,),
        ).fetchone()
        if row is None:
            report["notes"].append(f"backup not found: {backup_id}")
            return report, 1
        device_row = conn.execute("SELECT name, device_type FROM devices WHERE id = ?", (row["device_id"],)).fetchone()
        device_name = str(device_row["name"]) if device_row is not None else str(row["device_id"])
        device_type = str(device_row["device_type"] or "") if device_row is not None else None
        return _check_backup_row(store_root, device_name, row, device_type)
    except sqlite3.Error as exc:
        report["notes"].append(f"database read error: {type(exc).__name__}")
        return report, 1
    finally:
        conn.close()
