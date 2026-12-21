"""Offline fixture tests for Part 1 (backup-integrity check), Part 2 (API), and CT 107 SSH wrapper."""

from __future__ import annotations

import hashlib
import io
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

from hcms.cli import main as cli_main
from hcms.config import get_settings
from hcms.integrity import verify_backup
from hcms.store import content_hash, file_sha256, is_binary, is_secret_material, write_blob
from tests.conftest import PASSWORD, add_device, login, wait_job

EXPECTED_KEYS = {
    "device",
    "backup_id",
    "taken_at",
    "stored_sha256",
    "computed_sha256",
    "hash_ok",
    "archive_readable",
    "files_expected",
    "files_found",
    "missing",
    "unexpected",
    "ok",
    "notes",
}


def _make_zip(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_targz(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _init_fixture_db(data_dir: Path) -> Path:
    db_path = data_dir / "hcms.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE devices (
            id TEXT PRIMARY KEY,
            name TEXT UNIQUE,
            device_type TEXT,
            deleted_at TEXT
        );
        CREATE TABLE backups (
            id TEXT PRIMARY KEY,
            device_id TEXT,
            version INTEGER,
            created_at TEXT,
            content_hash TEXT,
            size_bytes INTEGER,
            sensitive INTEGER,
            reason TEXT,
            job_id TEXT,
            manifest_json TEXT,
            store_relpath TEXT,
            approved INTEGER
        );
        """
    )
    conn.commit()
    conn.close()
    return db_path


def _seed_backup(
    data_dir: Path,
    *,
    device_id: str = "dev001",
    device_name: str = "fw-edge",
    device_type: str = "opnsense",
    backup_id: str = "bak001",
    version: int = 1,
    files: dict[str, bytes],
    created_at: str = "2026-12-19T04:00:00+00:00",
) -> tuple[Path, dict]:
    db_path = data_dir / "hcms.db"
    if not db_path.exists():
        _init_fixture_db(data_dir)

    store_root = data_dir / "store"
    store_root.mkdir(parents=True, exist_ok=True)

    digest = content_hash(files)
    size = sum(len(v) for v in files.values())
    listed = []
    for path in sorted(files):
        data = files[path]
        listed.append(
            {
                "path": path,
                "sha256": write_blob(store_root, data),
                "size": len(data),
                "binary": is_binary(data) or path.endswith((".backup", ".zip", ".pfx", ".pem", ".key")),
                "secret": is_secret_material(path, data),
            }
        )

    manifest = {
        "id": backup_id,
        "device_name": device_name,
        "device_type": device_type,
        "created_at": created_at,
        "content_hash": digest,
        "sensitive": False,
        "warnings": [],
        "metadata": {},
        "files": listed,
    }

    rel = Path("tree") / "2026" / "12" / "19" / device_name / f"040000-{backup_id[:12]}"
    tree_dir = store_root / rel
    tree_dir.mkdir(parents=True, exist_ok=True)
    for path, data in files.items():
        target = tree_dir / path
        if path.endswith("/"):
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        if is_binary(data) or path.endswith((".backup", ".zip", ".pfx", ".pem", ".key")) or len(data) > 1_000_000:
            pointer = target.with_suffix(target.suffix + ".sha256")
            pointer.write_text(f"{file_sha256(data)}  {len(data)} bytes\n", encoding="utf-8")
        else:
            target.write_bytes(data)
    (tree_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    conn = sqlite3.connect(db_path)
    conn.execute(
        "INSERT OR IGNORE INTO devices (id, name, device_type, deleted_at) VALUES (?, ?, ?, NULL)",
        (device_id, device_name, device_type),
    )
    conn.execute(
        """
        INSERT INTO backups (
            id, device_id, version, created_at, content_hash, size_bytes,
            sensitive, reason, job_id, manifest_json, store_relpath, approved
        ) VALUES (?, ?, ?, ?, ?, ?, 0, 'manual', NULL, ?, ?, 0)
        """,
        (backup_id, device_id, version, created_at, digest, size, json.dumps(manifest), rel.as_posix()),
    )
    conn.commit()
    conn.close()
    return tree_dir, manifest


def _run_cli(capsys, argv: list[str]) -> tuple[dict, int, str]:
    with pytest.raises(SystemExit) as exc:
        cli_main(argv)
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert set(data.keys()) == EXPECTED_KEYS
    return data, int(exc.value.code), captured.err


def test_good_backup_with_zip_targz_and_empty_gpo_dir(tmp_path, capsys):
    files = {
        "config.xml": b"<opnsense><hostname>fw-edge</hostname></opnsense>\n",
        "backup.zip": _make_zip({"zones/lab.zone": b"$TTL 300\n@ IN A 192.0.2.1\n"}),
        "bundle.tar.gz": _make_targz({"etc/hosts": b"127.0.0.1 localhost\n"}),
        "gpo/empty-folder/": b"",
    }
    _seed_backup(tmp_path, device_name="dc01", device_type="ad_dc", backup_id="bakgood1", files=files)

    report, code, err = _run_cli(capsys, ["--env-file", "/nonexistent", "verify-backup", "dc01", "--data-dir", str(tmp_path)])
    assert err == ""
    assert code == 0
    assert report["ok"] is True
    assert report["hash_ok"] is True
    assert report["archive_readable"] is True
    assert report["device"] == "dc01"
    assert report["backup_id"] == "bakgood1"
    assert report["stored_sha256"] == report["computed_sha256"]
    assert report["files_expected"] == 4
    assert report["files_found"] == 4
    assert report["missing"] == []
    assert report["unexpected"] == []
    assert any("empty directory marker allowed" in n for n in report["notes"])


def test_corrupted_zip_archive_caught_even_when_hash_matches(tmp_path, capsys):
    # Hash in manifest matches the corrupted bytes, proving archive-readability catches it independently.
    corrupt_zip = b"PK\x03\x04this-is-not-a-valid-zip-stream-at-all"
    _seed_backup(
        tmp_path,
        device_name="dns01",
        device_type="technitium",
        backup_id="bakcorruptzip",
        files={"backup.zip": corrupt_zip, "metadata/probe.txt": b"192.0.2.1\n"},
    )

    report, code, _ = _run_cli(capsys, ["--env-file", "/nonexistent", "verify-backup", "dns01", "--data-dir", str(tmp_path)])
    assert code == 2
    assert report["ok"] is False
    assert report["hash_ok"] is True
    assert report["archive_readable"] is False
    assert any("archive unreadable (backup.zip)" in n for n in report["notes"])


def test_corrupted_targz_archive_caught_even_when_hash_matches(tmp_path):
    corrupt_tgz = b"\x1f\x8b\x08\x00corrupt-gzip-payload"
    _seed_backup(
        tmp_path,
        device_name="srv01",
        device_type="linux",
        backup_id="bakcorrupttgz",
        files={"archive.tar.gz": corrupt_tgz},
    )
    report, code = verify_backup(tmp_path, "srv01")
    assert code == 2
    assert report["ok"] is False
    assert report["hash_ok"] is True
    assert report["archive_readable"] is False
    assert any("archive unreadable (archive.tar.gz)" in n for n in report["notes"])


def test_hash_mismatch_when_blob_tampered(tmp_path, capsys):
    original = b"<opnsense><version>1</version></opnsense>"
    tampered = b"<opnsense><version>9</version></opnsense>"  # same length, different bytes
    assert len(original) == len(tampered)
    _, manifest = _seed_backup(tmp_path, device_name="fw-edge", backup_id="bakhash", files={"config.xml": original})
    sha = manifest["files"][0]["sha256"]
    blob = tmp_path / "store" / "blobs" / sha[:2] / sha[2:4] / sha
    blob.write_bytes(tampered)

    report, code, _ = _run_cli(capsys, ["--env-file", "/nonexistent", "verify-backup", "fw-edge", "--data-dir", str(tmp_path)])
    assert code == 2
    assert report["ok"] is False
    assert report["hash_ok"] is False
    assert report["stored_sha256"] != report["computed_sha256"]
    assert any("sha256 mismatch" in n for n in report["notes"])


def test_missing_blob_file(tmp_path, capsys):
    _, manifest = _seed_backup(
        tmp_path,
        device_name="sw01",
        device_type="mikrotik",
        backup_id="bakmissing",
        files={"export.rsc": b"/system identity set name=sw01\n", "system.backup": b"HCMS\0bin"},
    )
    target_item = next(item for item in manifest["files"] if item["path"] == "export.rsc")
    sha = target_item["sha256"]
    blob = tmp_path / "store" / "blobs" / sha[:2] / sha[2:4] / sha
    blob.unlink()

    report, code, _ = _run_cli(capsys, ["--env-file", "/nonexistent", "verify-backup", "sw01", "--data-dir", str(tmp_path)])
    assert code == 2
    assert report["ok"] is False
    assert report["missing"] == ["export.rsc"]
    assert report["files_expected"] == 2
    assert report["files_found"] == 1


def test_unexpected_file_in_dated_tree(tmp_path, capsys):
    tree_dir, _ = _seed_backup(
        tmp_path,
        device_name="fw-edge",
        backup_id="bakextra",
        files={"config.xml": b"<opnsense/>\n"},
    )
    (tree_dir / "rogue.txt").write_text("uninvited", encoding="utf-8")

    report, code, _ = _run_cli(capsys, ["--env-file", "/nonexistent", "verify-backup", "fw-edge", "--data-dir", str(tmp_path)])
    assert code == 2
    assert report["ok"] is False
    assert report["unexpected"] == ["rogue.txt"]
    assert any("unexpected file(s)" in n for n in report["notes"])


def test_truncated_zip_targz_and_regular_blob(tmp_path):
    # 1. Truncated zip archive (hash matches truncated bytes -> caught by archive check)
    valid_zip = _make_zip({"a.txt": b"A" * 2048, "b.txt": b"B" * 2048})
    trunc_zip = valid_zip[: len(valid_zip) // 2]
    _seed_backup(tmp_path, device_id="d1", device_name="dns-trunc", backup_id="b1", files={"backup.zip": trunc_zip})
    rep1, code1 = verify_backup(tmp_path, "dns-trunc")
    assert code1 == 2
    assert rep1["archive_readable"] is False
    assert rep1["ok"] is False

    # 2. Truncated tar.gz archive
    valid_tgz = _make_targz({"etc/conf": b"line=1\n" * 400})
    trunc_tgz = valid_tgz[: len(valid_tgz) // 2]
    _seed_backup(tmp_path, device_id="d2", device_name="lin-trunc", backup_id="b2", files={"bundle.tar.gz": trunc_tgz})
    rep2, code2 = verify_backup(tmp_path, "lin-trunc")
    assert code2 == 2
    assert rep2["archive_readable"] is False
    assert rep2["ok"] is False

    # 3. Truncated regular blob on disk (shorter than manifest size)
    _, manifest = _seed_backup(
        tmp_path,
        device_id="d3",
        device_name="reg-trunc",
        backup_id="b3",
        files={"config.xml": b"<opnsense>" + b"x" * 200 + b"</opnsense>"},
    )
    sha = manifest["files"][0]["sha256"]
    blob = tmp_path / "store" / "blobs" / sha[:2] / sha[2:4] / sha
    blob.write_bytes(blob.read_bytes()[:40])
    rep3, code3 = verify_backup(tmp_path, "reg-trunc")
    assert code3 == 2
    assert rep3["archive_readable"] is False
    assert rep3["hash_ok"] is False
    assert rep3["ok"] is False


def test_device_with_no_backup_and_error_exit_1(tmp_path, capsys):
    db_path = _init_fixture_db(tmp_path)
    conn = sqlite3.connect(db_path)
    conn.execute("INSERT INTO devices (id, name, device_type, deleted_at) VALUES ('dev-empty', 'empty-box', 'linux', NULL)")
    conn.commit()
    conn.close()

    report, code, _ = _run_cli(capsys, ["--env-file", "/nonexistent", "verify-backup", "empty-box", "--data-dir", str(tmp_path)])
    assert code == 1
    assert report["ok"] is False
    assert report["device"] == "empty-box"
    assert any("no backups" in n for n in report["notes"])

    # Unknown device -> exit 1 with valid JSON
    rep_missing, code_missing, _ = _run_cli(
        capsys, ["--env-file", "/nonexistent", "verify-backup", "no-such-host", "--data-dir", str(tmp_path)]
    )
    assert code_missing == 1
    assert rep_missing["ok"] is False

    # Missing DB -> exit 1 with valid JSON
    rep_nodb, code_nodb = verify_backup(tmp_path / "nope", "empty-box")
    assert code_nodb == 1
    assert rep_nodb["ok"] is False


def test_empty_regular_file_fails(tmp_path):
    _seed_backup(
        tmp_path,
        device_name="fw-empty",
        backup_id="bakemptyfile",
        files={"config.xml": b""},
    )
    report, code = verify_backup(tmp_path, "fw-empty")
    assert code == 2
    assert report["ok"] is False
    assert any("empty file: config.xml" in n for n in report["notes"])


def test_empty_file_allowed_for_linux_host_when_manifest_records_it_empty(tmp_path):
    _seed_backup(
        tmp_path,
        device_id="devlin",
        device_name="agents",
        device_type="linux",
        backup_id="bakempty-linux",
        files={"etc/apt/sources.list": b"", "etc/hostname": b"agents\n"},
    )
    report, code = verify_backup(tmp_path, "agents")
    assert code == 0, report["notes"]
    assert report["ok"] is True
    assert any("recorded as empty in manifest" in n for n in report["notes"])
    # same answer through the by-id path Isaac uses
    from hcms.integrity import verify_backup_by_id

    rep2, code2 = verify_backup_by_id(tmp_path, "bakempty-linux")
    assert code2 == 0 and rep2["ok"] is True


def test_empty_file_allowed_for_proxmox_host_when_manifest_records_it_empty(tmp_path):
    _seed_backup(
        tmp_path,
        device_id="devpve",
        device_name="pve",
        device_type="proxmox",
        backup_id="bakempty-pve",
        files={"etc/pve/replication.cfg": b"", "etc/hostname": b"pve\n"},
    )
    report, code = verify_backup(tmp_path, "pve")
    assert code == 0, report["notes"]
    assert report["ok"] is True


def test_truncated_linux_blob_still_fails(tmp_path):
    import json as _json
    import sqlite3 as _sq

    _seed_backup(
        tmp_path,
        device_id="devlin2",
        device_name="agents2",
        device_type="linux",
        backup_id="baktrunc-linux",
        files={"etc/hostname": b"agents\n"},
    )
    conn = _sq.connect(tmp_path / "hcms.db")
    m = _json.loads(conn.execute("SELECT manifest_json FROM backups WHERE id='baktrunc-linux'").fetchone()[0])
    # manifest expects data but claims the empty-content hash: a truncated/blanked blob
    m["files"][0]["sha256"] = hashlib.sha256(b"").hexdigest()
    conn.execute("UPDATE backups SET manifest_json=? WHERE id='baktrunc-linux'", (_json.dumps(m),))
    conn.commit()
    conn.close()
    (tmp_path / "store" / "blobs" / "e3" / "b0").mkdir(parents=True, exist_ok=True)
    (tmp_path / "store" / "blobs" / "e3" / "b0" / hashlib.sha256(b"").hexdigest()).write_bytes(b"")
    report, code = verify_backup(tmp_path, "agents2")
    assert code == 2 and report["ok"] is False


def test_secret_never_leaks_on_pass_or_fail(tmp_path, capsys):
    sentinel = "SUPER_SECRET_CONFIG_VALUE_12345"
    secret_cfg = f"<opnsense><password>{sentinel}</password></opnsense>".encode("utf-8")
    _, manifest = _seed_backup(tmp_path, device_name="fw-sec", backup_id="baksec", files={"config.xml": secret_cfg})

    # Pass case
    rep_ok, code_ok, err_ok = _run_cli(
        capsys, ["--env-file", "/nonexistent", "verify-backup", "fw-sec", "--data-dir", str(tmp_path)]
    )
    assert code_ok == 0
    assert sentinel not in json.dumps(rep_ok)
    assert sentinel not in err_ok

    # Fail case (tamper with blob still containing sentinel)
    sha = manifest["files"][0]["sha256"]
    blob = tmp_path / "store" / "blobs" / sha[:2] / sha[2:4] / sha
    blob.write_bytes(f"<opnsense><password>{sentinel}-TAMPERED</password></opnsense>".encode("utf-8"))
    rep_fail, code_fail, err_fail = _run_cli(
        capsys, ["--env-file", "/nonexistent", "verify-backup", "fw-sec", "--data-dir", str(tmp_path)]
    )
    assert code_fail == 2
    assert sentinel not in json.dumps(rep_fail)
    assert sentinel not in err_fail


def test_strictly_read_only_on_readonly_permissions(tmp_path):
    _seed_backup(tmp_path, device_name="ro-box", backup_id="bakro", files={"config.xml": b"<cfg>ok</cfg>\n"})
    db_path = tmp_path / "hcms.db"
    db_bytes_before = db_path.read_bytes()
    db_mtime_before = db_path.stat().st_mtime_ns
    store_files_before = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))

    # Lock down DB and directories read-only (0o444 / 0o555)
    chmod_targets: list[tuple[Path, int]] = []
    try:
        for p in sorted(tmp_path.rglob("*"), reverse=True):
            chmod_targets.append((p, p.stat().st_mode & 0o777))
            os.chmod(p, 0o555 if p.is_dir() else 0o444)
        chmod_targets.append((tmp_path, tmp_path.stat().st_mode & 0o777))
        os.chmod(tmp_path, 0o555)

        report, code = verify_backup(tmp_path, "ro-box")
        assert code == 0
        assert report["ok"] is True
    finally:
        for p, mode in reversed(chmod_targets):
            os.chmod(p, mode)

    assert db_path.read_bytes() == db_bytes_before
    assert db_path.stat().st_mtime_ns == db_mtime_before
    store_files_after = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*"))
    assert store_files_after == store_files_before


@pytest.mark.asyncio
async def test_api_verify_endpoints_and_ui_config(hcms, monkeypatch):
    client, data_dir = hcms
    monkeypatch.setenv("HCMS_ISAAC_SSH_HOST", "")
    get_settings.cache_clear()

    # Unauthenticated requests are rejected
    assert (await client.get("/api/ui-config")).status_code == 401
    assert (await client.get("/api/backups/nonexistent/verify")).status_code == 401
    assert (await client.get("/api/devices/nonexistent/verify-backup")).status_code == 401

    # Admin creates a device, takes a backup, and creates a viewer account
    await login(client)
    dev = await add_device(client, "rtr-test", "mikrotik")
    job_resp = await client.post(f"/api/devices/{dev['id']}/backup", json={})
    assert job_resp.status_code == 202
    job = await wait_job(client, job_resp.json()["id"])
    assert job["status"] == "succeeded"

    backups = (await client.get(f"/api/devices/{dev['id']}/backups")).json()
    assert len(backups) == 1
    backup_id = backups[0]["id"]

    # Create a viewer user and sign in as viewer
    u_resp = await client.post("/api/users", json={"username": "viewer1", "password": PASSWORD, "role": "viewer"})
    assert u_resp.status_code == 201
    await client.post("/api/auth/logout")
    await login(client, username="viewer1", password=PASSWORD)

    # Viewer can read ui-config
    cfg = (await client.get("/api/ui-config")).json()
    assert cfg == {"isaac_button": False, "ana_button": False}

    # Viewer can verify by backup_id and by device_id
    r1 = await client.get(f"/api/backups/{backup_id}/verify")
    assert r1.status_code == 200
    body1 = r1.json()
    assert set(body1.keys()) == EXPECTED_KEYS
    assert body1["ok"] is True
    assert body1["device"] == "rtr-test"
    assert body1["backup_id"] == backup_id

    r2 = await client.get(f"/api/devices/{dev['id']}/verify-backup")
    assert r2.status_code == 200
    assert r2.json()["ok"] is True
    assert r2.json()["backup_id"] == backup_id

    # 404 for unknown backup or device
    assert (await client.get("/api/backups/does-not-exist/verify")).status_code == 404
    assert (await client.get("/api/devices/does-not-exist/verify-backup")).status_code == 404


def test_forced_command_wrapper_validation(tmp_path):
    wrapper = Path(__file__).resolve().parents[1] / "deploy" / "ssh" / "hcms-verify-forced-cmd.sh"
    assert wrapper.is_file()

    _seed_backup(tmp_path, device_name="fw-edge", backup_id="bakwrap1", files={"config.xml": b"<cfg/>\n"})

    # Create a tiny shim binary that invokes python -m hcms.cli with the current venv python
    shim = tmp_path / "hcms-shim"
    import sys

    shim.write_text(f"#!/usr/bin/env bash\nexec {sys.executable} -m hcms.cli \"$@\"\n", encoding="utf-8")
    os.chmod(shim, 0o755)

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HCMS_BIN": str(shim),
        "HCMS_ENV_FILE": "/nonexistent",
        "HCMS_DATA_DIR": str(tmp_path),
    }

    # Valid without --backup
    ok1 = subprocess.run(
        ["bash", str(wrapper)],
        env={**env, "SSH_ORIGINAL_COMMAND": "verify-backup fw-edge"},
        capture_output=True,
        text=True,
    )
    assert ok1.returncode == 0, ok1.stderr
    assert json.loads(ok1.stdout)["ok"] is True

    # Valid with --backup
    ok2 = subprocess.run(
        ["bash", str(wrapper)],
        env={**env, "SSH_ORIGINAL_COMMAND": "verify-backup fw-edge --backup bakwrap1"},
        capture_output=True,
        text=True,
    )
    assert ok2.returncode == 0, ok2.stderr
    assert json.loads(ok2.stdout)["backup_id"] == "bakwrap1"

    # Malicious / invalid commands MUST be rejected
    bad_commands = [
        "",
        "verify-backup fw-edge; id",
        "verify-backup fw-edge | cat /etc/passwd",
        "verify-backup $(id)",
        "verify-backup fw-edge --data-dir /tmp",
        "verify-backup ..",
        "verify-backup fw-edge --backup ../etc",
        "agent-token create rogue",
        "verify-backup fw-edge\nid",
        "bash -c whoami",
    ]
    for bad in bad_commands:
        res = subprocess.run(
            ["bash", str(wrapper)],
            env={**env, "SSH_ORIGINAL_COMMAND": bad},
            capture_output=True,
            text=True,
        )
        assert res.returncode == 1, f"should reject: {bad!r}"
        assert "rejected" in res.stderr
