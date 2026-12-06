from __future__ import annotations

import subprocess
from pathlib import Path

from hcms.store import (
    _git,
    _path_has_git_dir,
    _write_history,
    backfill_history_commit,
    repair_nested_git_dirs,
)


def test_path_has_git_dir():
    assert _path_has_git_dir("app/.git/HEAD") is True
    assert _path_has_git_dir(r"app\.git\config") is True
    assert _path_has_git_dir("etc/hosts") is False
    assert _path_has_git_dir("gitconfig") is False
    assert _path_has_git_dir("app/.gitignore") is False


def test_write_history_skips_nested_git_and_commits(tmp_path: Path):
    files = {
        "etc/hosts": b"127.0.0.1 localhost\n",
        "app/.git/HEAD": b"ref: refs/heads/master\n",
        "app/.git/config": b"[core]\nbare = false\n",
        "app/readme.txt": b"ok\n",
    }
    _write_history(tmp_path, "kuma", files, {"id": "abc", "device_name": "kuma"}, "backup kuma abc")
    history = tmp_path / "history"
    assert (history / "kuma" / "etc" / "hosts").read_bytes() == b"127.0.0.1 localhost\n"
    assert (history / "kuma" / "app" / "readme.txt").read_bytes() == b"ok\n"
    assert not (history / "kuma" / "app" / ".git").exists()
    log = _git(history, "log", "-1", "--pretty=%s", text=True)
    assert "backup kuma abc" in log.stdout
    assert ".git/" in (history / ".gitignore").read_text(encoding="utf-8")


def test_repair_nested_git_allows_backfill_commit(tmp_path: Path):
    history = tmp_path / "history"
    _write_history(tmp_path, "box", {"etc/hosts": b"ok\n"}, {"id": "1"}, "backup box 1")
    app = history / "kuma" / "docker" / "opt" / "uptime-kuma" / "app"
    app.mkdir(parents=True)
    (app / "index.js").write_text("x\n")
    subprocess.run(["git", "init"], cwd=app, check=True, capture_output=True)
    nested = app / ".git"
    removed = backfill_history_commit(tmp_path, "backfill after nested git cleanup")
    assert any(path.endswith(".git") and "uptime-kuma" in path for path in removed)
    assert not nested.exists()
    # history repo .git must remain
    assert (history / ".git").is_dir()
    log = _git(history, "log", "-1", "--pretty=%s", text=True)
    assert "backfill after nested git cleanup" in log.stdout
