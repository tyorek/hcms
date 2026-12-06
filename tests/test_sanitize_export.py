import subprocess
from pathlib import Path

SCRIPT = Path("scripts/sanitize-export.sh")


def pasted(value: str) -> str:
    """Join the reference prefix to a value so this file does not contain it."""
    return "secret" + ":" + value


def run(src: Path, dest: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["bash", str(SCRIPT), str(src), str(dest)],
        capture_output=True,
        text=True,
        check=False,
    )


def write_clean(src: Path) -> None:
    src.mkdir()
    (src / "README.md").write_text(
        "Docs use 192.0.2.20 and ops@example.invalid. fe80::1 is link-local.\n",
        encoding="utf-8",
    )
    (src / "secrets.example.yaml").write_text("password_file: /etc/hcms/keys/demo\n", encoding="utf-8")
    (src / ".env.example").write_text("HCMS_ADMIN_PASSWORD=\n", encoding="utf-8")
    (src / "note.py").write_text("def health(secret: dict) -> str:\n    return 'ok'\n", encoding="utf-8")
    (src / "inventory.example.yaml").write_text(
        "secret_ref: env:HCMS_SECRET_DEMO\nbackup_password: secret:BACKUP_PASSWORD\n",
        encoding="utf-8",
    )
    (src / "inventory.local.yaml").write_text(
        "host: " + ".".join(["10", "1", "2", "3"]) + "\nname: " + "homelab" + "house" + "\n",
        encoding="utf-8",
    )
    (src / ".env").write_text("HCMS_ADMIN_PASSWORD=hunter2\n", encoding="utf-8")
    (src / "secrets.yaml").write_text("token: " + pasted("not-a-reference") + "\n", encoding="utf-8")
    (src / "data").mkdir()
    (src / "data" / "blob.bin").write_bytes(b"backup")
    (src / ".git").mkdir()
    (src / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")


def test_sanitize_export_drops_private_files_and_scans_clean(tmp_path: Path):
    src = tmp_path / "workspace"
    dest = tmp_path / "public"
    write_clean(src)
    result = run(src, dest)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "scan: clean" in result.stdout
    assert (dest / "README.md").is_file()
    assert (dest / "secrets.example.yaml").is_file()
    assert (dest / ".env.example").is_file()
    assert (dest / "inventory.example.yaml").is_file()
    assert not (dest / "inventory.local.yaml").exists()
    assert not (dest / ".env").exists()
    assert not (dest / "secrets.yaml").exists()
    assert not (dest / "data").exists()
    assert not (dest / ".git").exists()


def test_sanitize_export_rejects_each_private_class(tmp_path: Path):
    samples = {
        "private IP": "address: " + ".".join(["10", "1", "2", "3"]) + "\n",
        "private IP 172": "address: " + ".".join(["172", "16", "0", "5"]) + "\n",
        "private IP 192": "address: " + ".".join(["192", "168", "1", "9"]) + "\n",
        "private IP ula": "address: " + "fd12" + ":3456::1\n",
        "lab hostname": "name: " + "homelab" + "house.example\n",
        "email": "contact: " + "person" + "@" + "lab.test\n",
        "phone": "phone: " + "+1" + " 415" + " 555" + " 0134\n",
        "secret": "token: " + pasted("not-a-reference") + "\n",
        "private key": "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nAAAA\n",
    }
    for label, body in samples.items():
        src = tmp_path / label.replace(" ", "-")
        dest = tmp_path / (label.replace(" ", "-") + "-out")
        src.mkdir()
        (src / "leak.txt").write_text(body, encoding="utf-8")
        result = run(src, dest)
        assert result.returncode != 0, label
        assert "scan: failed" in result.stdout, label
        assert not dest.exists(), label


def test_documentation_addresses_and_references_pass(tmp_path: Path):
    src = tmp_path / "docs"
    dest = tmp_path / "docs-out"
    src.mkdir()
    (src / "notes.yaml").write_text(
        "\n".join(
            [
                "gateway: 192.0.2.1",
                "outside: 172.15.1.1",
                "link: fe80::1",
                "mail: ops@example.com",
                "ref: secret:WINRM_PASSWORD",
                "env: secret:env:HCMS_SECRET_DEMO",
                "path: secret:file:/etc/hcms/keys/demo",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    result = run(src, dest)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "scan: clean" in result.stdout


def test_workspace_tree_sanitizes(tmp_path: Path):
    dest = tmp_path / "public"
    result = run(Path(".").resolve(), dest)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "scan: clean" in result.stdout
    assert not (dest / "inventory.local.yaml").exists()
    assert (dest / "inventory.example.yaml").is_file()
    assert (dest / "scripts" / "sanitize-export.sh").is_file()
    text = "\n".join(path.read_text(encoding="utf-8", errors="ignore") for path in dest.rglob("*") if path.is_file())
    assert ("homelab" + "house") not in text.lower()
