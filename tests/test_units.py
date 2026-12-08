from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from hcms.chunking import decode_chunks, encode_chunks
from hcms.compliance import evaluate
from hcms.diffutil import diff_maps
from hcms.drivers.addc import collection_script, gpo_restore_script
from hcms.drivers.fixtures import default_facts, default_files
from hcms.drivers.mikrotik import revert_commands
from hcms.drivers.technitium import HttpTechnitium, safe_url
from hcms.inventory import parse_inventory
from hcms.ldap_auth import role_from_groups
from hcms.redact import redact
from hcms.secrets import clear_secret_cache, resolve_secret
from hcms.config import get_settings
from hcms.upgrade import render_inventory
from hcms.drivers.base import DeviceCtx
from hcms.util import confirm_phrase


def test_confirm_phrases_are_exact():
    assert confirm_phrase("restore", "edge") == "RESTORE edge"
    assert confirm_phrase("restore", "edge", scope="binary") == "RESTORE BINARY edge"
    assert confirm_phrase("upgrade", "edge", count=1) == "UPGRADE edge"
    assert confirm_phrase("upgrade", "edge", count=3) == "UPGRADE 3 DEVICES"


def test_chunks_round_trip_and_scripts_stay_non_authoritative():
    blob = b"gpo-bytes" * 1000
    assert decode_chunks(encode_chunks(blob, size=2048)) == blob
    quiet = collection_script(trigger_system_state=False)
    loud = collection_script(trigger_system_state=True)
    assert "Backup-GPO -All" in quiet
    assert "wbadmin get versions" in quiet
    assert "wbadmin start systemstatebackup" not in quiet
    assert "ntdsutil" not in quiet
    assert "wbadmin start systemstatebackup" in loud
    script = gpo_restore_script()
    assert "Restore-GPO -All" in script
    assert "ntdsutil" not in script


def _pem(body: str) -> bytes:
    begin = "-----BEGIN " + "PRIVATE KEY-----"
    end = "-----END " + "PRIVATE KEY-----"
    return f"{begin}\n{body}\n{end}\n".encode()


def test_redact_and_secret_diff_hide_material():
    assert "s3cret" not in redact("token=s3cret password: s3cret")
    assert "s3cret" not in safe_url("http://dns.example.invalid/api?token=s3cret&zones=true")
    diffs = diff_maps(
        {"unbound_control.key": _pem("AAA")},
        {"unbound_control.key": _pem("BBB")},
    )
    assert "AAA" not in diffs[0]["diff"]
    assert diffs[0]["secret"] is True


def test_compliance_catalog_matches_the_samples():
    for device_type in ("mikrotik", "ad_dc", "technitium", "unbound"):
        report = evaluate(device_type, default_files(device_type, "node"), default_facts(device_type, "node"), default_files(device_type, "node"))
        assert report["status"] == "compliant", report
        assert report["drift"] is False
    open_unbound = {"unbound.conf": b"server:\n    interface: 0.0.0.0\n    access-control: 0.0.0.0/0 allow\n    hide-identity: no\n    hide-version: no\n    val-permissive-mode: yes\n"}
    report = evaluate("unbound", open_unbound, {"updates_pending": 2}, open_unbound)
    failed = {item["check_id"] for item in report["findings"] if not item["passed"]}
    assert "unbound.not_open_resolver" in failed
    assert "common.updates_pending" in failed
    open_dns = {"config/dns.config": b'{"recursion": "Allow"}'}
    failed = {item["check_id"] for item in evaluate("technitium", open_dns, {"updates_pending": 0}, open_dns)["findings"] if not item["passed"]}
    assert "technitium.recursion_acl" in failed


def test_ldap_group_mapping_prefers_admin():
    class Settings:
        ldap_group_admin = "HCMS-Admins"
        ldap_group_operator = "HCMS-Operators"
        ldap_group_viewer = "HCMS-Viewers"

    groups = ["CN=HCMS-Viewers,OU=Groups,DC=example,DC=invalid", "CN=HCMS-Admins,OU=Groups,DC=example,DC=invalid"]
    assert role_from_groups(groups, Settings()) == "admin"
    assert role_from_groups(["CN=HCMS-Operators,OU=Groups,DC=example,DC=invalid"], Settings()) == "operator"
    assert role_from_groups(["CN=Other,OU=Groups,DC=example,DC=invalid"], Settings()) is None


def test_new_playbooks_exist_for_enrolment_and_linux_compliance():
    enroll = Path("ansible/playbooks/enroll_unbound.yml").read_text(encoding="utf-8")
    scan = Path("ansible/playbooks/compliance_linux.yml").read_text(encoding="utf-8")
    assert "hcms-unbound-apply" in enroll
    assert "become: false" in scan
    assert "linux.ssh_password" in scan


def test_unbound_helper_copy_matches_the_deploy_script():
    deployed = Path("deploy/target/hcms-unbound-apply").read_text(encoding="utf-8")
    image = Path("tests/fixtures/unbound-lab/hcms-unbound-apply").read_text(encoding="utf-8")
    assert deployed == image
    assert "unbound-checkconf" in deployed


def test_revert_commands_are_scheduled_not_sensitive():
    commands = "\n".join(revert_commands())
    assert "hcms-revert" in commands
    assert "hcms-rollback.rsc" in commands
    assert "show-sensitive" not in commands


def test_inventory_example_has_no_real_targets():
    text = Path("inventory.example.yaml").read_text(encoding="utf-8")
    devices = parse_inventory(text)
    kinds = {item["device_type"] for item in devices}
    assert kinds == {"mikrotik", "ad_dc", "technitium", "unbound", "linux", "proxmox", "opnsense"}
    assert sum(1 for item in devices if item["device_type"] == "unbound") == 4
    assert sum(1 for item in devices if item["device_type"] == "linux") == 10
    assert "192.168." not in text and "10.20." not in text
    assert sum(1 for item in devices if item["device_type"] == "technitium") == 2
    for item in devices:
        assert item["address"].endswith(".example.invalid")
        assert item["secret_ref"].startswith("env:")


def test_render_inventory_keeps_passwords_out_of_the_ini():
    device = DeviceCtx("1", "dc01", "ad_dc", "dc01.example.invalid", 5986, {}, "env:HCMS_SECRET_AD_DC01")
    text, extra = render_inventory(device, {"username": "hcms-backup", "password": "sentinel-password-value"}, key_file=None)
    assert "sentinel-password-value" not in text
    assert extra["ansible_password"] == "sentinel-password-value"


def test_render_inventory_technitium_uses_ssh_not_the_api_port():
    device = DeviceCtx("2", "buauth", "technitium", "dns.example.invalid", 5380, {}, "env:HCMS_SECRET_TECH")
    text, extra = render_inventory(device, {"token": "sentinel-token-value"}, key_file=None)
    assert "ansible_port=22 " in text and "ansible_user=hcms-backup" in text
    assert "ansible_ssh_private_key_file=/etc/hcms/keys/linux_ed25519" in text
    assert "sentinel-token-value" not in text and extra["upgrade_method"] == "apt"
    meta = {"ssh_port": 2222, "ssh_user": "ops", "upgrade_method": "docker"}
    text, extra = render_inventory(DeviceCtx("2", "buauth", "technitium", "dns.example.invalid", 5380, meta, "env:X"), {}, key_file=None)
    assert "ansible_port=2222 " in text and "ansible_user=ops" in text and extra["upgrade_method"] == "docker"


def test_render_inventory_other_types_keep_their_port():
    device = DeviceCtx("3", "bunode1", "unbound", "u.example.invalid", 22, {}, "env:X")
    text, _ = render_inventory(device, {"username": "hcms-backup"}, key_file=None)
    assert "ansible_port=22 ansible_user=hcms-backup" in text


def test_playbook_env_locale_and_known_hosts(tmp_path, monkeypatch):
    from hcms.config import get_settings
    from hcms.upgrade import playbook_env

    kh = tmp_path / "known_hosts"
    kh.write_text("", encoding="utf-8")
    monkeypatch.delenv("ANSIBLE_SSH_COMMON_ARGS", raising=False)
    monkeypatch.delenv("LC_ALL", raising=False)
    monkeypatch.setenv("HCMS_KNOWN_HOSTS_FILE", str(kh))
    monkeypatch.setenv("HCMS_DATA_DIR", str(tmp_path))
    get_settings.cache_clear() if hasattr(get_settings, "cache_clear") else None
    env = playbook_env(DeviceCtx("3", "bunode1", "unbound", "u.example.invalid", 22, {}, "env:X"))
    assert env["LC_ALL"] == "C.UTF-8"
    assert env["ANSIBLE_SSH_COMMON_ARGS"] == f"-o UserKnownHostsFile={kh} -o StrictHostKeyChecking=yes"
    get_settings.cache_clear() if hasattr(get_settings, "cache_clear") else None


def test_failure_reason_prefers_stderr_and_unreachable_msg():
    from hcms.upgrade import failure_reason

    failed = 'fatal: [pibox]: FAILED! => {"changed": false, "cmd": ["sudo", "-n", "/usr/bin/apt-get", "update"], "msg": "non-zero return code", "rc": 1, "stderr": "sudo: a password is required", "stdout": ""}'
    assert failure_reason(failed, 2) == "sudo: a password is required"
    unreach = 'fatal: [x]: UNREACHABLE! => {"changed": false, "msg": "Failed to connect to the host via ssh: Host key verification failed.", "unreachable": true}'
    assert failure_reason(unreach, 4).startswith("Failed to connect to the host via ssh")
    assert failure_reason("nothing useful", 3) == "ansible-playbook exited 3"


def test_env_and_file_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("HCMS_SECRET_EDGE", json.dumps({"username": "hcms", "password": "sentinel-password-value"}))
    monkeypatch.setenv("HCMS_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("HCMS_MODE", "simulate")
    secret_file = tmp_path / "secrets.yaml"
    secret_file.write_text("secrets:\n  TECH:\n    token: sentinel-token-value\n", encoding="utf-8")
    monkeypatch.setenv("HCMS_SECRETS_FILE", str(secret_file))
    get_settings.cache_clear()
    clear_secret_cache()
    env_secret = resolve_secret("env:HCMS_SECRET_EDGE", simulate=False)
    assert env_secret["password"] == "sentinel-password-value"
    file_secret = resolve_secret("file:TECH", simulate=False)
    assert file_secret["token"] == "sentinel-token-value"
    with pytest.raises(Exception) as exc:
        resolve_secret("sim:local", simulate=False)
    assert "sentinel" not in str(exc.value)
    get_settings.cache_clear()
    clear_secret_cache()


@pytest.mark.asyncio
async def test_technitium_http_client_round_trip():
    store = {"zip": b""}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/login"):
            return httpx.Response(200, json={"status": "ok", "token": "session-token"})
        if request.url.path.endswith("/backup"):
            assert "session-token" in str(request.url)
            assert "deleteExistingFiles" not in str(request.url)
            return httpx.Response(200, content=store["zip"] or _sample_zip())
        if request.url.path.endswith("/restore"):
            store["zip"] = request.read() if hasattr(request, "content") else b""
            # httpx.Request content is bytes
            body = request.content
            assert b"fileUpload" in body or b"PK" in body
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path.endswith("/records/get"):
            return httpx.Response(200, json={"response": {"records": [{"name": "probe.lab.example.invalid", "type": "A", "ipAddress": "192.0.2.10"}]}})
        return httpx.Response(404)

    sample = _sample_zip()
    store["zip"] = sample
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://tech.example.invalid:5380")
    ops = HttpTechnitium("http://tech.example.invalid:5380", {"username": "admin", "password": "not-in-logs"}, client)
    blob = await ops.backup_zip({})
    assert blob.startswith(b"PK")
    message = await ops.restore_zip(blob, {"zones": True})
    assert message
    assert await ops.probe("lab.example.invalid", "probe.lab.example.invalid") == "192.0.2.10"
    await client.aclose()


def _sample_zip() -> bytes:
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("zones/lab.example.invalid.zone", "probe IN A 192.0.2.10\n")
        archive.writestr("config/dns.config", '{"recursion": "AllowOnlyForPrivateNetworks"}\n')
    return buffer.getvalue()


def test_repo_has_no_lab_secrets_or_real_names():
    root = Path(__file__).resolve().parents[1]
    banned = ("homelab" + "house.com", "BEGIN " + "OPENSSH PRIVATE KEY", "BEGIN " + "RSA PRIVATE KEY", "AKIA")
    targets = [root / "src", root / "ansible", root / "deploy", root / "docs", root / "frontend" / "src", root / "inventory.example.yaml"]
    files: list[Path] = []
    for target in targets:
        if target.is_file():
            files.append(target)
        elif target.exists():
            files.extend(path for path in target.rglob("*") if path.is_file())
    for path in files:
        if path.suffix in {".pyc", ".png"}:
            continue
        text = path.read_text(encoding="utf-8")
        lowered = text.lower()
        for needle in banned:
            assert needle.lower() not in lowered, f"{needle} found in {path}"


def test_expiry_ignore_patterns():
    """docs/adr/0022: a package's unused placeholder cert is never reported."""
    from datetime import datetime, timezone

    from hcms.alerts import collect_alerts
    from hcms.config import get_settings
    from hcms.expiry import ignored, ignore_patterns

    pats = ignore_patterns(" etc/ssl/certs/openmediavault.crt , */dummy*.pem ,")
    assert pats == ["etc/ssl/certs/openmediavault.crt", "*/dummy*.pem"]
    assert ignored("etc/ssl/certs/openmediavault.crt", pats)
    assert ignored("/etc/ssl/certs/openmediavault.crt", pats)
    assert not ignored("etc/ssl/certs/openmediavault-d68b0ce8.crt", pats)
    assert not ignored(None, pats)
    import os
    old = os.environ.get("HCMS_EXPIRY_IGNORE")
    os.environ["HCMS_EXPIRY_IGNORE"] = "etc/ssl/certs/openmediavault.crt"
    get_settings.cache_clear()
    try:
        now = datetime(2026, 12, 7, tzinfo=timezone.utc)
        dev = {"name": "pibox", "expiries": [
            {"name": "etc/ssl/certs/openmediavault.crt", "not_after": "2020-01-25T19:28:33+00:00"},
            {"name": "etc/ssl/certs/real.crt", "not_after": "2026-12-10T00:00:00+00:00"}]}
        alerts = [a for a in collect_alerts([dev], now=now, stale_hours=10**6, restore_ok=None, offnode_ok=None, offnode_configured=False) if a["kind"] == "expiry"]
        assert [a["detail"] for a in alerts] == ["etc/ssl/certs/real.crt expires in 3 days"]
    finally:
        if old is None:
            os.environ.pop("HCMS_EXPIRY_IGNORE", None)
        else:
            os.environ["HCMS_EXPIRY_IGNORE"] = old
        get_settings.cache_clear()
