from __future__ import annotations

from hcms.compliance import config_diff, evaluate
from hcms.drivers.fixtures import default_facts, default_files
from tests.conftest import add_device, login, wait_job
from tests.test_flows import _backup


def _report(device_type: str, current: dict[str, bytes], baseline: dict[str, bytes]):
    facts = default_facts(device_type, "node")
    return evaluate(device_type, current, facts, baseline)


def test_identical_mikrotik_exports_with_new_timestamps_are_not_diff():
    baseline = default_files("mikrotik", "edge")
    later = {
        "export.rsc": (
            b"# 2026-12-05 13:00:00 by RouterOS 7.16\n"
            + baseline["export.rsc"]
            + b"/system clock\nset date=dec/05/2026 time=13:00:00\n"
        ),
        "system.backup": b"HCMS-MIKROTIK-BACKUP\0edge-later",
    }
    report = _report("mikrotik", later, baseline)
    assert report["drift"] is False
    assert report["diff_paths"] == []
    assert report["status"] == "compliant"


def test_identical_ad_collections_with_new_backup_ids_and_times_are_not_diff():
    policy = b"[General]\nVersion=1\n"
    zone = b"; exported 2026-12-01\n@ IN SOA ns.example.invalid. host.example.invalid. 10 3600 600 86400 60\nprobe IN A 192.0.2.10\n"
    later_zone = b"; exported 2026-12-05\n@ IN SOA ns.example.invalid. host.example.invalid. 10 3600 600 86400 60\nprobe IN A 192.0.2.10\n"
    guid = "11111111-2222-3333-4444-555555555555"
    baseline = {
        "gpo/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/bkupInfo.xml": (
            f"<BackupInst><GPOGuid>{{{guid}}}</GPOGuid><BackupTime>2026-12-01T00:00:00</BackupTime>"
            f"<ID>{{aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa}}</ID></BackupInst>"
        ).encode(),
        "gpo/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/Backup.xml": (
            f"<GroupPolicy><GPOGuid>{{{guid}}}</GPOGuid><BackupTime>2026-12-01T00:00:00</BackupTime></GroupPolicy>"
        ).encode(),
        "gpo/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/gpreport.xml": b"<report>Generated 2026-12-01</report>",
        f"gpo/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/DomainSysvol/GPO/Gpt.ini": policy,
        "dns/lab.example.invalid.dns": zone,
        "metadata/dcdiag.txt": b"passed test Connectivity at 2026-12-01 00:00:00\n",
        "metadata/repadmin.txt": b"Replication Summary Start Time: 2026-12-01 00:00:00\n",
    }
    later = {
        "gpo/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/bkupInfo.xml": (
            f"<BackupInst><GPOGuid>{{{guid}}}</GPOGuid><BackupTime>2026-12-05T13:00:00</BackupTime>"
            f"<ID>{{bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb}}</ID></BackupInst>"
        ).encode(),
        "gpo/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/Backup.xml": (
            f"<GroupPolicy><GPOGuid>{{{guid}}}</GPOGuid><BackupTime>2026-12-05T13:00:00</BackupTime></GroupPolicy>"
        ).encode(),
        "gpo/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/gpreport.xml": b"<report>Generated 2026-12-05</report>",
        f"gpo/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb/DomainSysvol/GPO/Gpt.ini": policy,
        "dns/lab.example.invalid.dns": later_zone,
        "metadata/dcdiag.txt": b"passed test Connectivity at 2026-12-05 13:00:00\n",
        "metadata/repadmin.txt": b"Replication Summary Start Time: 2026-12-05 13:00:00\n",
    }
    report = _report("ad_dc", later, baseline)
    assert report["diff_paths"] == [], report["diff_paths"]
    assert report["drift"] is False


def test_identical_technitium_exports_with_new_timestamps_are_not_diff():
    baseline = {
        "config/dns.config": b'{"recursion": "AllowOnlyForPrivateNetworks", "lastModified": "2026-12-01T00:00:00Z", "b": 1, "a": 2}',
        "zones/lab.example.invalid.zone": b"; dumped 2026-12-01\n@ IN SOA ns.lab.example.invalid. host. 1 3600 600 86400 60\nprobe IN A 192.0.2.10\n",
        "backup.zip": b"PK\x03\x04not-a-real-zip",
        "metadata/probe.txt": b"192.0.2.10\n",
    }
    later = {
        "config/dns.config": b'{"a": 2, "recursion": "AllowOnlyForPrivateNetworks", "lastModified": "2026-12-05T13:00:00Z", "b": 1}',
        "zones/lab.example.invalid.zone": b"; dumped 2026-12-05\n@ IN SOA ns.lab.example.invalid. host. 1 3600 600 86400 60\nprobe IN A 192.0.2.10\n",
        "backup.zip": b"PK\x03\x04different-mtime-bytes",
        "metadata/probe.txt": b"192.0.2.11\n",
    }
    report = _report("technitium", later, baseline)
    assert report["diff_paths"] == [], report["diff_paths"]
    assert report["drift"] is False


def test_identical_unbound_conf_with_comment_timestamps_are_not_diff():
    conf = b"server:\n    access-control: 192.0.2.0/24 allow\n    hide-identity: yes\n    hide-version: yes\n    val-permissive-mode: no\n"
    baseline = {"unbound.conf": b"# collected 2026-12-01\n" + conf}
    later = {"unbound.conf": b"# collected 2026-12-05\n" + conf, "metadata/collected-at.txt": b"2026-12-05T13:00:00\n"}
    report = _report("unbound", later, baseline)
    assert report["diff_paths"] == []
    assert report["drift"] is False


def test_identical_linux_config_ignores_collected_at_packages_and_adjtime():
    ssh = b"PermitRootLogin no\nPasswordAuthentication no\n"
    baseline = {
        "etc/ssh/sshd_config": ssh,
        "etc/adjtime": b"0.0 1764000000 0.0\n",
        "packages/dpkg-query.txt": b"unattended-upgrades\t1.0\n",
        "metadata/collected-at.txt": b"2026-12-01T00:00:00-06:00\n",
        "systemd/list-unit-files.txt": b"ssh.service enabled\n",
        "sshd.txt": b"permitrootlogin no\npasswordauthentication no\n",
        "host.txt": b"unattended-upgrades installed\nntp=ok\nfailed_units=0\n",
    }
    later = {
        "etc/ssh/sshd_config": ssh,
        "etc/adjtime": b"0.1 1765000000 0.0\n",
        "packages/dpkg-query.txt": b"unattended-upgrades\t1.1\n",
        "metadata/collected-at.txt": b"2026-12-05T13:00:00-06:00\n",
        "systemd/list-unit-files.txt": b"ssh.service enabled\napt-daily.timer enabled\n",
        "sshd.txt": b"permitrootlogin no\npasswordauthentication no\n",
        "host.txt": b"unattended-upgrades installed\nntp=ok\nfailed_units=0\n",
    }
    report = _report("linux", later, baseline)
    assert report["diff_paths"] == [], report["diff_paths"]
    assert report["drift"] is False


def test_identical_proxmox_config_ignores_status_and_collection_time():
    storage = b"dir: local\n\tpath /var/lib/vz\n"
    baseline = {
        "etc/pve/storage.cfg": storage,
        "etc/network/interfaces": b"auto vmbr0\niface vmbr0 inet static\n",
        "etc/pve/datacenter.cfg": b"keyboard: en-us\n",
        "etc/pve/.members": b'{"nodelist":{"pve":{"ip":"192.0.2.2","online":1}}}\n',
        "etc/pve/nodes/pve/lrm_status": b"timestamp: 1\n",
        "metadata/collected-at.txt": b"2026-12-01T00:00:00\n",
    }
    later = {
        "etc/pve/storage.cfg": storage,
        "etc/network/interfaces": b"auto vmbr0\niface vmbr0 inet static\n",
        "etc/pve/datacenter.cfg": b"keyboard: en-us\n",
        "etc/pve/.members": b'{"nodelist":{"pve":{"ip":"192.0.2.2","online":1,"last":99}}}\n',
        "etc/pve/nodes/pve/lrm_status": b"timestamp: 99\n",
        "metadata/collected-at.txt": b"2026-12-05T13:00:00\n",
    }
    report = _report("proxmox", later, baseline)
    assert report["diff_paths"] == [], report["diff_paths"]
    assert report["drift"] is False


def test_identical_opnsense_config_ignores_revision_timestamp():
    inner = b"<opnsense><system><hostname>fw-edge</hostname></system>"
    baseline = { "config.xml": b'<?xml version="1.0"?>' + inner + b"<revision><time>1764000000</time><description>backup</description></revision></opnsense>\n" }
    later = { "config.xml": b'<?xml version="1.0"?>' + inner + b"<revision><time>1765000000</time><description>auto backup</description></revision></opnsense>\n" }
    report = _report("opnsense", later, baseline)
    assert report["diff_paths"] == [], report["diff_paths"]
    assert report["drift"] is False


def test_real_content_change_still_lists_the_path():
    baseline = {"export.rsc": b"/ip service\nset telnet disabled=yes\n"}
    current = {"export.rsc": b"/ip service\nset telnet disabled=no\n"}
    report = _report("mikrotik", current, baseline)
    assert report["drift"] is True
    assert report["diff_paths"] == [{"path": "export.rsc", "change": "changed"}]
    assert "export.rsc (changed)" in next(item for item in report["findings"] if item["check_id"] == "common.config_drift")["detail"]


def test_config_diff_is_separate_from_policy_findings():
    files = {
        "unbound.conf": b"server:\n    access-control: 0.0.0.0/0 allow\n    hide-identity: no\n    hide-version: no\n    val-permissive-mode: yes\n"
    }
    report = evaluate("unbound", files, {"updates_pending": 2}, files)
    assert report["drift"] is False
    assert report["diff_paths"] == []
    failed = {item["check_id"] for item in report["findings"] if not item["passed"]}
    assert "unbound.not_open_resolver" in failed
    assert "common.updates_pending" in failed
    assert "common.config_drift" not in failed
    assert report["status"] == "findings"


def test_linux_real_sshd_change_is_a_diff():
    baseline = {"etc/ssh/sshd_config": b"PermitRootLogin no\n", "metadata/collected-at.txt": b"t1\n"}
    later = {"etc/ssh/sshd_config": b"PermitRootLogin yes\n", "metadata/collected-at.txt": b"t2\n"}
    assert config_diff("linux", later, baseline) == [{"path": "etc/ssh/sshd_config", "change": "changed"}]


import pytest


@pytest.mark.asyncio
async def test_compliance_scan_stores_no_backup_version(hcms):
    client, _data = hcms
    await login(client)
    device = await add_device(client, "edge", "mikrotik")
    first = await _backup(client, device["id"])
    approved = await client.post(f"/api/backups/{first['result']['id']}/baseline")
    assert approved.status_code == 200, approved.text
    before = (await client.get(f"/api/devices/{device['id']}/backups")).json()
    scan = await client.post(f"/api/devices/{device['id']}/compliance")
    report = await wait_job(client, scan.json()["id"])
    assert report["status"] == "succeeded", report
    assert report["result"]["status"] in {"compliant", "findings"}
    assert report["result"].get("stored") is False
    after = (await client.get(f"/api/devices/{device['id']}/backups")).json()
    assert [row["id"] for row in after] == [row["id"] for row in before]
    scan2 = await client.post(f"/api/devices/{device['id']}/compliance")
    report2 = await wait_job(client, scan2.json()["id"])
    assert report2["result"]["drift"] is False
    after2 = (await client.get(f"/api/devices/{device['id']}/backups")).json()
    assert [row["id"] for row in after2] == [row["id"] for row in before]


def test_ad_gpo_rekeys_windows_backup_xml_id_and_ignores_directory_entries():
    guid = "11111111-2222-3333-4444-555555555555"
    core = (
        "<GroupPolicyCoreSettings><ID><![CDATA[{" + guid + "}]]></ID>"
        "<DisplayName>Lab baseline</DisplayName></GroupPolicyCoreSettings>"
    )
    backup_xml = (
        '<?xml version="1.0" encoding="utf-8"?>'
        "<GroupPolicyBackupScheme><GroupPolicyObject>" + core + "</GroupPolicyObject></GroupPolicyBackupScheme>"
    ).encode()
    policy = b"[General]\nVersion=1\n"
    baseline = {
        r"gpo\{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}\Backup.xml": backup_xml,
        r"gpo\{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}\DomainSysvol\\": b"",
        r"gpo\{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}\DomainSysvol\GPO\Gpt.ini": policy,
        "dns/lab.example.invalid.dns": b"@ IN SOA ns.example.invalid. host. 10 3600 600 86400 60\nprobe IN A 192.0.2.10\n",
    }
    later = {
        r"gpo\{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}\Backup.xml": backup_xml,
        r"gpo\{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}\DomainSysvol\GPO\Gpt.ini": policy,
        "dns/lab.example.invalid.dns": (
            b"@ IN SOA ns.example.invalid. host. (\n"
            b"                        99         ; serial number\n"
            b"                        3600\n 600\n 86400\n 60 )\n"
            b"probe IN A 192.0.2.10\n"
        ),
    }
    report = _report("ad_dc", later, baseline)
    assert report["diff_paths"] == [], report["diff_paths"]
    assert report["drift"] is False


def test_linux_fake_hwclock_and_pve_clusterlog_are_not_diff():
    linux_base = {"etc/ssh/sshd_config": b"PermitRootLogin no\n", "etc/fake-hwclock.data": b"2026-12-01 00:00:00\n"}
    linux_later = {"etc/ssh/sshd_config": b"PermitRootLogin no\n", "etc/fake-hwclock.data": b"2026-12-05 13:00:00\n"}
    assert _report("linux", linux_later, linux_base)["drift"] is False
    pve_base = {"etc/pve/storage.cfg": b"dir: local\n", "etc/pve/.clusterlog": b"log 1\n"}
    pve_later = {"etc/pve/storage.cfg": b"dir: local\n", "etc/pve/.clusterlog": b"log 2\n"}
    assert _report("proxmox", pve_later, pve_base)["drift"] is False
