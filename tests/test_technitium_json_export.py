"""Technitium JSON export (lab-automation-plan 0014)."""
from __future__ import annotations

import json
import struct

from hcms.compliance import config_diff, config_files
from hcms.drivers import technitium
from hcms.technitium_export import readable_technitium_files, technitium_json_export
from hcms.triage import triage_diff


def _sstr(s: str) -> bytes:
    b = s.encode()
    return bytes([len(b)]) + b


def _name(fqdn: str) -> bytes:
    out = b""
    for label in [x for x in fqdn.rstrip(".").split(".") if x]:
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def _rr(owner: str, rtype: int, ttl: int, rdata: bytes) -> bytes:
    return _name(owner) + struct.pack(">HHIH", rtype, 1, ttl, len(rdata)) + rdata


def _rec_info(disabled: bool = False) -> bytes:
    return bytes([9, 2, 1 if disabled else 0]) + _sstr("") + struct.pack("<qI", 1797800000000, 0) + bytes([0])


def _soa(serial: int) -> bytes:
    return _name("ns1.example.invalid") + _name("hostadmin.example.invalid") + struct.pack(">IIIII", serial, 900, 300, 86400, 3600)


def make_zone(zone: str = "example.invalid", hosts: dict[str, str] | None = None, *, serial: int = 10,
              ns: str = "ns1.example.invalid", disabled: set[str] | None = None) -> bytes:
    hosts = {"www": "192.0.2.10", "db": "192.0.2.11"} if hosts is None else hosts
    disabled = disabled or set()
    recs = [
        (_rr(zone, 6, 900, _soa(serial)), _rec_info()),
        (_rr(zone, 2, 14400, _name(ns)), _rec_info()),
    ]
    for host, ip in hosts.items():
        owner = f"{host}.{zone}"
        recs.append((_rr(owner, 1, 3600, bytes(int(x) for x in ip.split("."))), _rec_info(host in disabled)))
    info = bytes([14]) + _sstr(zone) + bytes([1]) + struct.pack("<q", 1797800000000) + bytes([0])  # primary
    info += _sstr("") + bytes([0, 0, 0])  # catalog, overrides
    info += bytes([1, 0])  # query access, acl
    info += bytes([2, 0, 0])  # zone transfer, acl, tsig names
    info += struct.pack("<i", 0)  # history
    info += bytes([1, 0])  # notify, servers
    info += bytes([0, 0])  # update, acl
    info += struct.pack("<i", 0)  # update policies
    info += bytes([0])  # dnssec private keys
    body = b"".join(a + b for a, b in recs)
    return b"DZ" + bytes([4]) + info + struct.pack("<i", len(recs)) + body


def make_settings(*, recursion: int = 3, forwarder: str = "3:dns.quad9.net", password: str = "") -> bytes:
    out = b"DC" + bytes([7]) + _sstr("resolver")
    out += bytes([1]) + bytes([1]) + bytes([0, 0, 0, 0]) + struct.pack("<H", 53)  # one IPv4 endpoint
    out += bytes([0, 0])  # source addresses
    out += struct.pack("<III", 3600, 14400, 900)
    out += bytes([0])  # responsible person (7-bit string)
    out += bytes([0]) + struct.pack("<II", 300, 300)
    out += bytes([0, 0])  # zone transfer / notify networks
    out += bytes([1, 1, 1])  # update checks, ipv6 mode
    out += bytes([0]) + struct.pack("<H", 0)  # udp socket pool
    out += struct.pack("<H", 1232) + bytes([1, 0, 24, 56, 0, 0])
    out += bytes([0, 0])  # qpm prefix limits
    out += struct.pack("<ii", 5, 50) + bytes([0])
    out += struct.pack("<iiiiiii", 2000, 10000, 10000, 60000, 100, 100, 2048) + struct.pack("<i", 2048)
    out += struct.pack("<H", 100)
    out += bytes([0]) + bytes(10)
    out += struct.pack("<iii", 538, 538, 80) + _sstr("") + _sstr("") + struct.pack("<iii", 853, 443, 853)
    out += bytes([0])  # reverse proxy acl
    out += _sstr("") + _sstr(password) + _sstr("X-Real-IP")
    out += bytes([0])  # tsig keys
    out += bytes([recursion, 0])  # recursion + acl
    out += bytes([1, 1, 0])
    out += struct.pack("<iiii", 2, 2000, 3, 10)
    out += bytes([1, 1]) + struct.pack("<III", 30, 30, 30) + struct.pack("<i", 1800)
    out += struct.pack("<q", 10000) + struct.pack("<IIII", 60, 86400, 300, 30)
    out += bytes([1]) + struct.pack("<ii", 2, 2)
    out += bytes([1, 0, 0]) + bytes([0]) + bytes([0]) + struct.pack("<I", 60)
    out += bytes([0])  # proxy none
    fb = forwarder.encode()
    out += bytes([1, 2, len(fb)]) + fb
    out += bytes([0]) + struct.pack("<iii", 2, 2000, 3)
    out += bytes([0, 0, 1]) + struct.pack("<i", 7)
    return out


def make_list(magic: bytes, names: list[str]) -> bytes:
    return magic + bytes([1]) + struct.pack("<i", len(names)) + b"".join(_sstr(n) for n in names)


def _backup(zone: bytes, settings: bytes | None = None) -> dict[str, bytes]:
    return {
        "backup.zip": b"PK\x03\x04binary",
        "dns.config": settings or make_settings(),
        "allowed.config": make_list(b"AZ", []),
        "blocked.config": make_list(b"BZ", ["ads.example.invalid"]),
        "zones/example.invalid.zone": zone,
        "metadata/recursion.json": b'{"recursion": "UseSpecifiedNetworkACL"}',
    }


def test_binary_fixtures_decode_to_text_json():
    exported, warnings = technitium_json_export(_backup(make_zone()))
    assert warnings == []
    assert set(exported) == {
        "export/settings.json", "export/allowed.json", "export/blocked.json", "export/zones/example.invalid.json",
    }
    zone = json.loads(exported["export/zones/example.invalid.json"])
    assert zone["name"] == "example.invalid" and zone["type"] == "Primary"
    kinds = sorted((r["name"], r["type"], r["rData"] if isinstance(r["rData"], str) else r["rData"]["serial"]) for r in zone["records"])
    assert ("www.example.invalid", "A", "192.0.2.10") in kinds
    assert ("example.invalid", "NS", "ns1.example.invalid") in kinds
    settings = json.loads(exported["export/settings.json"])
    assert settings["recursion"] == "UseSpecifiedNetworkACL"
    assert settings["forwarders"] == ["3:dns.quad9.net"]
    assert json.loads(exported["export/blocked.json"]) == {"domains": ["ads.example.invalid"]}


def test_settings_export_never_contains_certificate_password():
    exported, _ = technitium_json_export(_backup(make_zone(), make_settings(password="sup3r-secret-pw")))
    text = exported["export/settings.json"].decode()
    assert "sup3r-secret-pw" not in text
    assert json.loads(text)["dnsTlsCertificatePassword"] == "[set]"


def test_config_view_uses_export_instead_of_binary_files():
    view = config_files("technitium", _backup(make_zone()))
    assert "export/zones/example.invalid.json" in view
    assert "export/settings.json" in view
    assert not any(p.endswith(".zone") or p == "dns.config" for p in view)
    assert all(b"\x00" not in data for data in view.values())


def test_identical_binary_backups_have_no_drift_and_record_change_is_text_diff():
    base = _backup(make_zone())
    assert config_diff("technitium", _backup(make_zone()), base) == []
    changed = _backup(make_zone(hosts={"www": "192.0.2.99", "db": "192.0.2.11"}))
    # One ordinary A change in a small zone is routine churn under the 0016 ratio, so no drift...
    assert config_diff("technitium", changed, base) == []
    # ...but the change is readable text in triage instead of "binary file changed".
    report = triage_diff("technitium", base, changed)
    entry = next(f for f in report["files"] if f["path"] == "export/zones/example.invalid.json")
    assert entry["category"] != "unclassified"
    assert "binary" not in entry.get("note", "")
    assert entry["category"] == "volatile" and "within threshold" in entry.get("note", "")
    before = readable_technitium_files(base)["export/zones/example.invalid.json"].decode()
    after = readable_technitium_files(changed)["export/zones/example.invalid.json"].decode()
    assert "192.0.2.10" in before and "192.0.2.99" in after


def test_ns_change_in_binary_zone_is_flagged_as_protected():
    base = _backup(make_zone())
    changed = _backup(make_zone(ns="rogue.example.invalid"))
    report = triage_diff("technitium", base, changed)
    entry = next(f for f in report["files"] if f["path"] == "export/zones/example.invalid.json")
    assert entry["category"] == "security"


def test_settings_change_is_text_diff():
    base = _backup(make_zone())
    changed = _backup(make_zone(), make_settings(recursion=1))
    diffs = config_diff("technitium", changed, base)
    assert [d["path"] for d in diffs] == ["export/settings.json"]


def test_undecodable_binary_zone_is_kept_and_warned():
    files = _backup(b"DZ\x09garbage")
    exported, warnings = technitium_json_export(files)
    assert "export/zones/example.invalid.json" not in exported
    assert warnings and "zones/example.invalid.zone" in warnings[0]
    view = readable_technitium_files(files)
    assert view["zones/example.invalid.zone"] == b"DZ\x09garbage"


def test_text_zone_exports_are_unchanged():
    files = {"zones/example.invalid.zone": b"@ 3600 IN SOA ns1 hostadmin 1 900 600 86400 3600\n"}
    assert readable_technitium_files(files) == files


def test_driver_module_imports_export():
    assert technitium.technitium_json_export is technitium_json_export
