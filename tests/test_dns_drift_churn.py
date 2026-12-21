from __future__ import annotations

import json
from pathlib import Path

from hcms.compliance import config_diff, evaluate
from hcms.config import Settings
from hcms.dns_drift import DnsDriftPolicy, evaluate_zone_drift, load_dns_drift_policy
from hcms.triage import triage_diff


def _make_zone(extra_lines: list[str] | None = None, *, host_count: int = 24, soa_serial: int = 100) -> bytes:
    lines = [
        f"@ 3600 IN SOA ns1.example.invalid. hostmaster.example.invalid. ({soa_serial} 900 600 86400 3600)",
        "@ 3600 IN NS ns1.example.invalid.",
        "@ 3600 IN NS ns2.example.invalid.",
        "@ 600 IN A 192.0.2.5",
        "dc01 600 IN A 192.0.2.6",
        "dc02 600 IN A 192.0.2.7",
        "pve 600 IN A 192.0.2.2",
        "hcms 600 IN A 192.0.2.120",
        "_ldap._tcp 600 IN SRV 0 100 389 dc01.example.invalid.",
        "_kerberos._tcp 600 IN SRV 0 100 88 dc01.example.invalid.",
    ]
    for i in range(1, host_count + 1):
        lines.append(f"workstation-{i:02d} 300 IN A 198.51.100.{i}")
    if extra_lines:
        lines.extend(extra_lines)
    return ("\n".join(lines) + "\n").encode("utf-8")


def test_ordinary_record_churn_within_threshold_is_ignored_and_triaged_volatile():
    base = {"zones/example.invalid.zone": _make_zone(soa_serial=100)}
    later_zone = _make_zone(
        extra_lines=[
            "laptop-99 300 IN A 198.51.100.99",
            "phone-01 300 IN AAAA 2001:db8::99",
        ],
        soa_serial=101,
    )
    later = {"zones/example.invalid.zone": later_zone}

    assert config_diff("technitium", later, base) == []
    report = evaluate("technitium", later, {"updates_pending": 0}, base)
    assert report["drift"] is False
    assert report["diff_paths"] == []

    tri = triage_diff("technitium", base, later)
    assert tri["verdict"] == "agent_approvable"
    assert tri["files"][0]["category"] == "volatile"
    assert "within threshold" in tri["files"][0]["note"]


def test_protected_record_types_always_flag_drift_and_security_triage():
    base = {"zones/example.invalid.zone": _make_zone()}

    # 1. NS record change
    ns_changed = _make_zone().replace(b"ns2.example.invalid.", b"ns9.attacker.invalid.")
    r_ns = evaluate("technitium", {"zones/example.invalid.zone": ns_changed}, {"updates_pending": 0}, base)
    assert r_ns["drift"] is True
    assert r_ns["diff_paths"][0]["reason"] == "protected_record_changed"

    # 2. SOA owner / mname change (not just serial)
    soa_changed = _make_zone().replace(b"SOA ns1.example.invalid.", b"SOA evil.example.invalid.")
    r_soa = evaluate("technitium", {"zones/example.invalid.zone": soa_changed}, {"updates_pending": 0}, base)
    assert r_soa["drift"] is True
    assert r_soa["diff_paths"][0]["reason"] == "protected_record_changed"

    # 3. _ldap SRV record change
    srv_changed = _make_zone().replace(b"389 dc01.example.invalid.", b"389 rogue.example.invalid.")
    r_srv = evaluate("technitium", {"zones/example.invalid.zone": srv_changed}, {"updates_pending": 0}, base)
    assert r_srv["drift"] is True
    assert r_srv["diff_paths"][0]["reason"] == "protected_record_changed"

    # 4. Added TXT / CNAME / MX record
    txt_added = _make_zone(extra_lines=["workstation-01 300 IN TXT \"v=spf1 ~all\""])
    r_txt = evaluate("technitium", {"zones/example.invalid.zone": txt_added}, {"updates_pending": 0}, base)
    assert r_txt["drift"] is True
    assert r_txt["diff_paths"][0]["reason"] == "protected_record_changed"

    tri = triage_diff("technitium", base, {"zones/example.invalid.zone": srv_changed})
    assert tri["verdict"] == "needs_admin"
    assert tri["files"][0]["category"] == "security"
    assert "protected DNS change" in tri["files"][0]["note"]


def test_protected_owner_names_and_ptr_targets_always_flag():
    base = {"zones/example.invalid.zone": _make_zone()}

    # Single A record change on dc01 (1 of 34 records = 3%, well below threshold) must still flag.
    dc_changed = _make_zone().replace(b"dc01 600 IN A 192.0.2.6", b"dc01 600 IN A 192.0.2.66")
    rep = evaluate("technitium", {"zones/example.invalid.zone": dc_changed}, {"updates_pending": 0}, base)
    assert rep["drift"] is True
    assert rep["diff_paths"][0]["reason"] == "protected_record_changed"
    assert "dc01 A" in rep["diff_paths"][0]["detail"]

    # Zone apex @ A record change must flag.
    apex_changed = _make_zone().replace(b"@ 600 IN A 192.0.2.5", b"@ 600 IN A 192.0.2.55")
    rep_apex = evaluate("technitium", {"zones/example.invalid.zone": apex_changed}, {"updates_pending": 0}, base)
    assert rep_apex["drift"] is True

    # Reverse zone PTR pointing to a protected host (dc01 / pve) must flag, while workstation PTR churn is ignored.
    ptr_lines = [
        "@ 3600 IN SOA ns1.example.invalid. hostmaster.example.invalid. (10 900 600 86400 3600)",
        "@ 3600 IN NS ns1.example.invalid.",
        "6 600 IN PTR dc01.ad.example.invalid.",
    ] + [f"{i} 300 IN PTR host-{i}.example.invalid." for i in range(10, 30)]
    ptr_base = {"zones/2.0.192.in-addr.arpa.zone": ("\n".join(ptr_lines) + "\n").encode()}

    ptr_ok = ptr_base["zones/2.0.192.in-addr.arpa.zone"].replace(b"host-15.example.invalid.", b"host-15-new.example.invalid.")
    assert evaluate("technitium", {"zones/2.0.192.in-addr.arpa.zone": ptr_ok}, {"updates_pending": 0}, ptr_base)["drift"] is False

    ptr_dc = ptr_base["zones/2.0.192.in-addr.arpa.zone"].replace(b"dc01.ad.example.invalid.", b"hijacked.example.invalid.")
    rep_ptr = evaluate("technitium", {"zones/2.0.192.in-addr.arpa.zone": ptr_dc}, {"updates_pending": 0}, ptr_base)
    assert rep_ptr["drift"] is True
    assert rep_ptr["diff_paths"][0]["reason"] == "protected_record_changed"


def test_extreme_churn_count_threshold_flags_even_when_ratio_is_small():
    # 100 workstations + 10 infra = 110 records. Changing 11 workstations = 10% (<25%) but >10 records.
    base = {"zones/big.example.invalid.zone": _make_zone(host_count=100)}
    later_text = _make_zone(host_count=100).decode("utf-8")
    for i in range(1, 12):
        later_text = later_text.replace(f"198.51.100.{i}\n", f"198.51.100.{i + 120}\n")
    later = {"zones/big.example.invalid.zone": later_text.encode("utf-8")}

    rep = evaluate("technitium", later, {"updates_pending": 0}, base)
    assert rep["drift"] is True
    assert rep["diff_paths"][0]["reason"] == "extreme_churn"
    assert "11 of 110" in rep["diff_paths"][0]["detail"]

    tri = triage_diff("technitium", base, later)
    assert tri["verdict"] == "needs_admin"
    assert tri["files"][0]["category"] == "security"
    assert "extreme DNS zone churn" in tri["files"][0]["note"]


def test_extreme_churn_ratio_threshold_flags_even_when_count_is_small():
    # 10 workstations + 10 infra = 20 records. Changing 6 workstations = 30% (>25%), even though 6 <= 10.
    base = {"zones/small.example.invalid.zone": _make_zone(host_count=10)}
    later_text = _make_zone(host_count=10).decode("utf-8")
    for i in range(1, 7):
        later_text = later_text.replace(f"198.51.100.{i}\n", f"198.51.100.{i + 100}\n")
    later = {"zones/small.example.invalid.zone": later_text.encode("utf-8")}

    rep = evaluate("technitium", later, {"updates_pending": 0}, base)
    assert rep["drift"] is True
    assert rep["diff_paths"][0]["reason"] == "extreme_churn"
    assert "30%" in rep["diff_paths"][0]["detail"]


def test_ad_dc_dns_zones_remain_excluded_per_hcms_ad_access_0007():
    # Even a protected NS change or 100% churn in an ad_dc dns/ file is still ignored for drift.
    base = {"dns\\ad.example.invalid.dns": _make_zone()}
    later = {"dns\\ad.example.invalid.dns": b"@ 3600 IN NS ns9.example.invalid.\n"}
    rep = evaluate("ad_dc", later, {"updates_pending": 0}, base)
    assert rep["drift"] is False
    assert rep["diff_paths"] == []


def test_json_zone_export_supports_churn_and_protected_rules():
    base_obj = {
        "zone": "example.invalid",
        "dnssecStatus": "Unsigned",
        "records": [
            {"name": "@", "type": "NS", "ttl": 3600, "rData": {"nameServer": "ns1.example.invalid."}},
            {"name": "dc01", "type": "A", "ttl": 600, "rData": {"ipAddress": "192.0.2.6"}},
        ]
        + [{"name": f"client-{i}", "type": "A", "ttl": 300, "rData": {"ipAddress": f"198.51.100.{i}"}} for i in range(1, 21)],
    }
    churn_obj = json.loads(json.dumps(base_obj))
    churn_obj["records"][2]["rData"]["ipAddress"] = "198.51.100.201"
    assert evaluate(
        "technitium",
        {"zones/example.invalid.json": json.dumps(churn_obj).encode()},
        {"updates_pending": 0},
        {"zones/example.invalid.json": json.dumps(base_obj).encode()},
    )["drift"] is False

    prot_obj = json.loads(json.dumps(base_obj))
    prot_obj["records"][1]["rData"]["ipAddress"] = "192.0.2.99"
    rep = evaluate(
        "technitium",
        {"zones/example.invalid.json": json.dumps(prot_obj).encode()},
        {"updates_pending": 0},
        {"zones/example.invalid.json": json.dumps(base_obj).encode()},
    )
    assert rep["drift"] is True
    assert rep["diff_paths"][0]["reason"] == "protected_record_changed"

    meta_obj = json.loads(json.dumps(base_obj))
    meta_obj["dnssecStatus"] = "Signed"
    rep_meta = evaluate(
        "technitium",
        {"zones/example.invalid.json": json.dumps(meta_obj).encode()},
        {"updates_pending": 0},
        {"zones/example.invalid.json": json.dumps(base_obj).encode()},
    )
    assert rep_meta["drift"] is True
    assert rep_meta["diff_paths"][0]["reason"] == "protected_metadata_changed"


def test_binary_technitium_zone_still_flags_drift_without_crashing():
    base = {"zones/example.invalid.zone": b"DZ\x00\x01\x00\x02payload-one"}
    later = {"zones/example.invalid.zone": b"DZ\x00\x01\x00\x02payload-two"}
    diffs = config_diff("technitium", later, base)
    assert diffs == [{"path": "zones/example.invalid.zone", "change": "changed"}]


def test_custom_config_file_and_env_overrides(tmp_path: Path):
    cfg_file = tmp_path / "dns-drift.json"
    cfg_file.write_text(
        json.dumps(
            {
                "churn_max_records": 2,
                "churn_max_ratio": 0.50,
                "extra_protected_owners": ["printer-hq*"],
            }
        ),
        encoding="utf-8",
    )
    settings_from_file = Settings(dns_drift_config=str(cfg_file))
    pol = load_dns_drift_policy(settings_from_file)
    assert pol.churn_max_records == 2
    assert pol.churn_max_ratio == 0.50
    assert "printer-hq*" in pol.protected_owners

    # Extra protected owner from JSON file triggers drift on 1 record change.
    base = {"zones/example.invalid.zone": _make_zone(extra_lines=["printer-hq-1 300 IN A 198.51.100.200"])}
    changed = {
        "zones/example.invalid.zone": base["zones/example.invalid.zone"].replace(b"198.51.100.200", b"198.51.100.201")
    }
    assert evaluate("technitium", changed, {"updates_pending": 0}, base, dns_policy=pol)["drift"] is True

    # 3 ordinary workstation changes exceed the custom max_records=2 threshold.
    three_changed = _make_zone().decode("utf-8")
    for i in range(1, 4):
        three_changed = three_changed.replace(f"198.51.100.{i}\n", f"198.51.100.{i + 200}\n")
    res = evaluate_zone_drift(
        "zones/example.invalid.zone",
        _make_zone(),
        three_changed.encode("utf-8"),
        policy=pol,
    )
    assert res.drift is True
    assert res.reason == "extreme_churn"

    # Env vars take precedence over JSON file.
    settings_env = Settings(
        dns_drift_config=str(cfg_file),
        dns_churn_max_records=15,
        dns_extra_protected_owners="nas-vault*",
    )
    pol_env = load_dns_drift_policy(settings_env)
    assert pol_env.churn_max_records == 15
    assert "printer-hq*" in pol_env.protected_owners
    assert "nas-vault*" in pol_env.protected_owners
