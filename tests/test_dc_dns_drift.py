from __future__ import annotations

from hcms.compliance import config_files, evaluate

GPO = "gpo/0F1E2D3C-1111-2222-3333-444455556666/DomainSysvol/GPO/Machine/comment.cmtx"


def _dc_files(zone: bytes, gpo: bytes = b"<policy>one</policy>\n") -> dict[str, bytes]:
    # Domain controller archives use backslashes.
    return {"dns\\ad.example.invalid.dns": zone, GPO.replace("/", "\\"): gpo}


def _paths(report: dict) -> list[str]:
    return [item["path"] for item in report["diff_paths"]]


def test_dc_dns_zone_changes_are_not_drift():
    baseline = _dc_files(b"dc02 1200 A 192.0.2.6\n")
    later = _dc_files(b"dc02 A 192.0.2.6\nnewhost A 192.0.2.77\n")
    later["dns\\new.example.invalid.dns"] = b"@ NS dc02\n"
    report = evaluate("ad_dc", later, {"updates_pending": 0}, baseline)
    assert report["drift"] is False
    assert _paths(report) == []


def test_dc_group_policy_change_is_still_drift():
    baseline = _dc_files(b"dc02 A 192.0.2.6\n")
    later = _dc_files(b"dc02 A 192.0.2.7\n", gpo=b"<policy>two</policy>\n")
    report = evaluate("ad_dc", later, {"updates_pending": 0}, baseline)
    assert report["drift"] is True
    assert _paths(report) == [GPO.replace("0F1E2D3C", "0f1e2d3c")]


def test_dc_zones_are_still_selected_for_restore_comparison():
    assert "dns/ad.example.invalid.dns" in config_files("ad_dc", _dc_files(b"dc02 A 192.0.2.6\n"))


def test_technitium_zone_changes_are_still_drift():
    baseline = {"zones/example.invalid.zone": b"www A 192.0.2.1\n"}
    later = {"zones/example.invalid.zone": b"www A 192.0.2.2\n"}
    assert evaluate("technitium", later, {"updates_pending": 0}, baseline)["drift"] is True
