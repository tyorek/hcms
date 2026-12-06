from __future__ import annotations

from hcms.api import enrollment_todo
from hcms.compliance import evaluate, public_compliance_status


def test_missing_approved_baseline_is_pending_not_drift():
    files = {"export.rsc": b"/ip service\nset telnet disabled=yes\n"}
    report = evaluate("mikrotik", files, {"updates_pending": 0}, None)
    assert report["drift"] is False
    assert report["status"] == "baseline_pending"
    assert public_compliance_status(report["status"]) == "baseline pending approval"
    missing = next(item for item in report["findings"] if item["check_id"] == "common.baseline_missing")
    assert missing["passed"] is True
    assert missing["title"] == "Baseline pending approval"


def test_drift_finding_title_matches_the_result():
    current = {"export.rsc": b"/ip service\nset telnet disabled=no\n"}
    baseline = {"export.rsc": b"/ip service\nset telnet disabled=yes\n"}
    report = evaluate("mikrotik", current, {"updates_pending": 0}, baseline)
    assert report["drift"] is True
    assert report["status"] == "drift"
    finding = next(item for item in report["findings"] if item["check_id"] == "common.config_drift")
    assert finding["passed"] is False
    assert finding["title"] == "Config differs from the approved baseline"
    assert "differs" in finding["detail"].lower()

    matched = evaluate("mikrotik", baseline, {"updates_pending": 0}, baseline)
    finding = next(item for item in matched["findings"] if item["check_id"] == "common.config_drift")
    assert matched["drift"] is False
    assert finding["passed"] is True
    assert finding["title"] == "Config matches the approved baseline"


def test_mikrotik_fingerprint_ignores_export_timestamps():
    baseline = {
        "export.rsc": (
            b"# 2026-12-01 03:45:00 by RouterOS 7.16\n"
            b"# software id = ABCD-1234\n"
            b"/system clock\n"
            b"set date=dec/01/2026 time=03:45:00\n"
            b"/ip service\n"
            b"set telnet disabled=yes\n"
        )
    }
    later = {
        "export.rsc": (
            b"# 2026-12-05 12:00:00 by RouterOS 7.16\n"
            b"# software id = ABCD-1234\n"
            b"/system clock\n"
            b"set date=dec/05/2026 time=12:00:00\n"
            b"/ip service\n"
            b"set telnet disabled=yes\n"
        )
    }
    report = evaluate("mikrotik", later, {"updates_pending": 0}, baseline)
    assert report["drift"] is False
    finding = next(item for item in report["findings"] if item["check_id"] == "common.config_drift")
    assert finding["title"] == "Config matches the approved baseline"


def test_enrollment_todo_clears_after_a_stored_backup():
    meta = {"todo": ["create the key", "open SSH"]}
    assert enrollment_todo(meta, None) == ["create the key", "open SSH"]
    assert enrollment_todo(meta, "2026-12-05T12:00:00-06:00") == []
    assert enrollment_todo({"todo": []}, None) == []
