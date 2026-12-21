from __future__ import annotations

from hcms.compliance import config_diff, evaluate, normalize_config_file

# lab-automation-plan 0016: OPNsense rewrites persisted_at on every model node and <revision> on every saved change,
# so a fresh baseline drifted again right away. Both are ignored; the settings under the nodes are still judged.

BASE = (
    b"<opnsense>\n"
    b"<revision><username>root@192.0.2.9</username><time>1734400000.1</time><description>/api/x</description></revision>\n"
    b'<OPNsense><Firewall version="1.0.4" persisted_at="1734400000.1111"><Alias><name>web</name><content>192.0.2.10</content></Alias></Firewall>\n'
    b'<Unbound version="1.0.0" persisted_at=\'1734400000.2222\'><enabled>1</enabled></Unbound></OPNsense>\n'
    b"</opnsense>\n"
)


def _later(
    persisted: bytes = b"1734999999.9999", revision_time: bytes = b"1734999999.9", alias: bytes = b"192.0.2.10", extra: bytes = b""
) -> bytes:
    return (
        b"<opnsense>\n"
        b"<revision><username>root@192.0.2.9</username><time>" + revision_time + b"</time><description>/api/y</description></revision>\n"
        b'<OPNsense><Firewall version="1.0.4" persisted_at="' + persisted + b'"><Alias><name>web</name><content>' + alias + b"</content></Alias></Firewall>\n"
        b"<Unbound version=\"1.0.0\" persisted_at='" + persisted + b"'><enabled>1</enabled></Unbound>" + extra + b"</OPNsense>\n"
        b"</opnsense>\n"
    )


def _paths(report: dict) -> list[str]:
    return [item["path"] for item in report["diff_paths"]]


def test_persisted_at_attribute_is_removed_in_both_quote_styles():
    out = normalize_config_file("opnsense", "config.xml", BASE)
    assert b"persisted_at" not in out
    assert b'<Firewall version="1.0.4">' in out and b'<Unbound version="1.0.0">' in out
    assert b"<revision" not in out


def test_persisted_at_element_forms_are_removed_without_eating_neighbours():
    data = b"<a><persisted_at>1</persisted_at><keep>1</keep><persisted_at x='1'/><keep>2</keep><persisted_at>2</persisted_at></a>\n"
    out = normalize_config_file("opnsense", "config.xml", data)
    assert b"persisted_at" not in out
    assert b"<keep>1</keep>" in out and b"<keep>2</keep>" in out


def test_save_stamps_alone_are_not_drift():
    assert config_diff("opnsense", {"config.xml": _later()}, {"config.xml": BASE}) == []
    report = evaluate("opnsense", {"config.xml": _later()}, {"updates_pending": 0}, {"config.xml": BASE})
    assert report["drift"] is False


def test_a_real_setting_change_is_still_drift_even_with_new_stamps():
    changed = _later(alias=b"198.51.100.66")
    assert config_diff("opnsense", {"config.xml": changed}, {"config.xml": BASE}) == [{"path": "config.xml", "change": "changed"}]
    report = evaluate("opnsense", {"config.xml": changed}, {"updates_pending": 0}, {"config.xml": BASE})
    assert report["drift"] is True and _paths(report) == ["config.xml"]


def test_a_new_setting_block_is_still_drift():
    added = _later(extra=b"<Authorized><user>mallory</user></Authorized>")
    assert config_diff("opnsense", {"config.xml": added}, {"config.xml": BASE}) == [{"path": "config.xml", "change": "changed"}]
