import asyncio

from hcms.chunking import encode_chunks
from hcms.drivers import addc
from hcms.drivers.base import DeviceCtx

DEVICE = DeviceCtx(id="2", name="dc02", device_type="ad_dc", address="dc02.ad.example.invalid", port=5986, meta={"simulate": False})
SECRET = {"username": "hcms-backup@ad.example.invalid", "password": "p", "transport": "kerberos"}


def payload(files, *lines):
    return "\r\n".join([*lines, *encode_chunks(addc._zip_files(files)).splitlines()])


def run(monkeypatch, outputs):
    seen = []

    class Fake:
        def __init__(self, device, secret):
            self.address = device.address

        async def ps(self, script):
            seen.append(self.address)
            return 0, outputs[self.address], ""

    monkeypatch.setattr(addc, "_WinRM", Fake)
    result = asyncio.run(addc.AdDcDriver().backup(DEVICE, SECRET, sensitive=False, dry_run=False))
    return result, seen


def test_script_skips_local_export_on_non_pdc():
    script = addc.collection_script(trigger_system_state=False)
    assert script.index("HCMSPDC $pdc") < script.index("Backup-GPO -All") < script.index("HCMSTEP start dns")


def test_non_pdc_takes_gpos_from_the_pdc(monkeypatch):
    outputs = {
        DEVICE.address: payload({"metadata/repadmin.txt": b"ok"}, "HCMSPDC DC01.ad.example.invalid"),
        "dc01.ad.example.invalid": payload({"gpo/manifest.xml": b"<m/>"}),
    }
    result, seen = run(monkeypatch, outputs)
    assert seen == [DEVICE.address, "dc01.ad.example.invalid"]
    assert result.files["gpo/manifest.xml"] == b"<m/>" and "metadata/repadmin.txt" in result.files
    assert not any(w.startswith("gpo") for w in result.warnings)


def test_pdc_outside_the_domain_gets_no_credentials(monkeypatch):
    result, seen = run(monkeypatch, {DEVICE.address: payload({}, "HCMSPDC evil.other.invalid")})
    assert seen == [DEVICE.address]
    assert any(w.startswith("gpo failed") for w in result.warnings)


def test_pdc_unreachable_is_a_warning(monkeypatch):
    result, seen = run(monkeypatch, {DEVICE.address: payload({}, "HCMSPDC dc01.ad.example.invalid")})
    assert any(w.startswith("gpo failed: export on dc01") for w in result.warnings)


def test_pdc_itself_makes_one_session(monkeypatch):
    result, seen = run(monkeypatch, {DEVICE.address: payload({"gpo/manifest.xml": b"<m/>"})})
    assert seen == [DEVICE.address] and "gpo/manifest.xml" in result.files


def test_windows_zip_paths_are_normalised():
    files = addc._unzip_payload(addc._zip_files({"gpo\\manifest.xml": b"<m/>", "metadata\\gpo-error.txt": b"denied"}))
    assert set(files) == {"gpo/manifest.xml", "metadata/gpo-error.txt"}
    assert any("denied" in w for w in addc.metadata_file_warnings(files))


def test_restore_accepts_a_backup_stored_with_backslashes():
    device = DeviceCtx(id="1", name="dc01", device_type="ad_dc", address="x", port=5986, meta={"simulate": True})
    plan = asyncio.run(addc.AdDcDriver().plan_restore(device, {}, {"gpo\\manifest.xml": b"<m/>"}, scope="gpo", options={}))
    assert not any(c.name == "gpo-present" and not c.ok for c in plan.checks)


def test_empty_folders_survive_collection_and_storage(tmp_path):
    from datetime import datetime

    from hcms import store

    files = addc._unzip_payload(addc._zip_files({"gpo\\a\\Scripts\\": b"", "gpo\\a\\x.xml": b"<x/>"}))
    assert files["gpo/a/Scripts/"] == b""
    assert addc._unzip_payload(addc._zip_files(files)) == files
    rel = store._write_dated_tree(tmp_path, device_name="dc02", when=datetime(2026, 1, 1), digest="d", unique="u", files=files, manifest={})
    assert (tmp_path / rel / "gpo/a/Scripts").is_dir()
