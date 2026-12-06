from __future__ import annotations

import httpx
import pytest

from hcms.drivers.base import DeviceCtx
from hcms.drivers.technitium import HttpTechnitium, TechnitiumDriver
from hcms.drivers.unbound import health_query


def _unbound(meta: dict) -> DeviceCtx:
    return DeviceCtx(id="u1", name="secnode", device_type="unbound", address="192.0.2.10", port=22, meta=meta)


def _tech(meta: dict) -> DeviceCtx:
    return DeviceCtx(id="t1", name="prime", device_type="technitium", address="192.0.2.20", port=5380, meta={**meta, "simulate": False}, secret_ref="file:HCMS_SECRET_TECHNITIUM")


def test_unbound_health_query_defaults_to_root_soa_not_lab_probe():
    assert health_query(_unbound({})) == (".", "SOA")
    assert health_query(_unbound({"probe_name": "probe.lab.example.invalid"})) == ("probe.lab.example.invalid", "A")
    assert health_query(_unbound({"health_name": "google.com"})) == ("google.com", "A")


@pytest.mark.asyncio
async def test_technitium_health_without_probe_uses_api_liveness():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/zones/list"):
            assert "token=t" in str(request.url) or "t" in str(request.url)
            return httpx.Response(200, json={"status": "ok", "response": {"zones": [{"name": "example"}]}})
        if request.url.path.endswith("/records/get"):
            pytest.fail("health must not require a lab probe record")
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ops = HttpTechnitium("http://tech.example.invalid:5380", {"token": "t"}, client)
    ok, detail = await ops.api_ok()
    assert ok is True
    assert "1 zone" in detail
    driver = TechnitiumDriver()
    driver._ops = lambda device, _secret: ops  # type: ignore[method-assign]
    check = await driver.health(_tech({"scheme": "http"}), {"token": "t"})
    assert check.ok is True
    assert "reachable" in check.detail
    await client.aclose()


@pytest.mark.asyncio
async def test_technitium_health_with_configured_probe_still_checks_the_record():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/records/get"):
            return httpx.Response(
                200,
                json={"response": {"records": [{"name": "probe.lab.example.invalid", "type": "A", "ipAddress": "192.0.2.10"}]}},
            )
        return httpx.Response(404)

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ops = HttpTechnitium("http://tech.example.invalid:5380", {"token": "t"}, client)
    driver = TechnitiumDriver()
    driver._ops = lambda device, _secret: ops  # type: ignore[method-assign]
    check = await driver.health(_tech({"scheme": "http", "probe_name": "probe.lab.example.invalid", "zone": "lab.example.invalid"}), {"token": "t"})
    assert check.ok is True
    assert check.detail == "192.0.2.10"
    await client.aclose()
