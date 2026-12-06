"""OPNsense config download. Restore is a runbook. The API is never used to push a config."""

from __future__ import annotations

import httpx

from hcms.drivers.base import ApplyResult, BackupPayload, Check, DeviceCtx, DriverError, RestorePlan, SafetyError
from hcms.drivers.common import is_simulated, maybe_delay, reject_live_injection, sim_health
from hcms.drivers.simlab import get_lab

RUNBOOK = """OPNsense restore is manual.

1. Download config.xml from this backup onto a workstation you trust.
2. On the firewall, open System, Configuration, Backups, and restore that file from the console session.
3. HCMS will not POST the config back to the API.
"""


class OpnSenseDriver:
    type_name = "opnsense"

    async def backup(self, device: DeviceCtx, secret: dict, *, sensitive: bool, dry_run: bool) -> BackupPayload:
        del sensitive
        reject_live_injection(device)
        await maybe_delay(device)
        if is_simulated(device):
            node = get_lab().ensure(device)
            return BackupPayload(
                files={k: bytes(v) for k, v in node.files.items()},
                metadata={"dry_run": dry_run},
                warnings=["OPNsense restore is a runbook. The API is download-only."],
            )
        key = secret.get("api_key") or secret.get("key")
        api_secret = secret.get("api_secret") or secret.get("secret")
        if not key or not api_secret:
            raise DriverError("OPNsense secret needs api_key and api_secret")
        # Documented Core BackupController: GET /api/core/backup/download/$host
        # "this" is the local host. /api/core/backup/backup/download is not an endpoint.
        url = f"https://{device.address}:{device.port}/api/core/backup/download/this"
        verify = device.meta.get("ca_file") or True
        async with httpx.AsyncClient(timeout=60, verify=verify) as client:
            response = await client.get(url, auth=(str(key), str(api_secret)))
        if response.status_code >= 400:
            raise DriverError(f"OPNsense backup API returned {response.status_code}")
        body = response.content
        if b"<opnsense" not in body.lower() and b"<?xml" not in body.lower():
            raise DriverError("OPNsense response was not a config document")
        return BackupPayload(files={"config.xml": body}, warnings=["OPNsense restore is a runbook."])

    async def plan_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> RestorePlan:
        del secret, files, scope, options
        return RestorePlan(
            checks=[Check("runbook-only", True, "HCMS will not push a config to OPNsense", blocking=False)],
            diffs=[],
            warnings=["Restore is a guided runbook. There is no automated push."],
            executable=False,
            confirm_phrase="",
            summary=f"Runbook for {device.name}. The API will not be written.",
            runbook=RUNBOOK,
        )

    async def apply_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> ApplyResult:
        del device, secret, files, scope, options
        raise SafetyError("OPNsense restore is a runbook. HCMS does not push config.")

    async def facts(self, device: DeviceCtx, secret: dict) -> dict:
        del secret
        if is_simulated(device):
            return dict(get_lab().ensure(device).facts)
        return {"updates_pending": None, "version": "opnsense", "channel": "manual"}

    async def health(self, device: DeviceCtx, secret: dict) -> Check:
        del secret
        if is_simulated(device):
            return sim_health(device)
        return Check("health", True, "live health is a successful config download", blocking=False)

    async def upgrade(self, device: DeviceCtx, secret: dict, *, dry_run: bool) -> dict:
        del secret, dry_run
        return {"ok": True, "skipped": True, "output": f"{device.name} firmware is applied from the firewall UI, not by HCMS"}
