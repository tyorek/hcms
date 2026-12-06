"""Read-only copy of the Proxmox host. Restore is a runbook, not a push."""

from __future__ import annotations

from hcms.drivers.base import ApplyResult, BackupPayload, Check, DeviceCtx, DriverError, RestorePlan, SafetyError
from hcms.drivers.common import is_simulated, maybe_delay, reject_live_injection, sim_health
from hcms.drivers.simlab import get_lab
from hcms.drivers.ssh import SSHSession

READ_PATHS = (
    "/etc/pve/storage.cfg",
    "/etc/network/interfaces",
    "/etc/pve/datacenter.cfg",
)
DEFAULT_HELPER = "/usr/local/sbin/hcms-pve-collect"

RUNBOOK = """Proxmox restore is manual.

1. On the host console, compare /etc/pve/storage.cfg, /etc/network/interfaces, and /etc/pve/datacenter.cfg with this backup.
2. Restore cluster files from a known-good node or from a vzdump of this host. Do not copy /etc/pve over a running cluster from HCMS.
3. Reboot only after the storage and bridge config match what the guests expect.
HCMS does not write these files.
"""


class ProxmoxDriver:
    type_name = "proxmox"

    async def backup(self, device: DeviceCtx, secret: dict, *, sensitive: bool, dry_run: bool) -> BackupPayload:
        del sensitive
        reject_live_injection(device)
        await maybe_delay(device)
        if is_simulated(device):
            node = get_lab().ensure(device)
            return BackupPayload(
                files={k: bytes(v) for k, v in node.files.items()},
                metadata={"dry_run": dry_run, "read_only": True},
                warnings=["Proxmox restore is a runbook. This backup is read-only."],
            )
        from hcms.drivers.linux import untar_collection
        from hcms.drivers.ssh import quote_cmd

        helper = str(device.meta.get("helper") or DEFAULT_HELPER)
        sudo = bool(device.meta.get("sudo", True))
        argv = (["sudo", "-n"] if sudo else []) + [helper]
        async with SSHSession(device, secret) as ssh:
            code, stdout, stderr = await ssh.run(quote_cmd(argv), timeout=180)
        if code != 0:
            # Fall back to the original three-file read if the helper is not installed yet.
            files: dict[str, bytes] = {}
            async with SSHSession(device, secret) as ssh:
                for path in READ_PATHS:
                    c2, out, err = await ssh.run(f"cat {path}")
                    if c2 != 0:
                        raise DriverError(
                            stderr.decode("utf-8", "replace")[:300]
                            or err.decode("utf-8", "replace")
                            or f"could not read {path}"
                        )
                    files[path.lstrip("/")] = out
                c3, ver, _err = await ssh.run("pveversion -v")
                if c3 == 0:
                    files["metadata/pveversion-v.txt"] = ver
            return BackupPayload(
                files=files,
                metadata={"read_only": True, "helper_missing": True},
                warnings=["Proxmox restore is a runbook.", "pve collect helper was not used; stored the built-in path set."],
            )
        files = untar_collection(stdout)
        return BackupPayload(
            files=files,
            metadata={"read_only": True, "helper": helper},
            warnings=["Proxmox restore is a runbook. Cluster private keys and TLS keys are not collected."],
        )

    async def plan_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> RestorePlan:
        del secret, files, scope, options
        return RestorePlan(
            checks=[Check("runbook-only", True, "HCMS will not write to the Proxmox host", blocking=False)],
            diffs=[],
            warnings=["Restore is a guided runbook."],
            executable=False,
            confirm_phrase="",
            summary=f"Runbook for {device.name}. Nothing will be pushed.",
            runbook=RUNBOOK,
        )

    async def apply_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> ApplyResult:
        del device, secret, files, scope, options
        raise SafetyError("Proxmox restore is a runbook. HCMS does not write to the host.")

    async def facts(self, device: DeviceCtx, secret: dict) -> dict:
        del secret
        if is_simulated(device):
            return dict(get_lab().ensure(device).facts)
        return {"updates_pending": None, "version": "pve", "channel": "manual"}

    async def health(self, device: DeviceCtx, secret: dict) -> Check:
        del secret
        if is_simulated(device):
            return sim_health(device)
        return Check("health", True, "live health is the read-only SSH backup", blocking=False)

    async def upgrade(self, device: DeviceCtx, secret: dict, *, dry_run: bool) -> dict:
        del secret, dry_run
        return {"ok": True, "skipped": True, "output": f"{device.name} is upgraded by hand on the host, not by HCMS"}
