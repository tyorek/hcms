"""SSH collection of Linux host config. Restore stays a runbook."""

from __future__ import annotations

import re
import tarfile
from io import BytesIO

from hcms.drivers.base import ApplyResult, BackupPayload, Check, DeviceCtx, DriverError, RestorePlan
from hcms.drivers.common import is_simulated, maybe_delay, reject_live_injection, sim_health, sim_upgrade
from hcms.drivers.fixtures import default_files
from hcms.drivers.simlab import get_lab
from hcms.drivers.ssh import SSHSession, quote_cmd
from hcms.aptstatus import parse_apt_status
from hcms.util import confirm_phrase

DEFAULT_HELPER = "/usr/local/sbin/hcms-linux-collect"
RUNBOOK = """Linux config restore is manual.

1. Compare the collected /etc, unit files, package list, and compose files with the host.
2. Copy back only the files you intend to change. Do not restore password databases, private keys, or application databases from this archive (they are not collected).
3. Guest disk images are still the hypervisor's job.
HCMS does not write these files.
"""


def untar_collection(blob: bytes) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=BytesIO(blob), mode="r:") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            name = member.name.lstrip("./")
            if name.startswith("/") or ".." in name.split("/"):
                raise DriverError("collection archive contains an unsafe path")
            handle = archive.extractfile(member)
            if handle is None:
                continue
            files[name] = handle.read()
    if not files:
        raise DriverError("collection archive was empty")
    return files


_OSSEC_DROP = re.compile(r"(^|/)(client\.keys|authd\.pass|sslmanager[^/]*|[^/]+\.(key|pem|cdb)|merged\.mg)$")
_OSSEC_XML_SECRET = re.compile(rb"<(key|password|auth_pass|api_key|token)>[^<]*</")


def scrub_ossec(files: dict[str, bytes]) -> list[str]:
    """Defence in depth for /var/ossec collection (docs/adr/0030): drop key material, blank inline secrets.

    The helper already excludes these; this guards against an old or modified helper on the host."""
    dropped = []
    for name in list(files):
        if not name.startswith("var/ossec/"):
            continue
        if name.startswith(("var/ossec/logs/", "var/ossec/queue/", "var/ossec/var/", "var/ossec/stats/",
                            "var/ossec/api/configuration/security/")) or _OSSEC_DROP.search(name):
            files.pop(name)
            dropped.append(name)
            continue
        if name.endswith((".conf", ".xml")):
            files[name] = _OSSEC_XML_SECRET.sub(lambda m: b"<" + m.group(1) + b">REDACTED</", files[name])
    return dropped


class LinuxDriver:
    type_name = "linux"

    def _helper(self, device: DeviceCtx) -> str:
        return str(device.meta.get("helper") or DEFAULT_HELPER)

    async def backup(self, device: DeviceCtx, secret: dict, *, sensitive: bool, dry_run: bool) -> BackupPayload:
        del sensitive
        reject_live_injection(device)
        await maybe_delay(device)
        if is_simulated(device):
            node = get_lab().ensure(device)
            files = {k: bytes(v) for k, v in node.files.items()} or default_files("linux", device.name)
            return BackupPayload(
                files=files,
                metadata={"dry_run": dry_run, "read_only": True},
                warnings=["Linux restore is a runbook. This backup is read-only."],
            )
        helper = self._helper(device)
        sudo = bool(device.meta.get("sudo", True))
        argv = (["sudo", "-n"] if sudo else []) + [helper]
        async with SSHSession(device, secret) as ssh:
            code, stdout, stderr = await ssh.run(quote_cmd(argv), timeout=180)
        if code != 0:
            raise DriverError(stderr.decode("utf-8", "replace")[:400] or f"{helper} failed")
        files = untar_collection(stdout)
        warnings = ["Linux restore is a runbook. Password databases, private keys, and application DB files are not collected."]
        dropped = scrub_ossec(files)
        if dropped:
            warnings.append(f"dropped {len(dropped)} Wazuh key/runtime file(s) the helper should not have sent; update the helper")
        metadata: dict = {"read_only": True, "helper": helper}
        apt = parse_apt_status(files)
        if apt is not None:
            metadata["apt"] = apt
        # Unprivileged status probes; no sudo rule needed.
        status_cmd = (
            "s=$(timedatectl show -p NTPSynchronized --value 2>/dev/null); "
            "if [ \"$s\" = yes ]; then echo ntp=ok; elif [ -n \"$s\" ]; then echo ntp=unsynchronised; else echo ntp=unknown; fi; "
            "echo failed_units=$(systemctl --failed --no-legend --plain 2>/dev/null | grep -c .)"
        )
        try:
            async with SSHSession(device, secret) as ssh:
                scode, sout, _serr = await ssh.run(status_cmd, timeout=30)
            if scode == 0 and sout:
                files["metadata/host-status.txt"] = sout
            else:
                warnings.append("host status probe returned no data")
        except Exception as exc:  # noqa: BLE001 - status is best effort
            warnings.append(f"host status probe failed: {str(exc)[:120]}")
        return BackupPayload(files=files, metadata=metadata, sensitive=False, warnings=warnings)

    async def plan_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> RestorePlan:
        del secret, files, scope, options
        return RestorePlan(
            checks=[Check("runbook-only", True, "HCMS will not write to this Linux host", blocking=False)],
            diffs=[],
            warnings=["Restore is a guided runbook."],
            executable=False,
            confirm_phrase="",
            summary=f"Runbook for {device.name}. Nothing will be pushed.",
            runbook=RUNBOOK,
        )

    async def apply_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> ApplyResult:
        del device, secret, files, scope, options
        raise DriverError("Linux restore is a runbook. HCMS does not write to the host.")

    async def facts(self, device: DeviceCtx, secret: dict) -> dict:
        del secret
        if is_simulated(device):
            return dict(get_lab().ensure(device).facts)
        apt = device.meta.get("apt") if isinstance(device.meta.get("apt"), dict) else None
        out = {"updates_pending": apt.get("upgradable") if apt else None, "version": device.meta.get("version"), "channel": "apt"}
        if apt:
            out["apt"] = apt
        return out

    async def health(self, device: DeviceCtx, secret: dict) -> Check:
        del secret
        if is_simulated(device):
            return sim_health(device)
        return Check("health", True, "live health is the read-only SSH collection", blocking=False)

    async def upgrade(self, device: DeviceCtx, secret: dict, *, dry_run: bool) -> dict:
        del secret
        if is_simulated(device):
            plan = sim_upgrade(get_lab().ensure(device), dry_run=dry_run)
            plan["playbook"] = "upgrade-linux-hosts.yml"
            return plan
        phrase = confirm_phrase("upgrade", device.name)
        return {"ok": True, "dry_run": dry_run, "runner": "ansible", "playbook": "upgrade-linux-hosts.yml", "confirm_phrase": phrase}
