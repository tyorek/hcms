from __future__ import annotations

import asyncio

import re

from hcms.compliance import config_files
from hcms.diffutil import diff_maps
from hcms.drivers.base import ApplyResult, BackupPayload, Check, DeviceCtx, DriverError, RestorePlan
from hcms.drivers.common import is_simulated, maybe_delay, reject_live_injection, sim_health, sim_upgrade
from hcms.drivers.simlab import get_lab
from hcms.drivers.ssh import SSHSession
from hcms.store import content_hash
from hcms.util import confirm_phrase

RSC_WARNING = (
    "RouterOS /import applies the exported script. It does not delete items that were added after this backup. "
    "Safe mode, or a 3 minute auto-revert scheduler, rolls the import back if verification fails. "
    "A full box replace is the binary backup, and that reboots the router."
)


def revert_commands() -> list[str]:
    """Non-interactive auto-revert. The scheduler imports the rollback export if we do not remove it."""
    return [
        "/system scheduler remove [find name=hcms-revert]",
        '/system script add name=hcms-revert source="/import file-name=hcms-rollback.rsc"',
        '/system scheduler add name=hcms-revert interval=3m on-event="/system script run hcms-revert" start-time=startup',
        "/import file-name=hcms-incoming.rsc",
    ]


def clear_revert_commands() -> list[str]:
    return [
        "/system scheduler remove [find name=hcms-revert]",
        "/system script remove [find name=hcms-revert]",
        "/file remove hcms-incoming.rsc",
        "/file remove hcms-rollback.rsc",
    ]



_SAVE_ERROR_RE = re.compile(r"not enough permissions|failed to save|\bfailure\b", re.IGNORECASE)
_SAVE_OK_RE = re.compile(r"configuration backup saved|backup saved", re.IGNORECASE)


def _ssh_text(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data)


def ssh_combined_output(stdout: bytes | str | None, stderr: bytes | str | None) -> str:
    return (_ssh_text(stdout) + "\n" + _ssh_text(stderr)).strip()


def routeros_save_failed(code: int | None, output: str) -> bool:
    """True when /system backup save should not be treated as success.

    RouterOS often prints errors on stdout and leaves exit_status 0 or null.
    A null status is treated as failure unless the success line is present,
    so a later successful save is not skipped.
    """
    text = output or ""
    if _SAVE_ERROR_RE.search(text):
        return True
    if code is not None and int(code) != 0:
        return True
    if code is None and not _SAVE_OK_RE.search(text):
        return True
    return False


class MikroTikDriver:
    type_name = "mikrotik"

    async def backup(self, device: DeviceCtx, secret: dict, *, sensitive: bool, dry_run: bool) -> BackupPayload:
        reject_live_injection(device)
        await maybe_delay(device)
        if is_simulated(device):
            node = get_lab().ensure(device)
            files = {"export.rsc": bytes(node.files["export.rsc"])}
            warnings = []
            if sensitive:
                files["export.rsc"] = files["export.rsc"] + b"\n# sensitive export simulated; no passwords stored in the fixture\n"
                warnings.append("sensitive export was requested; the simulator does not invent secrets")
            if device.meta.get("fetch_binary_backup", True) and not dry_run:
                files["system.backup"] = bytes(node.files.get("system.backup", b"HCMS\0backup"))
            return BackupPayload(files=files, metadata={"identity": node.facts.get("identity", device.name), "channel": node.facts.get("channel")}, sensitive=sensitive, warnings=warnings)
        async with SSHSession(device, secret) as ssh:
            command = "/export show-sensitive" if sensitive else "/export"
            code, stdout, stderr = await ssh.run(command)
            if code != 0 or not stdout.strip():
                raise DriverError(f"RouterOS export failed: {stderr.decode('utf-8', 'replace')[:300]}")
            files = {"export.rsc": stdout}
            warnings = []
            if sensitive:
                warnings.append("export includes secrets; the backup is marked sensitive and the UI will not render it")
            if device.meta.get("fetch_binary_backup", True) and not dry_run:
                save = "/system backup save name=hcms-once dont-encrypt=yes"
                code, out, err = await ssh.run(save, raw_status=True)
                save_output = ssh_combined_output(out, err)
                if routeros_save_failed(code, save_output):
                    detail = save_output or f"exit_status={code!r}"
                    warnings.append(f"binary backup was skipped: {detail[:200]}")
                else:
                    try:
                        files["system.backup"] = await _sftp_read(ssh, "hcms-once.backup")
                        await ssh.run("/file remove hcms-once.backup")
                    except Exception as exc:
                        detail = save_output or str(exc)
                        warnings.append(f"binary backup was skipped: SFTP failed ({exc}); save output: {detail[:200]}")
            return BackupPayload(
                files=files,
                metadata={"identity": device.meta.get("identity", device.name)},
                sensitive=sensitive,
                warnings=warnings,
            )

    async def plan_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> RestorePlan:
        del options
        scope = scope or "rsc"
        current = await self._current(device, secret)
        checks = [Check("export-present", b"export.rsc" in files or "export.rsc" in files, "backup contains export.rsc")]
        if "export.rsc" not in files:
            checks[0] = Check("export-present", False, "backup has no export.rsc")
        warnings = [RSC_WARNING]
        phrase = confirm_phrase("restore", device.name, scope=None if scope != "binary" else "binary")
        if scope == "binary":
            warnings.append("Binary restore reboots the router. Confirmation requires the BINARY phrase and an explicit reboot acknowledgement.")
            checks.append(Check("binary-present", "system.backup" in files, "backup contains system.backup", True))
        proposed = dict(current)
        if scope == "binary":
            if "system.backup" in files:
                proposed["system.backup"] = files["system.backup"]
            if "export.rsc" in files:
                proposed["export.rsc"] = files["export.rsc"]
        else:
            if "export.rsc" in files:
                proposed["export.rsc"] = files["export.rsc"]
        already = content_hash(config_files("mikrotik", current)) == content_hash(config_files("mikrotik", proposed))
        diffs = [] if already else diff_maps(current, proposed)
        executable = all(item.ok or not item.blocking for item in checks)
        summary = "configuration already matches this backup" if already else f"{len(diffs)} path(s) would change"
        return RestorePlan(checks, diffs, warnings, executable, phrase, summary, already_applied=already)

    async def apply_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> ApplyResult:
        scope = scope or "rsc"
        if scope == "binary" and not options.get("acknowledge_reboot"):
            raise DriverError("binary restore requires acknowledge_reboot")
        plan = await self.plan_restore(device, secret, files, scope=scope, options=options)
        if any((not item.ok) and item.blocking for item in plan.checks):
            return ApplyResult(False, False, False, "precheck failed")
        if plan.already_applied and scope != "binary":
            return ApplyResult(True, False, False, "already at this version; nothing was changed")
        if is_simulated(device):
            return await self._apply_sim(device, files, scope)
        return await self._apply_ssh(device, secret, files, scope)

    async def _apply_sim(self, device: DeviceCtx, files: dict[str, bytes], scope: str) -> ApplyResult:
        node = get_lab().ensure(device)
        previous = {k: bytes(v) for k, v in node.files.items()}
        node.last_method = "safe-mode"
        if scope == "binary":
            node.files["system.backup"] = bytes(files["system.backup"])
            if "export.rsc" in files:
                node.files["export.rsc"] = bytes(files["export.rsc"])
            node.rebooted = True
        else:
            node.files["export.rsc"] = bytes(files["export.rsc"])
        if device.meta.get("inject") == "verify_fail":
            node.files = previous
            node.last_method = "safe-mode-revert"
            node.rebooted = False
            return ApplyResult(False, False, True, "verification failed; safe mode reverted the import", {"method": "safe-mode"})
        identity = node.facts.get("identity", device.name)
        if f"set name={identity}".encode() not in node.files.get("export.rsc", b""):
            node.files = previous
            node.last_method = "safe-mode-revert"
            return ApplyResult(False, False, True, "identity check failed; safe mode reverted the import", {"method": "safe-mode"})
        return ApplyResult(True, True, False, "import verified and safe mode committed", {"method": "safe-mode", "rebooted": node.rebooted})

    async def _apply_ssh(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], scope: str) -> ApplyResult:
        identity = str(device.meta.get("identity") or device.name)
        current = await self._current(device, secret)
        async with SSHSession(device, secret) as ssh:
            if scope == "binary":
                await _sftp_write(ssh, "hcms-once.backup", files["system.backup"])
                code, _out, err = await ssh.run("/system backup load name=hcms-once password=\"\"")
                if code != 0:
                    return ApplyResult(False, False, False, f"backup load failed: {err.decode('utf-8', 'replace')[:300]}")
                return ApplyResult(True, True, False, "binary backup load started; the router will reboot", {"method": "binary-load"})
            await _sftp_write(ssh, "hcms-rollback.rsc", current.get("export.rsc", b""))
            await _sftp_write(ssh, "hcms-incoming.rsc", files["export.rsc"])
            for command in revert_commands():
                code, _out, err = await ssh.run(command)
                if code != 0 and "import" in command:
                    for cleanup in clear_revert_commands():
                        await ssh.run(cleanup)
                    return ApplyResult(False, False, False, f"import failed: {err.decode('utf-8', 'replace')[:300]}", {"method": "auto-revert"})
        try:
            async with SSHSession(device, secret) as check:
                code, out, err = await check.run("/system identity print")
                text = out.decode("utf-8", "replace")
                if code != 0 or identity not in text:
                    raise DriverError(err.decode("utf-8", "replace") or "identity mismatch")
                for command in clear_revert_commands():
                    await check.run(command)
            return ApplyResult(True, True, False, "import verified and the auto-revert scheduler was removed", {"method": "auto-revert"})
        except Exception as exc:
            async with SSHSession(device, secret) as rollback:
                await rollback.run("/import file-name=hcms-rollback.rsc")
                for command in clear_revert_commands():
                    await rollback.run(command)
            return ApplyResult(False, False, True, f"verification failed; rollback export was imported ({exc})", {"method": "auto-revert"})

    async def _current(self, device: DeviceCtx, secret: dict) -> dict[str, bytes]:
        if is_simulated(device):
            node = get_lab().ensure(device)
            return {k: bytes(v) for k, v in node.files.items()}
        payload = await self.backup(device, secret, sensitive=False, dry_run=True)
        return payload.files

    async def facts(self, device: DeviceCtx, secret: dict) -> dict:
        if is_simulated(device):
            return dict(get_lab().ensure(device).facts)
        async with SSHSession(device, secret) as ssh:
            _code, out, _err = await ssh.run("/system package update print")
            text = out.decode("utf-8", "replace")
            if "System is already up to date" not in text and "New version is available" not in text:
                # No check has run since boot: ask once, then poll briefly. Switches without internet stay unknown.
                await ssh.run("/system package update check-for-updates once")
                for _ in range(6):
                    await asyncio.sleep(2)
                    _code, out, _err = await ssh.run("/system package update print")
                    text = out.decode("utf-8", "replace")
                    if "finding out" not in text:
                        break
        if "System is already up to date" in text:
            pending: int | None = 0
        elif "New version is available" in text:
            pending = 1
        else:
            pending = None
        channel = "stable"
        for line in text.splitlines():
            if "channel:" in line:
                channel = line.split(":", 1)[1].strip()
        return {
            "updates_pending": pending,
            "version": device.meta.get("version"),
            "channel": channel,
            "raw": text[:500],
            "allowed_services": list(device.meta.get("allowed_services") or []),
        }

    async def health(self, device: DeviceCtx, secret: dict) -> Check:
        if is_simulated(device):
            return sim_health(device)
        try:
            async with SSHSession(device, secret) as ssh:
                code, out, err = await ssh.run("/system identity print")
        except DriverError as exc:
            return Check("health", False, str(exc))
        return Check("health", code == 0 and bool(out.strip()), err.decode("utf-8", "replace")[:200] or "identity printed")

    async def upgrade(self, device: DeviceCtx, secret: dict, *, dry_run: bool) -> dict:
        if is_simulated(device):
            return sim_upgrade(get_lab().ensure(device), dry_run=dry_run)
        command = "/system package update check-for-updates" if dry_run else "/system package update install"
        async with SSHSession(device, secret) as ssh:
            code, out, err = await ssh.run(command)
        if code != 0:
            raise DriverError(err.decode("utf-8", "replace")[:300] or "package update failed")
        return {"ok": True, "dry_run": dry_run, "runner": "routeros", "output": out.decode("utf-8", "replace")[:500]}


async def _sftp_read(ssh: SSHSession, name: str) -> bytes:
    assert ssh.conn is not None
    async with ssh.conn.start_sftp_client() as sftp:
        async with sftp.open(name, "rb") as handle:
            return await handle.read()


async def _sftp_write(ssh: SSHSession, name: str, data: bytes) -> None:
    if "/" in name or name.startswith("."):
        raise DriverError("refusing a RouterOS filename with a path")
    assert ssh.conn is not None
    async with ssh.conn.start_sftp_client() as sftp:
        async with sftp.open(name, "wb") as handle:
            await handle.write(data)
