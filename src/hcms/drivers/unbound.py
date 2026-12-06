from __future__ import annotations

import re
import tarfile
import uuid
from io import BytesIO

from hcms.compliance import config_files
from hcms.diffutil import diff_maps
from hcms.drivers.base import ApplyResult, BackupPayload, Check, DeviceCtx, DriverError, RestorePlan, blocking_failed
from hcms.drivers.common import is_simulated, maybe_delay, reject_live_injection, sim_health, sim_upgrade
from hcms.drivers.simlab import get_lab
from hcms.drivers.ssh import LocalShell, SSHSession, quote_cmd
from hcms.store import content_hash
from hcms.util import PROBE_RE, confirm_phrase

_STAGE_RE = re.compile(r"^/tmp/hcms-unbound-[0-9a-f]{32}$")


def _probe_name(device: DeviceCtx) -> str:
    name = str(device.meta.get("probe_name") or "probe.lab.example.invalid")
    if not PROBE_RE.match(name):
        raise DriverError("probe name contains unsupported characters")
    return name


def _dns_port(device: DeviceCtx) -> int:
    port = int(device.meta.get("dns_port") or 53)
    if port < 1 or port > 65535:
        raise DriverError("dns_port is out of range")
    return port



def health_query(device: DeviceCtx) -> tuple[str, str]:
    """Name and type used for a liveness check.

    Restore verification still uses probe_name when it is configured.
    Health must not require a lab fixture record that production resolvers do not have.
    """
    name = str(device.meta.get("health_name") or device.meta.get("probe_name") or "")
    if name:
        if not PROBE_RE.match(name):
            raise DriverError("probe name contains unsupported characters")
        return name, "A"
    return ".", "SOA"


def local_data_ip(files: dict[str, bytes], name: str) -> str | None:
    pattern = re.compile(
        rf"local-data:\s*\"?{re.escape(name)}\.?\s+IN\s+A\s+([0-9.]+)\"?",
        re.IGNORECASE,
    )
    for data in files.values():
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        match = pattern.search(text)
        if match:
            return match.group(1)
    return None


def _is_cert(path: str, data: bytes) -> bool:
    lowered = path.lower()
    return lowered.endswith((".pem", ".key", ".pfx")) or b"PRIVATE KEY" in data[:2048]


def merge_tree(current: dict[str, bytes], backup: dict[str, bytes], *, include_certs: bool) -> dict[str, bytes]:
    merged = dict(current)
    for path in list(merged):
        if path in config_files("unbound", {path: merged[path]}) and path not in backup:
            del merged[path]
    for path, data in backup.items():
        if not include_certs and _is_cert(path, data):
            continue
        merged[path] = data
    return merged


def _untar(blob: bytes) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    with tarfile.open(fileobj=BytesIO(blob), mode="r:") as archive:
        for member in archive.getmembers():
            if not member.isfile():
                continue
            name = member.name.lstrip("./")
            if name.startswith("/") or ".." in name.split("/"):
                raise DriverError("unbound archive contains an unsafe path")
            handle = archive.extractfile(member)
            if handle is None:
                continue
            files[name] = handle.read()
    if "unbound.conf" not in files:
        raise DriverError("unbound archive has no unbound.conf")
    return files


class _SimOps:
    def __init__(self, device: DeviceCtx):
        self.device = device
        self.node = get_lab().ensure(device)
        self._prev: dict[str, bytes] | None = None
        self._failed = False

    async def fetch(self) -> dict[str, bytes]:
        return {k: bytes(v) for k, v in self.node.files.items()}

    async def check(self, files: dict[str, bytes]) -> tuple[bool, str]:
        text = files.get("unbound.conf", b"").decode("utf-8", "replace")
        if "server:" not in text:
            return False, "unbound-checkconf: missing server: block"
        if "not-a-directive" in text:
            return False, "unbound-checkconf: unknown directive not-a-directive"
        return True, "unbound-checkconf: no errors"

    async def apply(self, files: dict[str, bytes]) -> None:
        self._prev = {k: bytes(v) for k, v in self.node.files.items()}
        self.node.files = {k: bytes(v) for k, v in files.items()}
        self.node.last_method = "unbound-checkconf+reload"

    async def rollback(self) -> None:
        if self._prev is not None:
            self.node.files = self._prev
            self.node.last_method = "rollback"

    async def query(self, name: str, port: int, qtype: str = "A") -> tuple[int, str]:
        del qtype
        if self.device.meta.get("inject") == "verify_fail" and not self._failed:
            self._failed = True
            return 1, ""
        text = self.node.files.get("unbound.conf", b"").decode("utf-8", "replace")
        if re.search(r"interface:\s+192\.0\.2\.50\b", text):
            return 1, ""
        ip = local_data_ip(self.node.files, name)
        if not ip:
            return 1, ""
        return 0, ip


class _ShellOps:
    def __init__(self, device: DeviceCtx, secret: dict):
        self.device = device
        self.secret = secret
        self.helper = str(device.meta.get("helper") or "/usr/local/sbin/hcms-unbound-apply")
        self.sudo = bool(device.meta.get("sudo", True))
        self.stage = f"/tmp/hcms-unbound-{uuid.uuid4().hex}"
        if not _STAGE_RE.match(self.stage):
            raise DriverError("internal stage path was rejected")
        self._shell = None

    async def _client(self):
        if self._shell is not None:
            return self._shell
        if self.device.meta.get("transport") == "local":
            if self.device.address not in {"127.0.0.1", "localhost"}:
                raise DriverError("local transport is only allowed when the address is localhost")
            env = {}
            if self.device.meta.get("unbound_etc"):
                env["UNBOUND_ETC"] = str(self.device.meta["unbound_etc"])
                env["UNBOUND_PREV"] = str(self.device.meta.get("unbound_prev") or f"{env['UNBOUND_ETC']}.prev")
            self._shell = LocalShell(env)
            return self._shell
        self._shell = await SSHSession(self.device, self.secret).__aenter__()
        return self._shell

    async def close(self) -> None:
        if isinstance(self._shell, SSHSession):
            await self._shell.__aexit__(None, None, None)
        self._shell = None

    def _cmd(self, args: list[str]) -> str:
        argv = (["sudo", "-n"] if self.sudo else []) + [self.helper, *args]
        return quote_cmd(argv)

    async def fetch(self) -> dict[str, bytes]:
        shell = await self._client()
        code, stdout, stderr = await shell.run(self._cmd(["fetch"]), timeout=120)
        if code != 0:
            raise DriverError(f"unbound fetch failed: {stderr.decode('utf-8', 'replace')[:400]}")
        return _untar(stdout)

    async def check(self, files: dict[str, bytes]) -> tuple[bool, str]:
        shell = await self._client()
        await shell.upload_tree(self.stage, files)
        code, _stdout, stderr = await shell.run(self._cmd(["check", self.stage]), timeout=60)
        detail = stderr.decode("utf-8", "replace").strip() or "unbound-checkconf: no errors"
        return code == 0, detail[:2000]

    async def apply(self, files: dict[str, bytes]) -> None:
        shell = await self._client()
        await shell.upload_tree(self.stage, files)
        code, _stdout, stderr = await shell.run(self._cmd(["apply", self.stage]), timeout=60)
        if code != 0:
            raise DriverError(f"unbound apply failed: {stderr.decode('utf-8', 'replace')[:400]}")

    async def rollback(self) -> None:
        shell = await self._client()
        code, _stdout, stderr = await shell.run(self._cmd(["rollback"]), timeout=60)
        if code != 0:
            raise DriverError(f"unbound rollback failed: {stderr.decode('utf-8', 'replace')[:400]}")

    async def query(self, name: str, port: int, qtype: str = "A") -> tuple[int, str]:
        shell = await self._client()
        qtype = qtype if qtype in {"A", "AAAA", "SOA", "NS", "TXT"} else "A"
        code, stdout, _stderr = await shell.run(
            f"dig +time=2 +tries=1 @127.0.0.1 -p {port} {shlex_name(name)} {qtype} +short",
            timeout=15,
        )
        return code, stdout.decode("utf-8", "replace").strip().splitlines()[0] if stdout.strip() else ""

    async def cleanup(self) -> None:
        shell = await self._client()
        await shell.run(f"rm -rf {self.stage}", timeout=15)


def shlex_name(name: str) -> str:
    if not PROBE_RE.match(name):
        raise DriverError("probe name contains unsupported characters")
    return name


class UnboundDriver:
    type_name = "unbound"

    def _ops(self, device: DeviceCtx, secret: dict):
        if is_simulated(device):
            return _SimOps(device)
        return _ShellOps(device, secret)

    async def backup(self, device: DeviceCtx, secret: dict, *, sensitive: bool, dry_run: bool) -> BackupPayload:
        del sensitive, dry_run
        reject_live_injection(device)
        await maybe_delay(device)
        ops = self._ops(device, secret)
        try:
            files = await ops.fetch()
        finally:
            await _close(ops)
        warnings = []
        if any(_is_cert(path, data) for path, data in files.items()):
            warnings.append("backup contains key material; the UI hides it and restore skips it unless include_certs is set")
        return BackupPayload(files=files, metadata={"probe_name": _probe_name(device), "dns_port": _dns_port(device)}, sensitive=False, warnings=warnings)

    async def plan_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> RestorePlan:
        del scope
        include_certs = bool(options.get("include_certs"))
        ops = self._ops(device, secret)
        warnings = [
            "Restore runs unbound-checkconf before reload. A failed probe query rolls the previous tree back and reloads again.",
        ]
        if not include_certs:
            warnings.append("Certificate and key files in the backup are kept out of the restore so a newer DoT certificate is not overwritten.")
        try:
            current = await ops.fetch()
            merged = merge_tree(current, files, include_certs=include_certs)
            ok, detail = await ops.check(merged)
        finally:
            await _close(ops)
        checks = [Check("unbound-checkconf", ok, detail)]
        phrase = confirm_phrase("restore", device.name)
        already = content_hash(config_files("unbound", current)) == content_hash(config_files("unbound", merged))
        diffs = [] if already else diff_maps(current, merged)
        executable = ok
        summary = "configuration already matches this backup" if already else f"{len(diffs)} path(s) would change"
        if not ok:
            summary = "precheck failed; nothing will be reloaded"
            executable = False
        return RestorePlan(checks, diffs, warnings, executable, phrase, summary, already_applied=already)

    async def apply_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> ApplyResult:
        del scope
        include_certs = bool(options.get("include_certs"))
        ops = self._ops(device, secret)
        try:
            current = await ops.fetch()
            merged = merge_tree(current, files, include_certs=include_certs)
            ok, detail = await ops.check(merged)
            if not ok:
                return ApplyResult(False, False, False, f"precheck failed: {detail}", {"check": detail})
            if content_hash(config_files("unbound", current)) == content_hash(config_files("unbound", merged)):
                return ApplyResult(True, False, False, "already at this version; nothing was changed")
            try:
                await ops.apply(merged)
            except Exception as exc:
                await ops.rollback()
                return ApplyResult(False, False, True, f"apply failed and the previous tree was restored: {exc}")
            code, answer = await ops.query(_probe_name(device), _dns_port(device))
            expected = local_data_ip(merged, _probe_name(device))
            verified = code == 0 and (expected is None or answer.strip() == expected)
            if verified:
                return ApplyResult(True, True, False, "reloaded and the probe query matched", {"answer": answer})
            await ops.rollback()
            code2, answer2 = await ops.query(_probe_name(device), _dns_port(device))
            return ApplyResult(
                False,
                False,
                True,
                "probe query failed after reload; previous configuration was restored",
                {"answer": answer, "rollback_query_ok": code2 == 0, "rollback_answer": answer2},
            )
        finally:
            await _close(ops)

    async def facts(self, device: DeviceCtx, secret: dict) -> dict:
        del secret
        if is_simulated(device):
            return dict(get_lab().ensure(device).facts)
        return {"updates_pending": None, "version": device.meta.get("version"), "channel": "apt"}

    async def health(self, device: DeviceCtx, secret: dict) -> Check:
        if is_simulated(device):
            return sim_health(device)
        ops = self._ops(device, secret)
        try:
            qname, qtype = health_query(device)
            code, answer = await ops.query(qname, _dns_port(device), qtype)
        except DriverError as exc:
            return Check("health", False, str(exc))
        finally:
            await _close(ops)
        return Check("health", code == 0 and bool(answer), answer or "no answer")

    async def upgrade(self, device: DeviceCtx, secret: dict, *, dry_run: bool) -> dict:
        del secret
        if is_simulated(device):
            return sim_upgrade(get_lab().ensure(device), dry_run=dry_run)
        return {
            "ok": True,
            "dry_run": dry_run,
            "runner": "ansible",
            "playbook": "upgrade-linux-dns.yml",
            "version": device.meta.get("version"),
        }


async def _close(ops) -> None:
    close = getattr(ops, "close", None)
    cleanup = getattr(ops, "cleanup", None)
    if cleanup is not None:
        try:
            await cleanup()
        except Exception:
            pass
    if close is not None:
        await close()


def blocking(plan: RestorePlan) -> bool:
    return blocking_failed(plan.checks)
