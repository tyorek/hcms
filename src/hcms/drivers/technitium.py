from __future__ import annotations

import json

import asyncio
import io
import zipfile
from typing import Any

import httpx

from hcms.compliance import config_files
from hcms.diffutil import diff_maps
from hcms.drivers.base import ApplyResult, BackupPayload, Check, DeviceCtx, DriverError, RestorePlan
from hcms.drivers.common import is_simulated, maybe_delay, reject_live_injection, sim_health, sim_upgrade
from hcms.drivers.simlab import get_lab
from hcms.store import content_hash, is_secret_material
from hcms.technitium_export import technitium_json_export
from hcms.util import confirm_phrase

DEFAULT_OPTIONS = {
    "zones": True,
    "dnsSettings": True,
    "allowedZones": True,
    "blockedZones": True,
    "blockLists": False,
    "logs": False,
    "stats": False,
    "scopes": False,
    "apps": False,
    "authConfig": False,
    "logSettings": False,
    "webServiceSettings": False,
    "clusterConfig": False,
    "deleteExistingFiles": False,
}


def safe_url(url: str) -> str:
    import re

    return re.sub(r"(?i)(token|pass)=[^&\s]+", r"\1=[redacted]", url)


def _params(options: dict, *, restore: bool) -> dict[str, str]:
    merged = dict(DEFAULT_OPTIONS)
    merged.update(options or {})
    if not restore:
        merged.pop("deleteExistingFiles", None)
    return {key: "true" if bool(value) else "false" for key, value in merged.items() if key != "include_certs"}


def extract_zip(blob: bytes) -> dict[str, bytes]:
    if not blob.startswith(b"PK"):
        raise DriverError("Technitium backup is not a zip archive")
    files: dict[str, bytes] = {"backup.zip": blob}
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            for info in archive.infolist():
                name = info.filename
                if name.endswith("/") or info.is_dir():
                    continue
                if name.startswith("/") or ".." in name.split("/"):
                    raise DriverError("Technitium backup contains an unsafe path")
                files[name] = archive.read(info)
    except zipfile.BadZipFile as exc:
        raise DriverError("Technitium backup zip is corrupt") from exc
    return files


def _rebuild_zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path, data in sorted(files.items()):
            if path == "backup.zip" or is_secret_material(path, data):
                continue
            archive.writestr(path, data)
    return buffer.getvalue()


def expected_probe(files: dict[str, bytes], name: str) -> str | None:
    parsed = _probe_from_files(files, name)
    if parsed:
        return parsed
    note = files.get("metadata/probe.txt", b"").decode("utf-8", "replace").strip()
    return note or None


def _probe_from_files(files: dict[str, bytes], name: str) -> str | None:
    needle = name.split(".")[0]
    for path, data in files.items():
        if "zone" not in path.lower():
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        for line in text.splitlines():
            if needle in line and " IN A " in f" {line}":
                parts = line.split()
                if parts and _ip(parts[-1]):
                    return parts[-1]
            if line.strip().endswith(" IN A") or " IN A " in line:
                parts = line.split()
                if len(parts) >= 4 and parts[-2] == "A" and name.startswith(parts[0]) and _ip(parts[-1]):
                    return parts[-1]
    return None


def _ip(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    return all(part.isdigit() and 0 <= int(part) <= 255 for part in parts)


def _find_ip(obj: Any, wanted: str) -> str | None:
    if isinstance(obj, dict):
        label = str(obj.get("name") or obj.get("domain") or obj.get("recordName") or "")
        ip = obj.get("ipAddress") or obj.get("ip")
        if ip and _ip(str(ip)) and (not label or wanted.rstrip(".") in label or label in wanted):
            return str(ip)
        for value in obj.values():
            found = _find_ip(value, wanted)
            if found:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_ip(item, wanted)
            if found:
                return found
    return None


class HttpTechnitium:
    def __init__(self, base: str, secret: dict, client: httpx.AsyncClient | None = None):
        self.base = base.rstrip("/")
        self.secret = secret
        self._client = client

    def _session(self):
        if self._client is not None:
            return _NullContext(self._client)
        return httpx.AsyncClient(timeout=120)

    async def _token(self, client: httpx.AsyncClient) -> str:
        if self.secret.get("token"):
            return str(self.secret["token"])
        if not self.secret.get("username") or not self.secret.get("password"):
            raise DriverError("Technitium secret needs a token or a username and password")
        try:
            response = await client.get(
                f"{self.base}/api/user/login",
                params={
                    "user": self.secret["username"],
                    "pass": self.secret["password"],
                    "tokenName": "hcms",
                    "includeInfo": "true",
                },
            )
        except httpx.HTTPError as exc:
            raise DriverError(safe_url(str(exc))) from None
        if response.status_code >= 400:
            raise DriverError(f"Technitium login returned HTTP {response.status_code}")
        try:
            body = response.json()
        except ValueError as exc:
            raise DriverError("Technitium login did not return JSON") from exc
        if body.get("status") != "ok" or not body.get("token"):
            raise DriverError("Technitium login was rejected")
        return str(body["token"])

    async def backup_zip(self, options: dict) -> bytes:
        async with self._session() as client:
            token = await self._token(client)
            try:
                response = await client.get(
                    f"{self.base}/api/settings/backup",
                    params={"token": token, **_params(options, restore=False)},
                )
            except httpx.HTTPError as exc:
                raise DriverError(safe_url(str(exc))) from None
            if response.status_code >= 400:
                raise DriverError(f"Technitium backup returned HTTP {response.status_code}")
            if not response.content.startswith(b"PK"):
                raise DriverError("Technitium backup response was not a zip")
            return response.content

    async def recursion_settings(self) -> dict:
        """Only the recursion policy keys from /api/settings/get (dns.config in the backup is binary)."""
        async with self._session() as client:
            token = await self._token(client)
            try:
                response = await client.get(f"{self.base}/api/settings/get", params={"token": token})
            except httpx.HTTPError as exc:
                raise DriverError(safe_url(str(exc))) from None
            if response.status_code >= 400:
                raise DriverError(f"Technitium settings returned HTTP {response.status_code}")
            try:
                body = response.json().get("response") or {}
            except ValueError as exc:
                raise DriverError("Technitium settings did not return JSON") from exc
            return {k: v for k, v in body.items() if "recursion" in k.lower()}

    async def restore_zip(self, blob: bytes, options: dict) -> str:
        async with self._session() as client:
            token = await self._token(client)
            try:
                response = await client.post(
                    f"{self.base}/api/settings/restore",
                    params={"token": token, **_params(options, restore=True)},
                    files={"fileUpload": ("backup.zip", blob, "application/zip")},
                )
            except httpx.HTTPError as exc:
                raise DriverError(safe_url(str(exc))) from None
            if response.status_code >= 400:
                raise DriverError(f"Technitium restore returned HTTP {response.status_code}")
            text = response.text[:300]
            if text and "error" in text.lower() and '"status":"ok"' not in text.replace(" ", "").lower():
                if '"status": "error"' in text or '"status":"error"' in text:
                    raise DriverError("Technitium restore reported an error")
            return "restore accepted"

    async def probe(self, zone: str, record: str) -> str | None:
        async with self._session() as client:
            token = await self._token(client)
            response = await client.get(
                f"{self.base}/api/zones/records/get",
                params={"token": token, "domain": record, "zone": zone, "listZone": "true"},
            )
            if response.status_code >= 400:
                return None
            try:
                return _find_ip(response.json(), record)
            except ValueError:
                return None

    async def api_ok(self) -> tuple[bool, str]:
        """Liveness check that does not require a lab probe record."""
        async with self._session() as client:
            token = await self._token(client)
            try:
                response = await client.get(f"{self.base}/api/zones/list", params={"token": token})
            except httpx.HTTPError as exc:
                raise DriverError(safe_url(str(exc))) from None
            if response.status_code >= 400:
                return False, f"Technitium API returned HTTP {response.status_code}"
            try:
                body = response.json()
            except ValueError:
                return False, "Technitium API did not return JSON"
            if body.get("status") != "ok":
                return False, str(body.get("errorMessage") or "Technitium API returned an error")
            response_body = body.get("response") or {}
            zones = response_body.get("zones") if isinstance(response_body, dict) else None
            if zones is None:
                zones = body.get("zones") or []
            count = len(zones) if isinstance(zones, list) else 0
            return True, f"Technitium API is reachable ({count} zone(s))"


class _NullContext:
    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    async def __aenter__(self) -> httpx.AsyncClient:
        return self.client

    async def __aexit__(self, exc_type, exc, tb) -> None:
        return None


class _SimOps:
    def __init__(self, device: DeviceCtx):
        self.node = get_lab().ensure(device)

    async def backup_zip(self, options: dict) -> bytes:
        del options
        text_files = {k: v for k, v in self.node.files.items() if k != "backup.zip"}
        return _rebuild_zip(text_files)

    async def restore_zip(self, blob: bytes, options: dict) -> str:
        del options
        extracted = extract_zip(blob)
        text = {k: v for k, v in extracted.items() if k != "backup.zip"}
        self.node.files = dict(text)
        self.node.files["backup.zip"] = _rebuild_zip(text)
        self.node.last_method = "http-restore"
        return "restored"

    async def probe(self, zone: str, record: str) -> str | None:
        del zone
        return _probe_from_files(self.node.files, record)


class TechnitiumDriver:
    type_name = "technitium"

    def _base(self, device: DeviceCtx) -> str:
        scheme = "https" if device.meta.get("scheme") == "https" else "http"
        return f"{scheme}://{device.address}:{device.port or 5380}"

    def _ops(self, device: DeviceCtx, secret: dict):
        if is_simulated(device):
            return _SimOps(device)
        return HttpTechnitium(self._base(device), secret)

    def _zone(self, device: DeviceCtx) -> str:
        if device.meta.get("zone"):
            return str(device.meta["zone"])
        probe = str(device.meta.get("probe_name") or "probe.lab.example.invalid")
        parts = probe.split(".")
        return ".".join(parts[1:]) if len(parts) > 2 else probe

    def _probe_name(self, device: DeviceCtx) -> str:
        return str(device.meta.get("probe_name") or "probe.lab.example.invalid")

    async def backup(self, device: DeviceCtx, secret: dict, *, sensitive: bool, dry_run: bool) -> BackupPayload:
        del sensitive, dry_run
        reject_live_injection(device)
        await maybe_delay(device)
        ops = self._ops(device, secret)
        blob = await ops.backup_zip(DEFAULT_OPTIONS)
        files = extract_zip(blob)
        probe_ip = await ops.probe(self._zone(device), self._probe_name(device))
        if probe_ip:
            files["metadata/probe.txt"] = (probe_ip + "\n").encode()
        warnings = ["authConfig, logs, and stats are excluded by default"]
        # lab-automation-plan 0014: add a JSON export of settings and zone records so backups diff as text.
        exported, export_warnings = technitium_json_export(files)
        for path, data in exported.items():
            files.setdefault(path, data)
        warnings.extend(export_warnings)
        if exported:
            warnings.append(f"JSON export of settings and zone records added ({len(exported)} file(s) under export/)")
        getter = getattr(ops, "recursion_settings", None)
        if getter is not None:
            try:
                files["metadata/recursion.json"] = json.dumps(await getter(), sort_keys=True).encode()
            except DriverError as exc:
                warnings.append(f"recursion settings not read: {exc}")
        return BackupPayload(
            files=files,
            metadata={"zone": self._zone(device), "probe_name": self._probe_name(device), "probe_ip": probe_ip},
            sensitive=False,
            warnings=warnings,
        )

    async def plan_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> RestorePlan:
        del scope
        opts = dict(DEFAULT_OPTIONS)
        opts.update(options or {})
        ops = self._ops(device, secret)
        current_blob = await ops.backup_zip(opts)
        current = extract_zip(current_blob)
        proposed = extract_zip(files.get("backup.zip") or _rebuild_zip(files))
        checks = [Check("zip", True, "backup zip opened")]
        if opts.get("zones") and not any(path.startswith("zones/") for path in proposed):
            checks.append(Check("zones-present", False, "backup has no zones/ entries; refusing a zones restore"))
        else:
            checks.append(Check("zones-present", True, "zone files are present"))
        warnings = [
            "Restore uploads the zip to /api/settings/restore. authConfig stays off unless you ask for it, so this login is not replaced by the backup.",
            "deleteExistingFiles stays off. A failed probe restores the pre-change zip.",
        ]
        phrase_scope = "auth" if opts.get("authConfig") else None
        if opts.get("authConfig"):
            warnings.append("authConfig is on. This can replace API tokens and lock this node out.")
        already = content_hash(config_files("technitium", current)) == content_hash(config_files("technitium", proposed))
        diffs = [] if already else diff_maps(
            {k: v for k, v in current.items() if k != "backup.zip"},
            {k: v for k, v in proposed.items() if k != "backup.zip"},
        )
        executable = all(item.ok or not item.blocking for item in checks)
        summary = "configuration already matches this backup" if already else f"{len(diffs)} path(s) would change"
        return RestorePlan(
            checks,
            diffs,
            warnings,
            executable,
            confirm_phrase("restore", device.name, scope=phrase_scope),
            summary,
            already_applied=already,
        )

    async def apply_restore(self, device: DeviceCtx, secret: dict, files: dict[str, bytes], *, scope: str, options: dict) -> ApplyResult:
        opts = dict(DEFAULT_OPTIONS)
        opts.update(options or {})
        plan = await self.plan_restore(device, secret, files, scope=scope, options=opts)
        if any((not item.ok) and item.blocking for item in plan.checks):
            return ApplyResult(False, False, False, "precheck failed")
        if plan.already_applied:
            return ApplyResult(True, False, False, "already at this version; nothing was changed")
        ops = self._ops(device, secret)
        before = await ops.backup_zip(DEFAULT_OPTIONS)
        blob = files.get("backup.zip") or _rebuild_zip(files)
        await ops.restore_zip(blob, opts)
        expected = expected_probe(files, self._probe_name(device))
        got = None
        for _attempt in range(5):
            got = await ops.probe(self._zone(device), self._probe_name(device))
            if device.meta.get("inject") == "verify_fail" and is_simulated(device):
                got = None
                break
            if expected is None or got == expected:
                break
            await asyncio.sleep(2)
        if expected is None or got == expected:
            return ApplyResult(True, True, False, "restore uploaded and the probe record matched", {"answer": got})
        await ops.restore_zip(before, DEFAULT_OPTIONS)
        return ApplyResult(False, False, True, "probe record did not match; the pre-change backup was uploaded", {"answer": got, "expected": expected})

    async def facts(self, device: DeviceCtx, secret: dict) -> dict:
        del secret
        if is_simulated(device):
            return dict(get_lab().ensure(device).facts)
        return {"updates_pending": None, "version": device.meta.get("version"), "channel": device.meta.get("upgrade_method") or "docker"}

    async def health(self, device: DeviceCtx, secret: dict) -> Check:
        if is_simulated(device):
            return sim_health(device)
        ops = self._ops(device, secret)
        # Health is reachability. The lab probe record is only for restore verification
        # and is not configured on production resolvers.
        if device.meta.get("probe_name"):
            try:
                got = await ops.probe(self._zone(device), self._probe_name(device))
            except DriverError as exc:
                return Check("health", False, str(exc))
            return Check("health", bool(got), got or "probe record missing")
        try:
            ok, detail = await ops.api_ok()
        except DriverError as exc:
            return Check("health", False, str(exc))
        return Check("health", ok, detail)

    async def upgrade(self, device: DeviceCtx, secret: dict, *, dry_run: bool) -> dict:
        del secret
        if is_simulated(device):
            return sim_upgrade(get_lab().ensure(device), dry_run=dry_run)
        return {"ok": True, "dry_run": dry_run, "runner": "ansible", "playbook": "upgrade-linux-dns.yml"}
