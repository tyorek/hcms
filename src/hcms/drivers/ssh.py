from __future__ import annotations

import os
import shlex
from pathlib import Path

from hcms.config import get_settings
from hcms.drivers.base import DeviceCtx, DriverError


def known_hosts_argument(device: DeviceCtx):
    settings = get_settings()
    if device.meta.get("insecure_ssh") and not settings.allow_insecure_ssh:
        raise DriverError("this device asks to skip host key checking; set HCMS_ALLOW_INSECURE_SSH only for a lab test")
    if settings.allow_insecure_ssh:
        return None
    path = device.meta.get("known_hosts_file") or settings.known_hosts_file
    if not path:
        path = str(Path(settings.data_dir) / "known_hosts")
    if not Path(path).exists():
        raise DriverError("known_hosts file is missing; refusing SSH. Add the host key before a live connection.")
    return str(path)


def quote_cmd(argv: list[str]) -> str:
    return " ".join(shlex.quote(part) for part in argv)


class SSHSession:
    """One SSH connection. RouterOS and POSIX hosts both use `run`."""

    def __init__(self, device: DeviceCtx, secret: dict):
        self.device = device
        self.secret = secret
        self.conn = None

    async def __aenter__(self) -> "SSHSession":
        try:
            import asyncssh
        except ImportError as exc:
            raise DriverError("asyncssh is not installed") from exc
        keys = None
        if self.secret.get("private_key"):
            keys = [asyncssh.import_private_key(self.secret["private_key"])]
        elif self.secret.get("private_key_file"):
            keys = [self.secret["private_key_file"]]
        password = self.secret.get("password")
        if not keys and not password:
            raise DriverError("SSH secret needs private_key, private_key_file, or password")
        self.conn = await asyncssh.connect(
            self.device.address,
            port=self.device.port or 22,
            username=self.secret.get("username") or "hcms",
            password=password,
            client_keys=keys,
            known_hosts=known_hosts_argument(self.device),
            connect_timeout=20,
        )
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self.conn is not None:
            self.conn.close()
            await self.conn.wait_closed()

    async def run(self, command: str, timeout: int = 120, *, raw_status: bool = False) -> tuple[int | None, bytes, bytes]:
        assert self.conn is not None
        result = await self.conn.run(command, check=False, encoding=None, timeout=timeout)
        stdout = result.stdout or b""
        stderr = result.stderr or b""
        if isinstance(stdout, str):
            stdout = stdout.encode()
        if isinstance(stderr, str):
            stderr = stderr.encode()
        status = result.exit_status
        if not raw_status:
            status = int(status or 0)
        return status, stdout, stderr

    async def upload_tree(self, remote_dir: str, files: dict[str, bytes]) -> None:
        if not remote_dir.startswith("/tmp/hcms-"):
            raise DriverError("refusing to upload outside /tmp/hcms-")
        assert self.conn is not None
        async with self.conn.start_sftp_client() as sftp:
            await _mkdirs(sftp, remote_dir)
            for rel, data in files.items():
                if rel.startswith("/") or ".." in rel.split("/"):
                    raise DriverError("unsafe relative path in upload")
                target = f"{remote_dir}/{rel}"
                await _mkdirs(sftp, target.rsplit("/", 1)[0])
                async with sftp.open(target, "wb") as handle:
                    await handle.write(data)


async def _mkdirs(sftp, path: str) -> None:
    if path in {"", "/"}:
        return
    current = ""
    for part in path.strip("/").split("/"):
        current += "/" + part
        try:
            await sftp.mkdir(current)
        except OSError:
            continue
        except Exception:
            continue


class LocalShell:
    """Run the Unbound helper on this machine. Used for a local lab resolver, not for production hosts."""

    def __init__(self, env: dict[str, str] | None = None):
        self.env = env or {}

    async def run(self, command: str, timeout: int = 120) -> tuple[int, bytes, bytes]:
        import asyncio

        proc = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={**os.environ, **self.env},
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except TimeoutError:
            proc.kill()
            raise DriverError("local command timed out") from None
        return int(proc.returncode or 0), stdout or b"", stderr or b""

    async def upload_tree(self, remote_dir: str, files: dict[str, bytes]) -> None:
        if not remote_dir.startswith("/tmp/hcms-"):
            raise DriverError("refusing to upload outside /tmp/hcms-")
        root = Path(remote_dir)
        root.mkdir(parents=True, exist_ok=True)
        for rel, data in files.items():
            if rel.startswith("/") or ".." in Path(rel).parts:
                raise DriverError("unsafe relative path in upload")
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
