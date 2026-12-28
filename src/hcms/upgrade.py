from __future__ import annotations

import os
import shutil
import signal
from pathlib import Path

from hcms.config import get_settings
from hcms.drivers.base import DeviceCtx

PLAYBOOKS = {
    "mikrotik": "upgrade-mikrotik.yml",
    "ad_dc": "upgrade-windows-dc.yml",
    "technitium": "upgrade-linux-dns.yml",
    "unbound": "upgrade-linux-dns.yml",
    "linux": "upgrade-linux-hosts.yml",
    "proxmox": "upgrade-pve.yml",
}
# A playbook that never returns (RouterOS held the SSH session open on 2026-12-28) must not leave
# the job running forever. Long enough for a download, install, reboot and wait_for_connection.
PLAYBOOK_TIMEOUT_S = 900


GROUPS = {
    "mikrotik": "mikrotik",
    "ad_dc": "domain_controllers",
    "technitium": "dns",
    "unbound": "dns",
    "linux": "linux",
    "proxmox": "pve",
}


def playbook_path(device_type: str) -> Path:
    name = PLAYBOOKS[device_type]
    candidates = []
    env = os.environ.get("HCMS_ANSIBLE_DIR")
    if env:
        candidates.append(Path(env) / "playbooks" / name)
    here = Path(__file__).resolve()
    candidates.append(here.parents[2] / "ansible" / "playbooks" / name)
    candidates.append(Path("/opt/hcms/ansible/playbooks") / name)
    for path in candidates:
        if path.is_file():
            return path
    raise FileNotFoundError(name)


def render_inventory(device: DeviceCtx, secret: dict, *, key_file: str | None) -> tuple[str, dict]:
    """Return inventory text and extra vars. Passwords stay in extra vars, never in the inventory text."""
    group = GROUPS[device.device_type]
    user = str(secret.get("username") or "hcms")
    port = device.port
    if device.device_type == "technitium":
        # The device's port and secret are the Technitium API's (5380, a token). SSH for upgrades uses the
        # Linux enrolment account unless metadata says otherwise (hcms-operations 0003).
        port = int(device.meta.get("ssh_port", 22))
        user = str(device.meta.get("ssh_user") or "hcms-backup")
        if key_file is None:
            key_file = str(device.meta.get("ssh_key_file") or "/etc/hcms/keys/linux_ed25519")
    line = (
        f"{device.name} ansible_host={device.address} ansible_port={port} ansible_user={user}"
    )
    extra: dict = {
        "hcms_apply": False,
        "probe_name": device.meta.get("probe_name", "probe.lab.example.invalid"),
        # Technitium in this lab is a native install: apt upgrades the OS; "docker" only when metadata says so.
        "upgrade_method": device.meta.get("upgrade_method", "apt"),
        # apt-get upgrade --with-new-pkgs: install new dependencies so packages are not kept back (docs/adr/0030).
        # Still never removes packages; set device metadata apt_with_new_pkgs: false to opt a host out.
        "apt_with_new_pkgs": bool(device.meta.get("apt_with_new_pkgs", True)),
        # Reboot when the upgrade needs one (the admin, 2026-12-28); device metadata allow_reboot: false opts a host out.
        "hcms_allow_reboot": bool(device.meta.get("allow_reboot", True)),
    }
    if key_file:
        line += f" ansible_ssh_private_key_file={key_file}"
    if device.device_type == "ad_dc":
        extra["ansible_connection"] = "winrm"
        extra["ansible_winrm_server_cert_validation"] = "validate" if device.meta.get("tls_verify", True) else "ignore"
        if secret.get("password"):
            extra["ansible_password"] = secret["password"]
    text = f"[{group}]\n{line}\n"
    return text, extra


def failure_reason(output: str, returncode: int) -> str:
    """One line for the UI: the first Ansible fatal/ERROR message, else the exit code."""
    import re

    for line in output.splitlines():
        if "UNREACHABLE!" not in line and "FAILED!" not in line:
            continue
        # A failed command says only "non-zero return code"; its stderr (or stdout) has the real cause.
        for key in ("stderr", "msg", "stdout"):
            m = re.search(r'"%s": "((?:[^"\\]|\\.)+)"' % key, line)
            if m and m.group(1) != "non-zero return code":
                text = m.group(1).replace('\\"', '"').replace("\\n", " ").strip()
                return text[:300]
        if "non-zero return code" in line:
            m = re.search(r'"cmd": "((?:[^"\\]|\\.)+)"', line)
            return ("command failed: " + (m.group(1) if m else "") or "non-zero return code")[:300]
    for line in output.splitlines():
        if line.startswith(("ERROR!", "[ERROR]")):
            return line.split(":", 1)[-1].strip()[:300] or line[:300]
    return f"ansible-playbook exited {returncode}"


def playbook_env(device: DeviceCtx) -> dict:
    """Environment for ansible-playbook: a UTF-8 locale (Ansible refuses to start without one) and the same
    known_hosts file HCMS's own SSH driver verifies against, with strict checking (hcms-operations 0002/0003)."""
    from hcms.drivers.ssh import known_hosts_argument

    env = dict(os.environ)
    env.setdefault("LC_ALL", "C.UTF-8")
    env.setdefault("LANG", "C.UTF-8")
    if not env.get("ANSIBLE_SSH_COMMON_ARGS"):
        path = known_hosts_argument(device)
        if path:
            env["ANSIBLE_SSH_COMMON_ARGS"] = f"-o UserKnownHostsFile={path} -o StrictHostKeyChecking=yes"
    return env


def _stop_playbook(proc) -> None:
    """Stop ansible-playbook and the ssh sessions it started."""
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            return
        except (ProcessLookupError, PermissionError):
            pass
    try:
        proc.kill()
    except ProcessLookupError:
        pass


async def run_playbook(device: DeviceCtx, secret: dict, *, check: bool) -> dict:
    import asyncio
    import json

    if shutil.which("ansible-playbook") is None:
        return {"ok": False, "runner": "ansible", "detail": "ansible-playbook is not installed on this node"}
    settings = get_settings()
    work = Path(settings.data_dir) / "tmp" / "ansible" / device.id
    work.mkdir(parents=True, exist_ok=True)
    key_file = None
    material = secret.get("private_key")
    if material:
        key_path = work / "id_key"
        key_path.write_text(str(material) if str(material).endswith("\n") else str(material) + "\n", encoding="utf-8")
        os.chmod(key_path, 0o600)
        key_file = str(key_path)
    elif secret.get("private_key_file"):
        key_file = str(secret["private_key_file"])
    inventory, extra = render_inventory(device, secret, key_file=key_file)
    extra["hcms_apply"] = not check
    inv_path = work / "inventory.ini"
    extra_path = work / "extra.json"
    inv_path.write_text(inventory, encoding="utf-8")
    extra_path.write_text(json.dumps(extra), encoding="utf-8")
    os.chmod(extra_path, 0o600)
    cmd = [
        "ansible-playbook",
        "-i",
        str(inv_path),
        str(playbook_path(device.device_type)),
        "--limit",
        device.name,
        "--extra-vars",
        f"@{extra_path}",
    ]
    if check:
        cmd.extend(["--check", "--diff"])
    spawn: dict = {"start_new_session": True} if os.name == "posix" else {}
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env=playbook_env(device),
        **spawn,
    )
    timed_out = False
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=PLAYBOOK_TIMEOUT_S)
    except asyncio.TimeoutError:
        timed_out = True
        _stop_playbook(proc)
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
        except asyncio.TimeoutError:
            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
            stdout = b""
            await proc.wait()
    text = stdout.decode("utf-8", "replace")
    # Do not echo extra.json. Inventory has no password; still drop key paths from the stored tail if present.
    if key_file:
        text = text.replace(key_file, "[key-file]")
    ok = proc.returncode == 0 and not timed_out
    if timed_out:
        reason = f"ansible-playbook timed out after {PLAYBOOK_TIMEOUT_S}s and was stopped"
    else:
        reason = "" if ok else failure_reason(text, proc.returncode or -1)
    return {
        "ok": ok,
        "reason": reason,
        "runner": "ansible",
        "check": check,
        "playbook": PLAYBOOKS[device.device_type],
        "output": text[-4000:],
    }
