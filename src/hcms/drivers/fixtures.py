from __future__ import annotations

import io
import json
import zipfile


def _zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for path, data in files.items():
            archive.writestr(path, data)
    return buffer.getvalue()


def mikrotik_export(name: str) -> str:
    return f"""# RouterOS 7.16.2 export
# HCMS simulated device {name}
/interface bridge
add name=bridge1
/ip service
set telnet disabled=yes
set ftp disabled=yes
set www disabled=yes
set www-ssl disabled=yes
set api disabled=yes
set api-ssl disabled=yes
set ssh address=192.0.2.0/24 disabled=no
/ip ssh
set always-allow-password-login=no strong-crypto=yes
/user group
add name=agent-ro policy=read,test,api,!local,!telnet,!ssh,!ftp,!reboot,!write,!policy,!winbox,!password,!web,!sniff,!sensitive,!romon
/user
add name=agent-audit group=agent-ro
disable admin
/system ntp client
set enabled=yes
/system identity
set name={name}
"""


def unbound_conf(name: str, probe_ip: str = "192.0.2.10", interface: str = "0.0.0.0", port: int = 53) -> str:
    return f"""server:
    username: unbound
    directory: "/etc/unbound"
    interface: {interface}
    port: {port}
    access-control: 127.0.0.0/8 allow
    access-control: 192.0.2.0/24 allow
    hide-identity: yes
    hide-version: yes
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes
    val-permissive-mode: no
    harden-glue: yes
    local-zone: "lab.example.invalid." static
    local-data: "probe.lab.example.invalid. IN A {probe_ip}"
    verbosity: 1

remote-control:
    control-enable: yes
    control-interface: 127.0.0.1

# device {name}
"""


def technitium_files(name: str, probe_ip: str = "192.0.2.10") -> dict[str, bytes]:
    config = {
        "dnsServerDomain": f"{name}.example.invalid",
        "recursion": "AllowOnlyForPrivateNetworks",
    }
    zone = (
        f"$ORIGIN lab.example.invalid.\n"
        f"@ IN SOA ns1.lab.example.invalid. hostmaster.example.invalid. 1 3600 600 86400 60\n"
        f"probe IN A {probe_ip}\n"
    )
    files = {
        "config/dns.config": json.dumps(config, indent=2).encode(),
        "zones/lab.example.invalid.zone": zone.encode(),
    }
    files["backup.zip"] = _zip({k: v for k, v in files.items()})
    return files


def ad_files(name: str) -> dict[str, bytes]:
    gpo = f"""<?xml version="1.0"?>
<GPO xmlns="http://www.example.invalid/hcms">
  <Name>Lab baseline</Name>
  <Guid>{{11111111-2222-3333-4444-555555555555}}</Guid>
  <Domain>ad.example.invalid</Domain>
  <Source>{name}</Source>
</GPO>
"""
    dns = "; AD-integrated zone export for lab.example.invalid\nprobe IN A 192.0.2.10\n"
    security = {
        "dcdiag_ok": True,
        "replication_ok": True,
        "smb1": "disabled",
        "ldap_signing": "required",
        "ntp_ok": True,
        "certificate_authority": name == "dc01",
    }
    return {
        "gpo/{11111111-2222-3333-4444-555555555555}/gpreport.xml": gpo.encode(),
        "gpo/{11111111-2222-3333-4444-555555555555}/DomainSysvol/GPO/Machine/microsoft/windows nt/SecEdit/GptTmpl.inf": (
            b'[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 14\r\n'
        ),
        "dns/lab.example.invalid.dns": dns.encode(),
        "metadata/dcdiag.txt": f"passed test Connectivity on {name}\n".encode(),
        "metadata/repadmin.txt": f"Replication Summary Start Time\nSource DSA {name} 0 fails\n".encode(),
        "metadata/wbadmin.txt": "wbadmin 1.0\nBackup time: simulated\nVersion identifier: simulated-version\n".encode(),
        "metadata/security.json": json.dumps(security, indent=2).encode(),
        "system-state/README.txt": (
            b"System state bytes are not stored as a one-click restore artifact.\n"
            b"HCMS records wbadmin version metadata and writes a DSRM runbook on request.\n"
        ),
    }


def default_files(device_type: str, name: str) -> dict[str, bytes]:
    if device_type == "mikrotik":
        return {
            "export.rsc": mikrotik_export(name).encode(),
            "system.backup": b"HCMS-MIKROTIK-BACKUP\0" + name.encode(),
        }
    if device_type == "unbound":
        return {"unbound.conf": unbound_conf(name).encode()}
    if device_type == "technitium":
        return technitium_files(name)
    if device_type == "ad_dc":
        return ad_files(name)
    if device_type == "linux":
        return {
            "sshd.txt": b"permitrootlogin no\npasswordauthentication no\n",
            "host.txt": f"unattended-upgrades installed\nntp=ok\nfailed_units=0\n# {name}\n".encode(),
        }
    if device_type == "proxmox":
        return {
            "etc/pve/storage.cfg": f"dir: local\n\tpath /var/lib/vz\n\tcontent iso,backup\n# {name}\n".encode(),
            "etc/network/interfaces": b"auto vmbr0\niface vmbr0 inet static\n\taddress 192.0.2.2/24\n",
            "etc/pve/datacenter.cfg": b"keyboard: en-us\n",
        }
    if device_type == "opnsense":
        return {
            "config.xml": (
                f'<?xml version="1.0"?><opnsense><system><hostname>{name}</hostname></system></opnsense>\n'
            ).encode()
        }
    raise ValueError(device_type)


def default_facts(device_type: str, name: str) -> dict:
    if device_type == "mikrotik":
        return {"updates_pending": 0, "version": "7.16.2", "channel": "stable", "latest": "7.16.2", "identity": name}
    if device_type == "ad_dc":
        return {"updates_pending": 0, "version": "2022", "channel": "windows", "latest": "2022"}
    if device_type == "technitium":
        pending = 1 if name.endswith("2") else 0
        return {"updates_pending": pending, "version": "13.6", "channel": "docker", "latest": "13.6" if pending == 0 else "13.7"}
    if device_type == "unbound":
        pending = 2 if name.endswith("4") else 0
        return {"updates_pending": pending, "version": "1.19.2", "channel": "apt", "latest": "1.19.2" if pending == 0 else "1.22.0"}
    if device_type == "linux":
        return {"updates_pending": 0, "version": "12", "channel": "apt", "latest": "12"}
    if device_type == "proxmox":
        return {"updates_pending": 0, "version": "8", "channel": "manual", "latest": "8"}
    if device_type == "opnsense":
        return {"updates_pending": 0, "version": "24", "channel": "manual", "latest": "24"}
    return {"updates_pending": 0}
