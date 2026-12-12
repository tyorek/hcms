# Compliance checks

A device is **compliant** when three things are true:

1. The driver reports no pending package updates.
2. The config fingerprint matches the approved baseline backup.
3. Every security check for that device type passes.

Diagnostic text (dcdiag, repadmin) and certificate files renewed by a deploy hook are not part of the config fingerprint. A certificate change is an informational finding, not drift.

Domain controller DNS zones (`dns/`) are collected and backed up but are not judged for drift, because they change all the time. Group Policy on domain controllers, and Technitium zones, still are.

Status values:

| Status | Meaning |
| --- | --- |
| unknown | No approved baseline yet. Security checks still run. |
| compliant | Fingerprint matches and every check passed. |
| drift | Config fingerprint differs from the approved baseline. |
| findings | Fingerprint matches, but a security check failed. |
| error | The collection itself failed. |

## Check catalog

| Check | What passes |
| --- | --- |
| common.updates_pending | `updates_pending` is 0. apt, Windows Update, or RouterOS channel. |
| common.baseline_missing | Informational until an admin approves a backup. |
| common.config_drift | Config fingerprint equals the approved baseline. |
| common.certs_differ | Informational when Unbound key material differs. |
| mikrotik.service_telnet | Telnet disabled. |
| mikrotik.service_ftp | FTP disabled. |
| mikrotik.service_www | WebFig disabled. |
| mikrotik.service_api | API and API-SSL disabled. |
| mikrotik.ssh_strong_crypto | `strong-crypto=yes`. |
| mikrotik.ssh_password_login | `always-allow-password-login=no`. |
| mikrotik.ntp | NTP client enabled. |
| mikrotik.agent_ro_group | A read-only `agent-ro` group exists. |
| mikrotik.default_admin_disabled | The `admin` user is disabled or absent. |
| mikrotik.version_channel | Channel is `stable` or `long-term`, unless the device allows another. |
| ad.dcdiag | No failed dcdiag test. |
| ad.replication | repadmin summary has no failing partners. |
| ad.smb1_disabled | SMBv1 is disabled. |
| ad.ldap_signing | LDAP signing is required. |
| ad.ntp | The DC reports a working time source. |
| ad.cs_key_out_of_band | Informational when the CA role is present. The CA key is not in the backup. |
| technitium.recursion_acl | Recursion is Deny, private networks only, or a named ACL. `Allow` fails. |
| technitium.not_open | The backup does not contain `0.0.0.0/0` or `::/0`. |
| unbound.access_control | At least one `access-control` line. |
| unbound.not_open_resolver | `0.0.0.0/0` and `::/0` are not allowed. |
| unbound.hide_identity | `hide-identity: yes`. |
| unbound.hide_version | `hide-version: yes`. |
| unbound.dnssec_not_permissive | `val-permissive-mode` is not yes. |
| unbound.control_localhost_only | `control-interface` is not `0.0.0.0` or `::`. |
| linux.ssh_root | PermitRootLogin is not yes. |
| linux.ssh_password | Password authentication is no. |
| linux.unattended | unattended-upgrades is recorded as installed. |
| linux.time | Clock sync is reported ok. |
| linux.failed_units | No failed systemd units are recorded. |
| proxmox.storage_cfg | `/etc/pve/storage.cfg` was read. Restore stays a runbook. |
| opnsense.config | The API download is an OPNsense config document. Restore stays a runbook. |

Linux servers are compliance-only. The same ideas are in `ansible/playbooks/compliance_linux.yml`, which is the live scan (pending apt upgrades, reboot flag, sshd, unattended-upgrades, apt proxy, failed units, time, and the optional agent). HCMS does not restore these guests.

## Upgrades

Upgrades are Ansible playbooks in `ansible/playbooks/`. Check mode runs first. The apply is one device at a time, even when the playbook also sets `serial: 1`, because the coordinator stops when a health check fails.

- DNS resolvers, Unbound and Technitium, use `upgrade-linux-dns.yml`.
- Domain controllers use `upgrade-windows-dc.yml` and do not reboot automatically.
- RouterOS uses `upgrade-mikrotik.yml`. The install task is gated on `hcms_apply` because `raw` ignores check mode. A dry-run only checks for updates.

The confirmation phrase is `UPGRADE <name>` for one device and `UPGRADE <n> DEVICES` for more than one.
