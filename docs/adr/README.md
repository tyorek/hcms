# hcms: architecture decision records

Live accepted decisions for HCMS, the homelab configuration management system. These records are the source of truth. The Dec 3 draft set in `Projects/_reference/hcms/docs/adr/` is history only.

0001-0013 were accepted on 2026-12-04, 0014-0016 on 2026-12-05 (enrolment of the live devices); 0017 and 0018 are Proposed (monitoring and the Homepage tile). Standing rules for Grok, Dani and Tim are listed in each ADR and in `Research/ADRs/Standing rules.md` (SR-046 to SR-049, SR-053 to SR-065, and Proposed SR-066 and SR-067).

| # | Title | Status | Date | Standing rules |
|---|---|---|---|---|
| 0001 | [Run HCMS on its own unprivileged LXC](0001-separate-hcms-lxc.md) | Accepted | 2026-12-04 | SR-053 (SR-046 also applies) |
| 0002 | [Use a small Python stack](0002-small-python-stack.md) | Accepted | 2026-12-04 | none |
| 0003 | [Local accounts, optional AD, three roles](0003-auth-and-roles.md) | Accepted | 2026-12-04 | SR-054 |
| 0004 | [Store backups as content-addressed blobs plus a dated tree](0004-backup-store.md) | Accepted | 2026-12-04 | SR-055 |
| 0005 | [Dry-run, then a typed confirmation](0005-restore-safety.md) | Accepted | 2026-12-04 | SR-046 |
| 0006 | [One driver interface, four device types](0006-drivers.md) | Accepted | 2026-12-04 | none |
| 0007 | [Secrets stay in the environment or an encrypted file](0007-secrets.md) | Accepted | 2026-12-04 | SR-056, SR-057 |
| 0008 | [Use dedicated HCMS accounts, not the read-only agent account](0008-dedicated-hcms-accounts.md) | Accepted | 2026-12-04 | SR-048 |
| 0009 | [Track Linux servers as compliance-only, and show missing enrollment steps](0009-compliance-only-linux-and-enrollment-todos.md) | Accepted | 2026-12-04 | SR-058 |
| 0010 | [Place the HCMS LXC on the management VLAN](0010-placement-on-the-management-vlan.md) | Accepted | 2026-12-04 | SR-059 |
| 0011 | [Copy the store to pibox with restic, then to OneDrive](0011-encrypted-offnode-copy-via-pibox.md) | Accepted | 2026-12-04 | SR-049 |
| 0012 | [Proxmox and OPNsense restore are runbooks](0012-runbook-only-proxmox-and-opnsense.md) | Accepted | 2026-12-04 | SR-060 |
| 0013 | [WinRM is HTTPS, and expiry is watched](0013-winrm-https-and-expiry.md) | Accepted | 2026-12-04 | SR-061 |
| 0014 | [Enter MikroTik enrolment one command per line, and open each router's input chain as part of enrolment](0014-mikrotik-enrolment-one-command-per-line.md) | Accepted | 2026-12-05 | SR-062, SR-063 |
| 0015 | [Address the domain controllers by their certificate name and use one password for the domain account](0015-address-dcs-by-certificate-name.md) | Accepted | 2026-12-05 | SR-064 |
| 0016 | [Enroll guests HCMS cannot log in to through the hypervisor guest agent](0016-enroll-guests-through-the-guest-agent.md) | Accepted | 2026-12-05 | SR-065 |
| 0017 | [Monitor HCMS with Uptime Kuma](0017-monitor-hcms-with-uptime-kuma.md) | Proposed | 2026-12-05 | SR-066 (Proposed) |
| 0018 | [Show HCMS on Homepage through a read-only collector, and keep actions in HCMS](0018-homepage-tile-read-only.md) | Proposed | 2026-12-05 | SR-067 (Proposed) |
