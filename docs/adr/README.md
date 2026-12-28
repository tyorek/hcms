# hcms: architecture decision records

Live accepted decisions for HCMS, the homelab configuration management system. These records are the source of truth. The Dec 3 draft set in `Projects/_reference/hcms/docs/adr/` is history only.

0001-0013 were accepted on 2026-12-04, 0014-0016 on 2026-12-05 (enrolment of the live devices); 0017 and 0018 are Proposed (monitoring and the Homepage tile). 0019-0024 were accepted 2026-12-06 to 2026-12-08 (upgrades, backup zip and auto-baseline, SSO, expiry ignore, Kerberos, PDC GPO export); 0025-0028 were written 2026-12-11 from the live behaviour (read-only compliance, DNS liveness, DC collection, Linux collection and inventory validation). Standing rules for Grok, Dani and Tim are listed in each ADR and in `Research/ADRs/Standing rules.md` (SR-046 to SR-049, SR-053 to SR-065, SR-068 to SR-079, and Proposed SR-066 and SR-067).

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
| 0019 | [Run package upgrades with apt-get through sudo, and show why a dry-run failed](0019-upgrades-apt-through-sudo-and-visible-failures.md) | Accepted | 2026-12-06 | SR-068 |
| 0020 | [Download a whole backup as a zip, and let a flagged device's backup become the baseline in the same job](0020-backup-zip-download-and-auto-baseline.md) | Accepted | 2026-12-06 | SR-069 |
| 0021 | [Trust the signed-in user from NPM + Authelia so one SSO sign-in opens HCMS](0021-trusted-header-sso-from-npm-authelia.md) | Accepted | 2026-12-07 | SR-070 |
| 0022 | [Let an operator exclude unused placeholder certificates from expiry alerts](0022-ignore-placeholder-certs-in-expiry.md) | Accepted | 2026-12-07 | SR-071 |
| 0023 | [Log on to the domain controllers with Kerberos and delegate the ticket](0023-kerberos-delegation-for-domain-controllers.md) | Accepted | 2026-12-08 | SR-072 |
| 0024 | [Export Group Policy on the PDC emulator](0024-export-gpos-on-the-pdc-emulator.md) | Accepted | 2026-12-08 | SR-073 |
| 0025 | [Make compliance scans read-only, compare normalized fingerprints, and report a missing baseline as pending](0025-read-only-compliance-scans-and-baseline-pending.md) | Accepted | 2026-12-11 | SR-074, SR-075 |
| 0026 | [Judge a DNS server's health by a liveness query, not by an inventory probe record](0026-dns-health-is-a-liveness-check.md) | Accepted | 2026-12-11 | SR-076 |
| 0027 | [Export DC DNS with dnscmd, time-box each collection step, and add the Remote Management Users WinRM right](0027-dc-collection-dnscmd-step-timeouts-and-rootsddl.md) | Accepted | 2026-12-06 | SR-077 |
| 0028 | [Collect Linux guests read-only as hcms-backup, and validate inventory.yaml before it goes live](0028-linux-read-only-collection-and-inventory-validation.md) | Accepted | 2026-12-05 | SR-078, SR-079 |
| 0029 | [Let the agents approve benign baselines through a scoped token, only after a server-side diff triage](0029-agent-baseline-approval-with-diff-triage.md) | Accepted | 2026-12-14 | SR-080, SR-081, SR-082 |
| 0030 | [Collect Wazuh config without keys, report held-back and reboot-pending packages, and upgrade with --with-new-pkgs after a pre-change backup](0030-wazuh-config-collection-apt-posture-and-safer-upgrades.md) | Accepted | 2026-12-14 | SR-083, SR-084, SR-085 |
| 0031 | [Ignore OPNsense persisted_at save stamps when comparing config.xml](0031-opnsense-persisted-at-is-not-drift.md) | Accepted | 2026-12-17 | SR-095 |
| 0032 | [Keep the backup store on its own 50G disk on the hot1 NVMe](0032-backup-store-on-its-own-disk.md) | Accepted | 2026-12-17 | SR-096, SR-097 |
| 0033 | [The /isaac button scans a device's backup on the agent box and approves its baseline there](0033-isaac-button-scans-and-approves-on-the-agent-box.md) | Accepted | 2026-12-19 | |
| 0034 | [Compliance tab top buttons, automated pve and pibox upgrades, and reboots when needed](0034-compliance-top-buttons-pve-pibox-upgrades-and-reboots.md) | Accepted | 2026-12-28 | |
