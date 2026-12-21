# Collect Wazuh config without keys, report held-back and reboot-pending packages, and upgrade with --with-new-pkgs after a pre-change backup

* Status: accepted
* Deciders: the admin (asked for it on 2026-12-14 after Tim's review), written by Grok
* Date: 2026-12-14

## Context and Problem Statement

Tim's review of release 20261212155944 found three gaps. The Linux helper collected /etc but not /var/ossec, so Wazuh rules, decoders and agent group config had no history. `apt-get upgrade` keeps back packages that need new dependencies (kernels, for example), and HCMS had no way to see that or a pending reboot. Upgrade jobs had a dry-run and a typed confirmation but no backup taken right before the change.

## Decision

* **Wazuh.** When `/var/ossec/etc` exists, `hcms-linux-collect` copies `ossec.conf`, `local_internal_options.conf`, `internal_options.conf`, `rules/`, `decoders/`, `lists/` (without compiled `.cdb`), `shared/*/agent.conf` (not `merged.mg`) and `api/configuration/api.yaml`. It never copies `client.keys`, `authd.pass`, `sslmanager*`, `*.key`, `*.pem`, `api/configuration/security/`, logs, queues, `var/` or stats. Instead of `client.keys` it writes `client.keys.redacted` (agent id, name and IP, with the key replaced by REDACTED), so enrolment changes are still visible. Inline `<key>`, `<password>`, `<auth_pass>`, `<api_key>` and `<token>` values and YAML `*password|secret|token|key:` values are blanked. The Python driver repeats the drop and redaction (`scrub_ossec`) in case an older helper sends them. Changes under `var/ossec/` triage as security (0029). Secrets therefore never reach the store, git history or the off-node copy in plain text.
* **Apt posture.** The helper writes `metadata/apt-showhold.txt` (`apt-mark showhold`), `metadata/apt-upgrade-sim.txt` (`apt-get -s upgrade`, which only simulates and does not refresh lists), `metadata/reboot-required.txt` plus `reboot-required.pkgs`, and `metadata/needrestart.txt` (`needrestart -b -r l`) when needrestart is installed. `hcms/aptstatus.py` parses them into `{held, kept_back, upgradable, reboot_required, reboot_pkgs, needrestart}`. That is stored in the device metadata (`apt`) on every backup and compliance scan and used as the pending-update count. It also produces findings `linux.reboot_required` (medium), `linux.held_back` (low; kept back by apt) and `linux.apt_holds` (info; held on purpose). metadata/ stays outside the fingerprint, so these never count as drift. The Compliance page shows reboot, kept-back and hold badges next to the update count. Hosts with an older helper simply don't get the new findings.
* **Upgrades.** Both apt playbooks run the simulation and the upgrade with `--with-new-pkgs` (inventory var `apt_with_new_pkgs`, default true; device metadata `apt_with_new_pkgs: false` opts out). The upgrade stays non-interactive (`DEBIAN_FRONTEND=noninteractive`, `--force-confdef --force-confold`). It never runs dist-upgrade, full-upgrade or autoremove, so nothing is removed. The dry-run output now lists the new-package summary and anything still kept back. `handle_upgrade_apply` takes a `pre-upgrade` backup of each backup-capable device after its pre-check and before any change; if that backup fails, the rollout stops. Dry-run first, the typed `UPGRADE …` phrase, admin-only confirm and serial order are unchanged. Reboots are still gated by `hcms_allow_reboot` and `hcms_global_allow_reboot`.

## Consequences

* Wazuh config drift is visible and reviewable without putting agent keys in backups.
* Kernel and other kept-back updates are installed by the normal upgrade job. A pending reboot shows up as a finding until someone reboots.
* Each upgrade adds one stored version per device (reason `pre-upgrade`) that can be restored or compared.
* The helper must be reinstalled on each Linux host (`/usr/local/sbin/hcms-linux-collect`) before the Wazuh and apt data appear; the sudoers files do not change.
* Tests: `tests/test_ossec_apt_upgrade.py`.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-14 from this ADR.

- SR-083 (Active): Collect Wazuh configuration only through `hcms-linux-collect`. Never copy, paste, commit or back up `client.keys`, `authd.pass` or Wazuh key/cert files. When checking a Wazuh host's backup, confirm it holds `client.keys.redacted` and not `client.keys`.
- SR-084 (Active): Upgrade Debian/Ubuntu hosts through HCMS upgrade jobs (dry-run, typed confirmation, pre-upgrade backup, `--with-new-pkgs`). Never run dist-upgrade, full-upgrade or autoremove through HCMS. If the pre-upgrade backup fails, stop and report; don't upgrade without it.
- SR-085 (Active): Report reboot-pending and kept-back packages from the HCMS compliance view. Don't reboot a host or remove a hold to clear a finding unless the admin asks.
