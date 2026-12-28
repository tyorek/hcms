# 0034 Compliance tab top buttons, automated pve and pibox upgrades, and reboots when needed

* Status: accepted
* Deciders: the admin
* Date: 2026-12-28

## Context

On 2026-12-24 the admin asked (as planning then) for the Compliance tab to replace the per-device Scan, Analyse and /isaac buttons with single buttons up top that run on each selected device or on all devices at once. On 2026-12-28 a dry-run upgrade still reported pve and pibox as "skipped ... upgraded by hand", and several devices stopped with a pending reboot because the reboot gate in `upgrade-linux-hosts.yml` needed both `hcms_allow_reboot` and `hcms_global_allow_reboot`, which nothing ever set, and the DNS and Windows playbooks had no reboot task. The admin asked for the upgrade started from the HCMS button to be fully automated, reboots included, so he does not have to log in to each machine to reboot it.

## Decision

* Compliance tab: one Scan, one Analyse and one /isaac button above the table. They act on the ticked servers, or on every server when none is ticked. A select-all checkbox is in the table header. The per-row buttons are removed; the device page keeps its own buttons.
* pve (type proxmox) is upgraded by the new `upgrade-pve.yml` through apt with the same rules as the Linux hosts (`--with-new-pkgs`, never dist-upgrade/full-upgrade/autoremove). This supersedes the "host upgrades stay manual" part of ADR 0012 for upgrades only; Proxmox restore stays a runbook. OPNsense firmware stays manual.
* pibox and pve lose `metadata.upgrade: false` in the live inventory. The flag still works as an opt-out for any other host.
* Reboots: after an apply, a host with `/var/run/reboot-required` (or a Windows DC with a pending reboot) is rebooted automatically, then Ansible waits for it to come back before the post-check and the next device. Device metadata `allow_reboot: false` opts a host out. The reboot uses `sudo -n /usr/sbin/shutdown`, granted in sudoers `hcms-apt` (and `hcms-pve`), because the upgrade account cannot use become.
* pve is always upgraded last in a rollout, and its reboot is scheduled two minutes out, so HCMS (a guest on pve) can finish and record the job first.

## Consequences

* A confirmed upgrade can reboot DNS nodes, domain controllers, the NAS and the Proxmox host without anyone logging in. Rebooting pibox also restarts the DMZ DNS guests it hosts; rebooting pve restarts every guest.
* Dry-runs never reboot; they report whether a reboot is pending.
