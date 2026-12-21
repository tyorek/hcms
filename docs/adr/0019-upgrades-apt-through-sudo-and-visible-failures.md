# Run package upgrades with apt-get through sudo, and show why a dry-run failed

* Status: accepted
* Deciders: the admin, Claude
* Date: 2026-12-06

## Context and Problem Statement

The Compliance and upgrades page could never get past a dry-run in the lab. Four things stood in the way, found in order on 2026-12-06: the playbook lookup in `upgrade.py` resolves from the installed package in the virtualenv, not the release, so `upgrade-linux-hosts.yml` was "not found"; the `ansible-playbook` it starts used the service account's empty `~/.ssh/known_hosts` instead of `/etc/hcms/known_hosts`; the playbooks used `become`, but `hcms-backup` may only run the collect helper as root; and Technitium devices carry the API port (5380) and an API token, which `render_inventory()` reused for SSH. Every step failed, yet the page said "pre-check ok" for each device and simply never showed the confirm box.

## Decision

* `hcms-backup` may run `/usr/bin/apt-get` as root with no password (`/etc/sudoers.d/hcms-apt`, `NOPASSWD:SETENV`; the admin chose this over a narrower wrapper script). The two upgrade playbooks run without `become`: `sudo -n apt-get update`, `apt-get -s upgrade` (also in the dry-run, which lists the packages), and `apt-get -y upgrade` with `--force-confdef/--force-confold` only when applying.
* `render_inventory()`: Technitium devices use `ssh_port` (default 22), `ssh_user` (default `hcms-backup`) and `ssh_key_file` (default the Linux key) from metadata; the default `upgrade_method` is `apt` (native installs), `docker` only when metadata says so.
* `playbook_env()`: a UTF-8 locale and `ANSIBLE_SSH_COMMON_ARGS` pointing at the same known_hosts file the SSH driver uses, with strict checking.
* `handle_upgrade_plan()`: a device passes only when its playbook check and its pre-check both pass; failed devices get a one-line `reason` from the Ansible output, the job is marked failed with a summary naming them, and the page shows a failure banner and the reason per device.
* `enroll-linux-host.sh` installs `/etc/sudoers.d/hcms-apt`; `deploy/sudoers.d/hcms-apt` is the reference copy.

## Consequences

* Good, because upgrades work from the page and a failed dry-run says which server failed and why.
* Bad, because apt-get as root is close to full root on each host for whoever controls HCMS (apt hooks and `-o` options); HCMS's own login, roles and audit log are the guard.
* Applied live 2026-12-06 by copying the changed files into the current release and its site-packages (backup `/root/hcms-before-claude-20261206.tgz` on CT 120); the next `deploy/install.sh` carries them normally. `hcms-apt` installed on CTs 100, 104, 105, 107, 110, 111, 112, 113, 120, 210 and VMs 106, 108; primenodetls (CT 103) enrolled the same way. bunode1, bunode2 and buauth on pibox were done by hand the same day. claude workspace ADR hcms-operations 0003.
* Devices with metadata `upgrade: false` (pibox) are skipped in plan and apply and shown as skipped; failure reasons prefer the failed command's stderr over Ansible's generic "non-zero return code".
* The upgrade panel shows live progress: a 0-100% bar, the server being worked on, pass/fail per server and the job log, from one "[i/n] name: ..." log line per server written by the orchestrator.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-11 from this accepted ADR (Grok workspace rescan; not yet reviewed by the admin).

- SR-068 (Active): Run HCMS package upgrades through its own apt-get path (sudoers hcms-apt, playbooks without become). When a dry-run fails, read the per-device reason before applying, skip devices with metadata `upgrade: false` (pibox), and do not upgrade by hand outside HCMS without telling the admin.
