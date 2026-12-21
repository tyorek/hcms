# Collect Linux guests read-only as hcms-backup, and validate inventory.yaml before it goes live

* Status: accepted
* Deciders: the admin, Tim (reported fixes), written from the repo by the Grok workspace rescan
* Date: 2026-12-05

## Context and Problem Statement

Phase 3 of the enrolment (2026-12-05) added the other VMs, containers and the Proxmox host, taking HCMS to 25 devices backed up nightly between 03:00 and 05:25 Central: the MikroTiks, fw-edge, the DNS servers, dc01, dc02, pve, pibox and the Linux CTs and VMs. On pibox the name `hcms-backup` already belongs to the AD/winbind account, and a bad inventory file written as root broke the service because it runs as `hcms`.

## Decision

* Linux guests: SSH key login as `hcms-backup` with `/etc/hcms/keys/linux_ed25519`, running `/usr/local/sbin/hcms-linux-collect` through sudo. The helper prints a tar of /etc (without shadow files, private keys and HCMS secrets), package lists, systemd and docker state. On pibox the local account is `hcms-collect`. `hcms-pve-collect` does the same for the Proxmox host. Guests HCMS cannot log in to are enrolled through the guest agent (0016).
* `/etc/hcms/inventory.yaml` must be `root:hcms` mode 640 and pass `deploy/validate_inventory.py` (it runs `parse_inventory` and rejects an empty list or duplicate names) before install or restart.

## Consequences

* The helper cannot change a host; the apt sudo rule from 0019 is the only write path and is for upgrades.
* A failed validation leaves the old inventory in place.
* Tests: `tests/test_flows.py`, `tests/test_features.py` and the Linux driver tests.
* Source: the phase 3 runbook (`private/phase3-device-accounts.md`) and the code in `Projects/hcms`. Not re-verified against CT 120 in this rescan.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-11 from this accepted ADR (Grok workspace rescan; not yet reviewed by the admin).

- SR-078 (Active): Collect Linux hosts only through the read-only helper `hcms-linux-collect` as `hcms-backup` (`hcms-collect` on pibox, where `hcms-backup` is the AD/winbind account); do not give HCMS a general shell or extra sudo beyond the documented sudoers files.
- SR-079 (Active): Before replacing /etc/hcms/inventory.yaml, run `deploy/validate_inventory.py` on the new file, and keep it `root:hcms` mode 640 (the service runs as hcms; secrets stay in secrets.yaml and keys/ on the node).
