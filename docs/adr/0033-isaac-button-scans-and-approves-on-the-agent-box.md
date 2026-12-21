# 0033 The /isaac button scans a device's backup on the agent box and approves its baseline there

* Status: accepted; built 2026-12-19, not yet deployed
* Deciders: the admin, written by Claude
* Date: 2026-12-19

## Context and Problem Statement

The old /isaac button on the Backups and Compliance pages only opened the supervisor chat with a command to paste. The admin wants one press to run the scan in the background and show the verdict and the approval result on the same page (lab-automation-plan ADR 0035).

## Decision

* One button per device on the Backups page (and the Compliance drift row), admin only. It acts on the device's newest non-sensitive backup, which is the pending baseline candidate.
* `POST /api/devices/{id}/isaac` starts the run (202) and `GET /api/devices/{id}/isaac` returns the latest run. One run at a time per device. 503 when the button is not configured, 409 when the device has no non-sensitive backup.
* HCMS reaches the agent box (CT 107) over one ssh key whose `authorized_keys` line is `restrict,from="the CT 120 address",command=".../bin/isaac-button"`. The only request it accepts is `button DEVICE BACKUP_ID USER`.
* The agent box does the scan (integrity check, triage, attribution) and approves through `supervisor/baselines.py` by code, bound to the triage hash and with the override token that stays on CT 107. HCMS still rejects with 409 if the triage hash changed.
* A backup that is corrupt, whose integrity check fails or cannot run, is never approved. A device with no approved baseline is never approved by the button.
* HCMS writes an `isaac.button` audit event for every run. `HCMS_SUPERVISOR_CHAT_URL` and `/api/ui-config`'s `supervisor_chat_url` are removed; `/api/ui-config` now returns `isaac_button`.
* Settings: `HCMS_ISAAC_SSH_HOST`, `_USER`, `_KEY`, `_KNOWN_HOSTS`. `deploy/ssh/setup-isaac-button-access.sh` makes the key and pins the CT 107 host key by fingerprint.

## Consequences

* The integrity verdict comes from HCMS's own `verify-backup`, so a compromised HCMS could fake "ok". The key gives CT 120 nothing an HCMS admin could not already do, except skipping the triage gate on the agent side.
* The MikroTik firewall needs a forward accept from CT 120 to CT 107 port 22 before "agent: drop all other ingress".
* Rollback: remove the `hcms-isaac-button` line from CT 107's `authorized_keys`, unset `HCMS_ISAAC_SSH_HOST`; the button hides itself.
