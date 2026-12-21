# Download a whole backup as a zip, and let a flagged device's backup become the baseline in the same job

* Status: accepted
* Deciders: the admin, Claude
* Date: 2026-12-06

## Context and Problem Statement

Single files could be fetched from `GET /api/backups/{id}/files/{path}`, but nothing in the UI offered it and there was no way to take a whole backup at once. Separately, the admin wanted the MikroTik config audit on the agent box (CT 107) to drive HCMS: when the audit's diff is empty, no HCMS backup; when it shows a change, take a backup and make it the new baseline. Approving a baseline needs admin, and the agent box should not hold an admin login.

## Decision

* `GET /api/backups/{id}/download` (viewer and up) returns every file of the backup as `<device>-v<version>-<YYYYmmdd-HHMM>.zip`. Sensitive backups stay admin-only. For non-admins, files marked secret are left out and listed in `OMITTED.txt`. Each download writes a `backup.downloaded` audit event.
* The Backups page gets a Download button per version and a Files list with per-file links (secret files shown but not linked for non-admins), and marks versions made with auto-baseline.
* `BackupIn.auto_baseline`: an admin may always use it; an operator only on a device whose metadata has `auto_baseline: true`, which only an admin can set. It cannot be combined with a sensitive export. After the backup is stored, the job approves it as the device's baseline (clearing the previous one), adds `auto_baseline` to the backup metadata and records `baseline.auto_approved`.
* In the lab inventory, the four MikroTiks carry `auto_baseline: true` and `schedule_enabled: false`; the agent box's `mikrotik-audit` asks for the backup only when its diff changed, using an operator account.

## Consequences

* Drift is no longer reported for flagged devices, because each change becomes the baseline. The agent box's audit report is where an unwanted change is caught.
* A flagged device has no scheduled backup, so the stale-backup alert skips it (it only counts scheduled devices).
* Tests: `tests/test_flows.py::test_backup_zip_download_and_auto_baseline`.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-11 from this accepted ADR (Grok workspace rescan; not yet reviewed by the admin).

- SR-069 (Active): Auto-baseline stays limited to devices an admin flagged `auto_baseline: true`. Agent boxes (CT 107 and similar) use operator accounts and never hold an admin login.
