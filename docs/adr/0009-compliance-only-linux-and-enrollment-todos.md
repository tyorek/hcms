# Track Linux servers as compliance-only, and show missing enrollment steps

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

Technical Story: the inventory shape comes from an independently written HCMS. The real host list from that inventory is not stored in git.

## Context and Problem Statement

The lab has Linux guests that should be checked for patches, SSH policy, and service health, but should not get a second backup system next to the hypervisor. Several of those guests are not enrolled yet, and a dashboard that only says "unknown" hides which step is missing.

## Decision Drivers

* Do not pretend a compliance scan is a restorable backup.
* Show the missing enrollment step on the device itself.
* Keep the backup, dry-run, and confirm flow for the devices that do have backups.

## Considered Options

* Ignore Linux guests until every one is enrolled.
* Back up every Linux guest's `/etc` the same way as Unbound.
* A `linux` device type that is compliance-only, plus a todo list.

## Decision Outcome

Chosen option: "compliance-only linux type, plus a todo list", because the hypervisor already covers whole-guest restore, and the missing step is operational data. `backup_capable` is false. Backup and restore return a conflict. `todo` is a list of short steps. A non-empty list is `needs_setup` on the dashboard. The private inventory that names the real guests is `inventory.local.yaml`, which is gitignored.

### Consequences

* Good, because the dashboard shows the enrollment gap instead of a fake backup.
* Bad, because a linux device cannot be restored from this UI even if someone later wants a file-level backup. That would be a new device type, not a silent change.

## Pros and Cons of the Options

### Wait until enrolment is finished

* Good, because the inventory stays small.
* Bad, because the gap is invisible.

### Back up every guest like Unbound

* Good, because one driver handles files.
* Bad, because it duplicates the hypervisor backup and invites a restore of a live database host.

### Compliance-only plus todos

* Good, because the check and the missing step are both visible.
* Bad, because health of a live Linux host depends on Ansible being able to log in. Until the todo is cleared, the simulator is what the tests run.

## Links

* Source: independently written inventory model and compliance playbook
* [0008](0008-dedicated-hcms-accounts.md)

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-058 (Active): `inventory.local.yaml` is private and gitignored, and is not published to GitHub. A Linux compliance scan is not a restorable backup.
