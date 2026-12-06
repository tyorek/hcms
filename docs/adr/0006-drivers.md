# One driver interface, four device types

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

## Context and Problem Statement

MikroTik, Active Directory, Technitium, and Unbound do not share a management API. The scheduler, the audit log, and the confirmation flow should not grow a special case for each of them.

## Decision Drivers

* Backup, dry-run, apply, verify, and rollback should mean the same thing in the API.
* A simulated device has to exercise the same service code as a live device.
* Idempotent apply: restoring the version that is already running is a no-op.
* Dry-run must not reload a resolver or import a router config.

## Considered Options

* Shell scripts per device, called by cron.
* One Python driver module per type behind a shared interface.

## Decision Outcome

Chosen option: "one module per type". Each driver implements backup, plan_restore, apply_restore, facts, health, and upgrade. The service stores bytes, records the audit row, and refuses a confirm when the plan says `executable` is false. `metadata.simulate` selects the in-process lab. A live device uses SSH, WinRM, or the Technitium HTTP API.

RouterOS `/import` applies a script; it does not delete items created after the backup. The dry-run says so. The binary backup is the full replace and it reboots, so it needs a different confirmation phrase.

### Consequences

* Good, because adding a device type is a module and a row in the inventory, not a new queue.
* Bad, because the live MikroTik and AD paths cannot be executed in this repo's test environment. They are covered by the simulator and by command-construction tests. Unbound and Technitium have container tests.

## Pros and Cons of the Options

### Shell scripts and cron

* Good, because each script is obvious.
* Bad, because confirmation, audit, and retention would be reimplemented four times.

### Shared driver interface

* Good, because the safety rules live in one place.
* Bad, because a driver that lies about `executable` would bypass the rule. Plans are recomputed at apply time.

## Links

* [0005](0005-restore-safety.md)
* [0007](0007-secrets.md)

## Standing rules

none
