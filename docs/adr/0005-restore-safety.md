# Dry-run, then a typed confirmation

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

## Context and Problem Statement

A restore is a write against a router, a domain controller, or a resolver. The UI must not be able to fire that write from a single click, and an authoritative Active Directory restore must not be a button at all.

## Decision Drivers

* The lab rule is that a person approves changes.
* Operators should be able to see the diff without being able to apply it.
* A failed verify has to put the previous config back where the device supports it.
* Authoritative AD restore can destroy newer changes on the surviving DC.

## Considered Options

* One-click restore.
* A confirmation checkbox.
* A dry-run job, then an admin types a phrase the server already chose.

## Decision Outcome

Chosen option: "dry-run job, then a typed phrase". The phrase is `RESTORE <name>`, `RESTORE BINARY <name>` when the router will reboot, or `RESTORE AUTH <name>` when a Technitium restore would replace logins. The server recomputes the phrase from the device name and the scope. A dry-run expires after 15 minutes and can be confirmed once.

Authoritative system state restore returns a DSRM runbook and does not execute. AD-integrated DNS is the same. GPO restore is the automated AD path, and the script does not call `ntdsutil`.

Unbound runs `unbound-checkconf` before reload and rolls back if the probe query fails. MikroTik arms a short auto-revert scheduler (or safe mode in the simulator) and removes it only after a second session can print the identity. Technitium takes a pre-change zip and uploads it again if the probe record does not match. Every apply also stores a pre-restore backup first.

### Consequences

* Good, because a stolen viewer session cannot restore.
* Good, because the diff is still available to an operator.
* Bad, because a restore takes two requests and a person at the keyboard. That is the point.

## Pros and Cons of the Options

### One click

* Good, because it is fast.
* Bad, because it is how a lab gets restored to the wrong day.

### A checkbox

* Good, because it is a speed bump.
* Bad, because a browser autofill or a double-click can pass it.

### Typed phrase after a dry-run

* Good, because the phrase names the device and the dangerous variant.
* Bad, because the phrase can be pasted by someone who has not read the diff. The dry-run output is on the same screen so the diff is the thing in front of them.

## Links

* [0001](0001-separate-hcms-lxc.md)
* [0006](0006-drivers.md)

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-046 (Active): Before any config restore, run a dry-run diff and take a pre-restore backup of the target.
