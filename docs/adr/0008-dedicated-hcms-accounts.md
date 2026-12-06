# Use dedicated HCMS accounts, not the read-only agent account

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

Technical Story: folded from an independently written ADR 0006. Account names and domain names from that copy are not repeated here.

## Context and Problem Statement

The agent host already has a read-only group for nightly exports. HCMS has to save backups and restore them, which that group cannot do. Reusing the read-only account would either fail the backup or widen that account.

## Decision Drivers

* The read-only agent account stays read-only.
* Each target type gets the smallest right that backup and restore need.
* Keys and tokens are referenced, not stored in git.

## Considered Options

* Reuse the read-only agent group.
* One shared administrator account.
* A dedicated account per device type.

## Decision Outcome

Chosen option: "a dedicated account per device type", because the read-only group cannot save a binary backup and must not gain write rights. RouterOS gets its own group and user, limited to the HCMS address. Unbound gets a user whose sudo rule is only `hcms-unbound-apply`. Linux compliance uses a separate automation key, also limited to the HCMS address. Technitium uses an API token. Domain controllers use a WinRM account with backup, GPO, and DNS rights rather than a standing domain admin if the health checks can run without one.

### Consequences

* Good, because a leak of the agent host does not leak restore rights.
* Bad, because Linux upgrades need broader sudo than the Unbound helper. That key is the one to rotate first.

## Pros and Cons of the Options

### Reuse the read-only group

* Good, because no new account is created.
* Bad, because binary backup and restore do not work, and fixing that breaks the read-only rule.

### One shared administrator

* Good, because enrolment is a single password.
* Bad, because every integration then holds full admin.

### Dedicated accounts

* Good, because each integration can be revoked on its own.
* Bad, because enrolment is a checklist. That checklist is the per-device todo list.

## Links

* Source: independently written ADR 0006, identifiers removed
* [0001](0001-separate-hcms-lxc.md)
* [0007](0007-secrets.md)

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-048 (Active): Automation that can write uses its own least-privilege account, never `agent-ro`.
