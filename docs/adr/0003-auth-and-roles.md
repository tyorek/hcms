# Local accounts, optional AD, three roles

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

## Context and Problem Statement

Someone has to be able to look at backups without being able to restore them. AD is the lab directory, but the break-glass path has to work when the directory does not.

## Decision Drivers

* A local admin must log in when AD is down.
* Only an admin confirms a restore or an upgrade.
* Group membership in AD should map to the same three roles.
* Secrets never travel through the login form into the inventory.

## Considered Options

* AD only.
* Local users only.
* Local users first, then an LDAP bind that maps group CNs to roles.

## Decision Outcome

Chosen option: "local first, then LDAP". A local username is never sent to AD, so a bad password on the break-glass account cannot be replayed. LDAP maps `HCMS-Admins`, `HCMS-Operators`, and `HCMS-Viewers` (or the DNs you set) to admin, operator, and viewer. The highest matching group wins.

Viewers read. Operators take backups, run compliance, and request dry-runs. Admins confirm restores and upgrades, approve baselines, and edit inventory and users. Sensitive exports are admin-only.

Sessions are HMAC JWTs in an HttpOnly cookie. Password changes bump a token version so older cookies stop working.

### Consequences

* Good, because the directory can be down and the node can still be recovered.
* Bad, because the local admin password is a real secret and lives only in `/etc/hcms/hcms.env`.

## Pros and Cons of the Options

### AD only

* Good, because there is one identity store.
* Bad, because a restore of the directory is exactly when you still need to log in.

### Local only

* Good, because it has no network dependency.
* Bad, because every operator needs a second password.

### Local first, then LDAP

* Good, because both constraints are met.
* Bad, because role drift is possible if a local account and an AD account share a name. The local account wins.

## Links

* [0005](0005-restore-safety.md)

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-054 (Active): Secrets never go through the login form into the inventory. The local admin password lives only in `/etc/hcms/hcms.env` on the HCMS node.
