# Use a small Python stack

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

## Context and Problem Statement

The lab is a handful of routers, two domain controllers, and six DNS servers. The control plane has to schedule backups, keep an audit log, and run long jobs without becoming another platform to operate.

## Decision Drivers

* One LXC, no cluster scheduler.
* A filesystem an operator can inspect with `ls` and `git log`.
* Ansible where a push or an upgrade is already a playbook.
* A UI that is a build artifact, not a second service.

## Considered Options

* Kubernetes plus Postgres plus a message bus.
* A single Go binary.
* FastAPI, SQLite, a filesystem backup store, APScheduler, Ansible.

## Decision Outcome

Chosen option: "FastAPI, SQLite, filesystem store, APScheduler, Ansible". Jobs are rows in SQLite and one in-process worker. The UI is a Vite build served by the same process. Ansible runs check mode, then the real play, one host at a time.

### Consequences

* Good, because a backup of HCMS itself is the SQLite file plus the store directory.
* Good, because there is no extra database to replicate.
* Bad, because the worker is single-process. A second HCMS instance must not share the same SQLite file.

## Pros and Cons of the Options

### Kubernetes

* Good, because the pattern is familiar at larger scale.
* Bad, because the lab does not need it and the agent host already avoids heavy control planes.

### A single Go binary

* Good, because the deploy artifact is one file.
* Bad, because Ansible, WinRM, and the existing Python tooling on the lab would be a second stack.

### FastAPI and SQLite

* Good, because the moving parts fit in one guest.
* Bad, because SQLite is the availability boundary. Keep `/var/lib/hcms` on the container disk and back it up.

## Links

* [0004](0004-backup-store.md)
* [0006](0006-drivers.md)

## Standing rules

none
