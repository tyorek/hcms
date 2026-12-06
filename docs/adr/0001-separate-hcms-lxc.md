# Run HCMS on its own unprivileged LXC

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

## Context and Problem Statement

Restore and upgrade need write credentials. The existing agent container on the Proxmox host is read-only on purpose: agents there hold read-only credentials, deploys are gated on tests and a dry-run, and a person approves anything that changes the lab. Putting write credentials on that container would collapse the boundary.

## Decision Drivers

* Write credentials must not be reachable from the read-only agent host.
* Every write needs a person to confirm it.
* The central node should be a small unprivileged guest, not a job on the hypervisor.
* The stack should stay light enough to run in one LXC.

## Considered Options

* Put write credentials on the read-only agent container and rely on its approval gate.
* Run HCMS on a workstation.
* Run HCMS on the Proxmox host.
* Run HCMS in a separate unprivileged LXC named `hcms`.

## Decision Outcome

Chosen option: "separate unprivileged LXC", because a bug or a prompt on the agent host must not be able to reach restore credentials. Write credentials live only on `hcms`. The service binds to localhost. Every restore and upgrade is a dry-run first, then an admin types the device name. The agent host can watch the Uptime Kuma heartbeat and nothing else.

### Consequences

* Good, because the read-only boundary stays intact.
* Good, because scheduled backups have a machine that is always on.
* Bad, because there is another guest to patch. It is patched like any other Debian host, and it does not hold the hypervisor's credentials.

## Pros and Cons of the Options

### Read-only agent container

* Good, because the approval UI already exists there.
* Bad, because write credentials would sit next to every other agent.

### Workstation

* Good, because nothing new is hosted.
* Bad, because backups stop when the workstation is off.

### Proxmox host

* Good, because it is always on.
* Bad, because a web app and guest write credentials do not belong on the hypervisor.

### Separate unprivileged LXC

* Good, because write credentials have one home and the guest is unprivileged.
* Bad, because operators must remember which host is allowed to change the lab.

## Links

* [0003](0003-auth-and-roles.md)
* [0005](0005-restore-safety.md)

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-053 (Active): Write credentials for HCMS live only on the HCMS LXC, never on the read-only agent host. The HCMS service binds to localhost.
- SR-046 also applies (dry-run, then a person confirms; see hcms 0005).
