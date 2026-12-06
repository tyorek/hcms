# Place the HCMS LXC on the management VLAN

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

Technical Story: an independently written ADR 0003 chose a specific address, VLAN id, and container id. Those values are intentionally omitted here.

## Context and Problem Statement

The central node has to reach routers, domain controllers, and DNS servers, and it has to stay off the read-only agent container. Putting it on a workstation VLAN or on a public segment would either hide the targets or expose the admin UI.

## Decision Drivers

* Reach management interfaces without traversing a guest network that those devices do not trust.
* Keep the admin UI off any network that is not already an admin network.
* Do not record live addresses in git.

## Considered Options

* Run HCMS on the agent container.
* Publish HCMS on the same network as general clients.
* Run the unprivileged LXC on the management VLAN and bind the service to localhost behind an admin-only proxy.

## Decision Outcome

Chosen option: "management VLAN, localhost bind, admin-only proxy", because that is the network that already reaches the devices HCMS manages. The container id, address, and VLAN number are chosen at deploy time and stored in the operator's notes, not in this repository. See `deploy/provision-lxc.sh`.

### Consequences

* Good, because the UI is not on the client networks.
* Bad, because a firewall rule is required from this node to each target. That rule is part of enrolment, and it belongs in the device todo until it exists.

## Pros and Cons of the Options

### Agent container

* Good, because the network path already exists.
* Bad, because write credentials would sit with the read-only agents. Rejected in [0001](0001-separate-hcms-lxc.md).

### Client network

* Good, because operators can reach it from anywhere they sit.
* Bad, because the admin UI would be on a network that does not need it.

### Management VLAN

* Good, because the path matches the devices.
* Bad, because the operator must supply the address at deploy time. The example scripts use documentation placeholders only.

## Links

* Source: independently written ADR 0003, addresses and names removed
* [0001](0001-separate-hcms-lxc.md)

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-059 (Active): Do not record live HCMS addresses, container ids, or VLAN numbers in git.
