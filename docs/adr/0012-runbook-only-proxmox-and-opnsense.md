# Proxmox and OPNsense restore are runbooks

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

## Context and Problem Statement

The Proxmox host and the OPNsense firewall are managed, but writing them from HCMS can lock out the node that HCMS runs on.

## Decision

`proxmox` is read-only SSH of `/etc/pve/storage.cfg`, `/etc/network/interfaces`, and `/etc/pve/datacenter.cfg`. `opnsense` downloads `config.xml` with an API key and secret held in a secret ref. Neither driver has an apply path. A maintenance window on OPNsense, once the final backup is tagged, keeps the pre-change backup and the final backup and drops the copies in between.

Host upgrades and firewall firmware stay manual. The HCMS node itself is backed up with `vzdump` on pve, documented in `docs/DISASTER-RECOVERY.md`.

## Consequences

* Good, because a bad restore cannot cut off the host or the firewall from this UI.
* Bad, because recovery of those two devices takes a console session.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-060 (Active): Proxmox and OPNsense have no apply path in HCMS; those restores stay runbooks. Host upgrades and firewall firmware stay manual.
