# Show HCMS on Homepage through a read-only collector, and keep actions in HCMS

* Status: proposed
* Deciders: the admin (pending), Claude
* Date: 2026-12-05

## Context and Problem Statement

The admin asked for an HCMS tile on Homepage with interaction into HCMS. HCMS's dashboard API needs a login (viewer role or above, short-lived token), Homepage cannot perform that login itself, and Homepage and its embedded pages are reachable from outside the network.

## Decision (proposed)

A small collector on the Homepage container logs in to HCMS as a dedicated local viewer account (password in the Homepage secrets file), reads the dashboard and device summaries every minute, and writes a JSON file that a Homepage custom-API tile reads: device count, compliant, drift, baselines pending, errors, and last night's result. The tile links into HCMS (dashboard, pending baselines, failed jobs). Backup, health-check, approve and restore actions stay inside HCMS behind its own login, roles and audit log; Homepage gets no buttons that call HCMS. The tile shows counts only unless the admin chooses a per-device list.

## Consequences

* Good, because no HCMS credential reaches a browser and no write path is exposed on a public page.
* Bad, because the tile can lag by up to a minute and one more account needs rotating.
* Open: whether HCMS's proxied name should be reachable from outside the network at all (0010 assumes an admin-only proxy).

## Standing rules

Proposed with this ADR; they become Active only if it is accepted.

- SR-067 (Proposed): Homepage shows HCMS read-only. Do not add Homepage buttons or links that trigger HCMS backups, approvals, restores or upgrades; link to the HCMS page instead.
