# Monitor HCMS with Uptime Kuma

* Status: proposed
* Deciders: the admin (pending), Claude
* Date: 2026-12-05

## Context and Problem Statement

HCMS already writes a heartbeat and five alert states every minute (stale backup, drift from an approved baseline, failed restore test, failed off-node copy, expiry inside 30 or 7 days) and can push each to an Uptime Kuma push URL, but none of the URLs is set, and nothing watches the HTTP API from outside the process. The plan is in the operator's notes (the Claude workspace runbook `Runbooks & Setup Guides/hcms-monitoring/hcms-kuma-homepage-plan.md`).

## Decision (proposed)

Create six Kuma push monitors (heartbeat plus the five alert kinds, about three times the one-minute push interval), store their URLs as secrets in the HCMS environment, and add one Kuma HTTP monitor on the unauthenticated health endpoint so a dead API is caught even if the push loop runs. Put them in their own group on the lab status page with the existing Discord notification, and allow the Kuma host through the HCMS node's firewall for the health port. Also proposed: lower the stale-backup threshold from 48 to about 30 hours because every device backs up nightly, add a push for baselines waiting for approval, and record listener certificate expiry dates in DC metadata.

## Consequences

* Good, because a stopped HCMS, a missed night, drift and expiring certificates all alert through the same path as the rest of the lab.
* Bad, because push URLs are credentials and one more firewall exception is needed.

## Standing rules

Proposed with this ADR; they become Active only if it is accepted.

- SR-066 (Proposed): Uptime Kuma push URLs for HCMS are secrets in the HCMS environment, not in git, the inventory, or chat.
