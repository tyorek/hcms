# Judge a DNS server's health by a liveness query, not by an inventory probe record

* Status: accepted
* Deciders: the admin, Tim (reported fixes), written from the repo by the Grok workspace rescan
* Date: 2026-12-11

## Context and Problem Statement

All six DNS servers showed as down in HCMS on 2026-12-10, although the house still resolved names. Health asked for a lab probe record that production resolvers do not carry.

## Decision

* `TechnitiumDriver.health()` uses the probe record only when `probe_name` is in the device metadata; otherwise it calls the API (`api_ok()`, which lists zones with the token).
* Unbound health queries `. SOA` (`health_query()` in `drivers/unbound.py`).
* A failure is reported with the driver's error text.

## Consequences

* Health means reachable and answering, not that every zone is correct.
* The lab probe record is kept for restore verification only.
* Tests: `tests/test_dns_health.py`.
* Source: the admin's report of 2026-12-10 and the code in `Projects/hcms`. Not re-verified against CT 120 in this rescan.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-11 from this accepted ADR (Grok workspace rescan; not yet reviewed by the admin).

- SR-076 (Active): Before saying a DNS server is down, run its liveness check (Technitium /api/zones/list with the HCMS token, Unbound `. SOA`) and compare it with real name resolution. Do not infer down from a missing probe record or from the UI alone.
