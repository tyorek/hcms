# Export DC DNS with dnscmd, time-box each collection step, and add the Remote Management Users WinRM right

* Status: accepted
* Deciders: the admin, Tim (reported fixes), written from the repo by the Grok workspace rescan
* Date: 2026-12-06

## Context and Problem Statement

During the phase 3 enrolment (2026-12-05 and 2026-12-06) the DnsServer cmdlets failed for hcms-backup with "Cannot connect to CIM server. Access denied", a single hung command could stall a whole DC backup, and DC02 refused the WinRM session until its root security descriptor listed the Remote Management Users group.

## Decision

* `drivers/addc.py` exports DNS with `dnscmd /enumzones` and `dnscmd /zoneexport` instead of the DnsServer cmdlets.
* Each step (`gpo`, `dns`, `dcdiag`, `repadmin`, `wbadmin`) runs under its own timeout (GPO 300 s, DNS 120 s, dcdiag and repadmin 180 s) and writes `metadata/<step>-timeout.txt` and an `HCMSTEP` status line when it expires. The backup keeps what the other steps produced.
* The account stays unprivileged. WinRM RootSDDL gets `(A;;GXGR;;;S-1-5-32-580)` on both DCs (applied and verified on DC02 on 2026-12-06).
* Kerberos delegation (0023) and the PDC-emulator GPO export (0024) build on this collection.

## Consequences

* A slow step becomes a warning on the backup, not a hung job.
* dcdiag tests that need rights the account lacks are reported as inconclusive.
* Tests: `tests/test_addc_collection.py`.
* Source: the admin's reports of 2026-12-06 and the code in `Projects/hcms`. Not re-verified against CT 120 in this rescan.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-11 from this accepted ADR (Grok workspace rescan; not yet reviewed by the admin).

- SR-077 (Active): DC collection uses dnscmd and per-step timeouts. Fix WinRM access by adding (A;;GXGR;;;S-1-5-32-580) to RootSDDL; never widen the HCMS domain account (Domain Admin or similar) without asking the admin first. Windows Server Backup is not installed, so the wbadmin step is skipped.
