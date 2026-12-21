# Make compliance scans read-only, compare normalized fingerprints, and report a missing baseline as pending

* Status: accepted
* Deciders: the admin, Tim (reported fixes), written from the repo by the Grok workspace rescan
* Date: 2026-12-11

## Context and Problem Statement

The admin reported that a compliance run started a backup, and that scans kept reporting drift while the note said the config matched. Causes found 2026-12-10 and 2026-12-11: a scan persisted a new backup version each time; volatile content (MikroTik export headers and `/system clock`, GPO GUIDs and times, DC DNS zone serials) made identical configs hash differently; and a device with no approved baseline showed as drifted or needing setup.

## Decision

* `collect_compliance()` (`orchestrator.py`) collects the device's files in memory, evaluates them against the approved baseline and stores only a `ComplianceResult` row. It does not persist a backup version, write git history or call restic.
* `compliance.py` compares normalized fingerprints (MikroTik header and clock lines removed, GPO GUIDs and times removed, DNS zone serials and ordering normalized, newlines normalized). Unchanged devices read compliant.
* A device with no approved baseline gets status `baseline_pending` ("baseline pending approval"), which is not drift.
* Policy findings (for example service exposure, LDAP signing, Technitium recursion) are separate checks with their own pass/fail. Documented exceptions (MikroTik www/API/SSH settings, DC dcdiag, replication, SMB, LDAP and time checks, Technitium recursion) are not drift.

## Consequences

* Scans are safe to run at any time; the backup count does not change (97 before and after the 2026-12-11 check; 23 devices showed no drift).
* The one real change left was the DC01 and DC02 AD-integrated DNS zone, which needs a new approved backup of each DC.
* Tests: `tests/test_compliance_status.py` (baseline pending, drift titles) and the compliance cases in `tests/test_flows.py`.
* Source: the admin's reports of 2026-12-10 and 2026-12-11 and the code in `Projects/hcms`. Not re-verified against CT 120 in this rescan.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-11 from this accepted ADR (Grok workspace rescan; not yet reviewed by the admin).

- SR-074 (Active): A compliance scan must never create a backup, a baseline or a restic snapshot. Only a backup job (or an admin approval) changes stored versions, and only the admin approves baselines.
- SR-075 (Active): Keep policy findings (hardening checks, such as service exposure or DC health) separate from config drift in compliance reports, and do not call a device drifted when the only difference is volatile content (MikroTik headers and /system clock, GPO GUIDs and times).
