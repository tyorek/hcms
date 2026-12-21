# Export Group Policy on the PDC emulator

* Status: accepted
* Deciders: the admin, Claude
* Date: 2026-12-08

## Context and Problem Statement

ADR 0023 did not end the anonymous logons. Running each collection step alone showed that only `Backup-GPO`, run on a domain controller that is not the PDC emulator, makes the PDC log ANONYMOUS LOGON (NTLM V1), one per GPO, with a delegated ticket and with `-Server` naming the local DC. On the PDC itself it makes none.

## Decision

A DC that is not the PDC emulator reports the PDC's name instead of exporting. HCMS opens its own WinRM session to that host, only if it is inside the account's domain, runs the GPO export there and adds the files to the same backup.

## Consequences

* Every DC backup still holds the GPOs. A failed export is a `gpo` warning on that backup.
* A non-PDC backup needs the PDC reachable for its GPOs.
* `tests/test_addc_pdc_gpo.py`.
* Also fixed here: Windows zipped every AD backup with backslash paths, so `metadata/*-error.txt` warnings never showed and GPO restore found no GPO files. Paths are normalised on the way in and for older stored backups.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-11 from this accepted ADR (Grok workspace rescan; not yet reviewed by the admin).

- SR-073 (Active): Run Group Policy exports on the PDC emulator (a non-PDC DC hands off to it). Do not run Backup-GPO from another DC, which makes the PDC log anonymous NTLM V1 logons.
