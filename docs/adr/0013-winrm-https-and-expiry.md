# WinRM is HTTPS, and expiry is watched

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

## Context and Problem Statement

WinRM basic-over-HTTP would expose the domain backup account. DoT certificates, the AD CS listener certificate, and API tokens expire quietly.

## Decision

The domain controller driver refuses HTTP, port 5985, basic authentication, and disabled certificate checks. A live connection requires an AD CS CA reference. Enrollment is `scripts/Issue-WinRMCert.ps1` and `docs/ENROLL-WINRM.md`.

Expiry dates live in device metadata and are also read from PEM files in a backup. The dashboard shows the nearest date. Kuma is pushed when something expires within 30 days, and again inside 7 days. The same push path covers a backup older than 48 hours, drift against an approved baseline, a failed quarterly restore test, and a failed restic copy.

## Consequences

* Good, because a listener certificate cannot be ignored, and a stale backup is visible.
* Bad, because the CA reference has to be installed before the first live WinRM backup.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-061 (Active): WinRM to the domain controllers is HTTPS only. Do not use HTTP, port 5985, basic authentication, or disabled certificate checks.
