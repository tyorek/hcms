# Let an operator exclude unused placeholder certificates from expiry alerts

* Status: accepted
* Deciders: the admin, Claude
* Date: 2026-12-07

## Context and Problem Statement

The expiry Kuma push reported `etc/ssl/certs/openmediavault.crt expires in -2508 days` for the NAS. That file is the openmediavault package's shipped self-signed placeholder (CN OpenMediaVault, valid 2010-01-27 to 2020-01-25, owned by dpkg). The web UI uses its own generated certificate, so the placeholder is never served, and deleting it would come back with the next package upgrade. The alert could never clear.

## Decision

`HCMS_EXPIRY_IGNORE` takes comma-separated fnmatch patterns matched against a backed-up file's path (leading `/` ignored). Matching certificates are skipped when a backup is scanned (`scan_files`) and when alerts are built from stored expiries (`collect_alerts`), so an existing entry stops alerting at once without waiting for the next backup. Default empty. Live value: `etc/ssl/certs/openmediavault.crt`.

## Consequences

* A pattern hides a real expiry too, so patterns name specific files, not directories.
* `tests/test_units.py::test_expiry_ignore_patterns`.
