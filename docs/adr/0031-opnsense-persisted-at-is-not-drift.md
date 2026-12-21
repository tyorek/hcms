# Ignore OPNsense persisted_at save stamps when comparing config.xml

* Status: accepted; deployed to CT 120 on 2026-12-17 22:13 as release 20261218042530 (new venv built from the release dir; the earlier in-place patch of release 20261212155944 is its rollback), compliance.py sha256 23fcf582359f874b02ee3689bcdb4f49ed28625c55fbf2fc6fd50acd750c8f00. 
* Deciders: the admin, written by Claude from lab-automation-plan 0016 in the claude workspace
* Date: 2026-12-17

## Context and Problem Statement

OPNsense stamps a `persisted_at` attribute on every model node each time any setting is saved. The newest fw-edge `config.xml` in the HCMS store (2026-12-17) carries 49 of them. `_normalize_opnsense_xml` stripped only `<revision>`, so a save with no real change still showed as drift and kept fw-edge out of the agents' auto-approval path.

## Decision

* `_normalize_opnsense_xml` in `compliance.py` also removes `persisted_at` attributes (either quote style) and, defensively, `<persisted_at>` elements. Self-closing elements are removed before paired ones so a self-closer cannot swallow text up to a later closing tag.
* Everything under a stamped node still counts: a changed setting or a new settings block remains drift.
* DC DNS zones stay excluded from drift entirely (hcms-ad-access 0007); this ADR does not touch that. A Technitium zone churn threshold or protected-record list is not built.

## Consequences

* A stamp-only save of fw-edge now fingerprints the same as its baseline; the stored backup bytes are unchanged, only the comparison is normalized.
* No one-time drift is expected after deploy, because both the baseline and the new scan are normalized.
* Tests: `tests/test_opnsense_persisted_at.py` (5 tests). Full suite: 113 passed against 108 before, no new failures.
* Rollback: ln -sfn /opt/hcms/releases/20261212155944 /opt/hcms/current and restart hcms.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-18 from this ADR.

- SR-095 (Active): When HCMS reports OPNsense/fw-edge drift, read it as a real config change: `persisted_at` save stamps are normalized away (hcms 0031). Do not hand-edit stored `config.xml` backups to strip stamps, and do not treat DC DNS zone churn as drift (still excluded, hcms-ad-access 0007).
