# Address the domain controllers by their certificate name and use one password for the domain account

* Status: accepted
* Deciders: the admin, Claude (with Tim)
* Date: 2026-12-05

## Context and Problem Statement

The first DC had been enrolled (account, groups, HTTPS listener); the second had only the default HTTP listener. The inventory addressed both DCs by IP, but each listener certificate is issued to the DC's DNS name, so certificate validation (0013) fails against an IP. The backup account is domain-wide and its password was set from the first DC's password file, while the second DC's secret pointed at a different generated password. The CA reference file named in the secrets was also missing on the HCMS node.

## Decision

The domain controllers are addressed in the inventory by the DNS name on their listener certificate. Both DC secrets use the same password file content, because they authenticate the same AD account. A DC's HTTPS listener may use an existing server-authentication certificate from the enterprise CA whose subject and SAN are the DC's DNS name (the first DC uses its NPS server certificate, the second its DomainController certificate) instead of a separate WinRM template request. The public enterprise CA certificate is installed on the HCMS node as the `ca_file` before the first live WinRM backup. The second DC was enrolled without copying the password file to it, since `-SkipAccount` does not need it.

## Consequences

* Good, because certificate validation passes with hostname checking on both DCs.
* Good, because one password reset covers both DC secrets.
* Bad, because a listener certificate that is renewed with a new thumbprint has to be re-bound to the listener; the expiry date belongs in device metadata so 0013's expiry push covers it.
* Note: the default HTTP listener on 5985 still exists on both DCs; HCMS refuses it (0013).
* Tim reported that the second DC also lacked the Remote Management Users permission in the WinRM root SDDL; that was fixed on the DC, after which its first backup ran (GPO export there failed, which is covered by the first DC's GPO backup).

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-06 from this accepted ADR.

- SR-064 (Active): Address WinRM targets by the DNS name on their listener certificate, never by IP. Keep both DC secrets on the one domain-account password.
