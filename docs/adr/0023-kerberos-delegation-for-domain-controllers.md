# Log on to the domain controllers with Kerberos and delegate the ticket

* Status: accepted
* Deciders: the admin, Claude
* Date: 2026-12-08

## Context and Problem Statement

HCMS used NTLM over WinRM. NTLM cannot be passed on, so commands the collection runs on one domain controller that need the other (repadmin, Group Policy export) arrived there as ANONYMOUS LOGON with NTLM V1. Wazuh alerted on it, and that part of the collection did not run as the backup account.

## Decision

AD secrets use `transport: kerberos`. HCMS runs `kinit -f` with the existing password file (password on stdin) into its own cache under PrivateTmp, and sets `kerberos_delegation` so the domain controller can act as the account. `/etc/krb5.conf` comes from `private/krb5.conf`. No Active Directory change: the account was already delegatable and both DCs are trusted for delegation.

## Considered Options

* CredSSP: sends the password to the domain controller. Rejected.
* Keytab: a second copy of the secret to rotate. Rejected.

## Consequences

* The domain controller receives a forwarded ticket for hcms-backup for the length of its life.
* HCMS needs TCP 88 to the domain controllers and the Kerberos packages the installer now adds.
* `tests/test_addc_kerberos.py`.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-11 from this accepted ADR (Grok workspace rescan; not yet reviewed by the admin).

- SR-072 (Active): HCMS logs on to the domain controllers with Kerberos and delegation. Do not switch to CredSSP or a keytab, and do not change AD delegation or widen the account's rights without asking the admin.
