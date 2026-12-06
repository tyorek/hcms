# Secrets stay in the environment or an encrypted file

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

## Context and Problem Statement

Inventory wants to name a credential without containing it. The git checkout is synced. The read-only agent host must not receive these secrets at all.

## Decision Drivers

* Nothing secret in git, in the UI, or in the agent container.
* Operators already use env files, age, or Ansible Vault.
* A device record should survive a password rotation without a schema change.

## Considered Options

* A column for the password.
* A private git repo of secrets.
* A `secret_ref` of `env:NAME` or `file:NAME`.

## Decision Outcome

Chosen option: "`secret_ref`". `env:NAME` reads that variable. `file:NAME` reads `/etc/hcms/secrets.yaml` (or the age/vault file `HCMS_SECRETS_FILE` points at) and, when the entry has `password_file` or `token_file`, reads that mode-0600 file. Metadata is rejected if it contains a password, a token, or a private key. Job logs pass through a redactor. Private key material is not rendered in diffs.

`sim:local` exists only for the simulator and is refused on a live device.

### Consequences

* Good, because rotating a credential is an edit on the HCMS node, not a commit.
* Good, because the inventory example in git has placeholders only.
* Bad, because losing `/etc/hcms` loses the ability to log in to targets. Back up that directory out of band, encrypted, and not onto the agent host.

## Pros and Cons of the Options

### A password column

* Good, because the UI could show a form.
* Bad, because the database backup would be a bag of passwords.

### A private git repo

* Good, because history of rotations is visible.
* Bad, because it is another repo to lock down, and the lab rule is that secrets stay out of git.

### env or encrypted file

* Good, because it matches how the rest of the lab already handles secrets.
* Bad, because a world-readable env file defeats it. The install path creates `/etc/hcms/hcms.env` mode 0600.

## Links

* [0001](0001-separate-hcms-lxc.md)
* [0003](0003-auth-and-roles.md)

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-056 (Active): Nothing secret belongs in git, the UI, chat, or the agent container. Device metadata must not contain a password, a token, or a private key. Use `secret_ref` (env or file) on the HCMS node.
- SR-057 (Active): Back up `/etc/hcms` out of band, encrypted, and not onto the agent host or Nextcloud.
