# Copy the store to pibox with restic, then to OneDrive

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

## Context and Problem Statement

The backup store lives on the HCMS LXC on pve. One disk is not enough. pibox, the OMV NAS, already holds manual backups. OneDrive is the offsite copy. Plaintext secrets must not land on either hop.

## Decision

HCMS pushes an encrypted restic repository to pibox over SFTP, as the restricted user `hcms-offnode`, or to rest-server. The path is `HCMS_OFFNODE_TARGET`. The password is a file, never an argument. `restic check` runs after every copy. Retention is 14 daily, 8 weekly, and 12 monthly snapshots.

pibox runs a separate timer. It syncs that restic repository as ciphertext. The Grok workspace, the claude workspace, and the Documents pull go through an rclone crypt remote. Secret-bearing folders are excluded. A Kuma push records success or failure. Nextcloud Documents are pulled one way onto pibox first. See `deploy/pibox/`.

## Consequences

* Good, because a lost pve disk is recoverable from pibox, and a lost pibox is recoverable from OneDrive, without a plaintext export.
* Bad, because the restic password and the rclone crypt passphrase are now critical. They live on the HCMS node and on pibox, not in git.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-049 (Active): Device backups that can hold secrets stay on the HCMS node. Offsite copies must stay encrypted (restic to pibox, then ciphertext to OneDrive). Secret-bearing folders are excluded from the Documents and workspace sync.
