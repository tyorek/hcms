# Store backups as content-addressed blobs plus a dated tree

* Status: accepted
* Deciders: the admin (constraints), HCMS design
* Date: 2026-12-04

## Context and Problem Statement

Two identical exports should not consume two copies of the bytes, and a person should still be able to open yesterday's config in a file manager or with `git log`.

## Decision Drivers

* Deduplicate unchanged configs.
* Keep a path that is obvious on disk.
* Keep text history readable.
* Do not commit private keys or binary images into git.

## Considered Options

* A database blob column.
* Git only.
* Content-addressed blobs, a dated tree, and a git history of the text.

## Decision Outcome

Chosen option: "blobs, dated tree, and git". Each file is stored at `store/blobs/ab/cd/<sha256>`. A manifest under `store/tree/YYYY/MM/DD/<device>/<time>-<id>/` records the hashes. Text files are also written to `store/history/<device>/` and committed. Binary backups, zip files, and private keys stay out of git; a sidecar records their hash.

The manifest hash is checked when a backup is loaded. A mismatch refuses the restore.

### Consequences

* Good, because an operator can diff the history repo with git.
* Good, because a second identical backup does not duplicate the blobs.
* Bad, because the history repo is not the source of truth. The blobs and the SQLite row are. If git commit fails, the backup still succeeds and the job records a warning.

## Pros and Cons of the Options

### Database blobs

* Good, because there is one file to copy.
* Bad, because a config is painful to read and the database grows without bound.

### Git only

* Good, because history is familiar.
* Bad, because binary backups and keys do not belong in git, and identical files are not deduplicated across devices.

### Blobs plus dated tree plus git

* Good, because each view is good at a different job.
* Bad, because there are three places to look. The UI and `python -m hcms.cli verify-store` read the manifests, not the git checkout.

## Links

* [0002](0002-small-python-stack.md)

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-05 from this accepted ADR.

- SR-055 (Active): Binary backups, zip files, and private keys stay out of git.
