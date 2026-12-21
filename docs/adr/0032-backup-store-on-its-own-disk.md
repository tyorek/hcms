# Keep the HCMS backup store on its own 50G disk on the hot1 NVMe

* Status: accepted; done 2026-12-17 (old copy on the root disk deleted 22:44 after the admin approved; root disk trimmed)
* Deciders: the admin, written by Claude
* Date: 2026-12-17

## Context and Problem Statement

CT 120 has an 8G root disk on local-lvm (the boot drive's thin pool). The backup store (`/var/lib/hcms/store`, about 1.9G and 232,787 files) was most of it, leaving 1.1G free, and it only grows. The admin does not keep container or VM storage on that pool.

## Decision

* CT 120 gets `mp0: hot1:50,mp=/var/lib/hcms/store,backup=1`, a 50G ext4 raw disk image on hot1 (the Crucial P310 NVMe, `/mnt/hot1`).
* The disk is mounted at the same path the store always used, so no HCMS setting or code changed (`HCMS_DATA_DIR=/var/lib/hcms` and the `store/` folder inside it stay as they were). The database, key and posture files stay on the root disk.
* `deploy/provision-lxc.sh` now creates that mount point on a new container (`HCMS_STORE_STORAGE`, `HCMS_STORE_GB`, default 50).
* The copy was made with `cp -a` while hcms was stopped and not autostarting. `diff -rq` showed old and new byte-identical, and both had 232,787 files.

## Consequences

* The root disk is 57% used (3.2G free) after the old copy was removed and the disk trimmed; the store has 45G free.
* vzdump of CT 120 includes the mount point (`backup=1`), so the guest image backup grows by the store's used size.
* The new disk's `lost+found` (root-owned, mode 0700) made restic report an unreadable file, so the off-node copy of 2026-12-18 03:20 was reported failed; it must be owned by the hcms user (done; a new container needs the same after mounting the disk).
* Rollback: stop hcms, remove `mp0`, move `store.old` back to `store`.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-18 from this ADR.

- SR-096 (Active): Keep the HCMS backup store `/var/lib/hcms/store` on its own 50G disk on hot1 (CT 120 `mp0`); do not move it back onto the container's root disk. On a new container, create the disk with `deploy/provision-lxc.sh` and make the new disk's `lost+found` owned by the hcms user, or the off-node restic copy fails.
- SR-097 (Active): Keep the HCMS database, key and posture files on CT 120's root disk and the backups on the store disk. Before deleting an old store copy or moving the store, get the admin's approval (SR-006).
