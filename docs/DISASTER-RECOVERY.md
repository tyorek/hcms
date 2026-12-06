# Rebuild HCMS

The node is an unprivileged LXC on pve. Two copies exist before a rebuild: a vzdump of that container, and the encrypted restic repository on pibox. Secrets stay in `/etc/hcms` on the container and are not in the restic snapshot of the backup store. The vzdump is the copy that includes them. Treat the vzdump storage as carefully as the node.

## What is exported

`scripts/self-backup.sh` prints the vzdump command and writes:

* `$HCMS_DATA_DIR/self-backup/hcms.db`, a consistent SQLite copy
* `$HCMS_DATA_DIR/self-backup/secret-refs.txt`, the reference names only

```bash
HCMS_CTID=120 HCMS_VZDUMP_STORAGE=local scripts/self-backup.sh
```

`--apply` runs `vzdump` when the binary is present. On any other machine it exits 2 and does not invent a snapshot.

```text
vzdump 120 --mode snapshot --compress zstd --storage local --notes-template hcms-self-backup
```

Run that on pve, not inside the container. Keep at least two dumps. Do not vzdump the read-only agent container and call it an HCMS backup.

## Rebuild

1. On pve, restore the vzdump into a new unprivileged container, or create one with `deploy/provision-lxc.sh` and copy a release in with `deploy/install.sh`.
2. Restore `/etc/hcms/hcms.env`, `/etc/hcms/secrets.yaml`, the key directory, and `known_hosts` from the dump. They are mode 0600. Do not recreate passwords from memory if the dump has them.
3. If the database in the dump is missing, copy `self-backup/hcms.db` back to `$HCMS_DATA_DIR/hcms.db`.
4. Point `HCMS_OFFNODE_TARGET` at the pibox repository (`sftp:hcms-offnode@pibox.example.invalid:/srv/restic/hcms` or the rest-server URL) and set `HCMS_OFFNODE_PASSWORD_FILE`. Run `restic -r "$HCMS_OFFNODE_TARGET" check` on the node. Restore the store with `restic restore latest --target $HCMS_DATA_DIR/store` only if the local store is gone. That writes plaintext onto the node, which is the one place it is allowed to exist.
5. Start `hcms.service`. Sign in with the local admin. Run a backup of one device and read the job before trusting the scheduler.
6. Confirm the off-node job is scheduled (`20 3 * * *` unless changed) and that a restore test is scheduled quarterly (`0 4 1 1,4,7,10 *`).

pibox's copy on OneDrive is a third location. It is the restic repository again, still encrypted. Restore from pibox first. Use OneDrive only if pibox is gone. Do not decrypt the repository onto a laptop that is not the HCMS node.
