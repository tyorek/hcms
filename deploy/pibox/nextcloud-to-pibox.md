# Nextcloud Documents to pibox

The manual copy of the Nextcloud Documents folder can be replaced, or supplemented, by a one-way pull onto pibox. pibox never writes back to Nextcloud.

If the destination is an existing Documents tree, especially one exposed as an SMB or OMV share that also holds manual copies, the pull must not delete files that exist only on pibox. `nextcloud-pull.sh` uses `rclone copy` for that reason. `rclone sync` would remove those files. A `sync` with `--backup-dir` outside the share would preserve deleted files, but it would still take them out of the visible tree; prefer `copy` unless the destination is a dedicated, disposable mirror.

A pull into a live SMB share can also conflict with files that are open or were just written by hand. Run it when the share is quiet, and confirm a `--dry-run` before scheduling it.

## App password

In Nextcloud, create an app password for the backup user. Store it in the rclone config on pibox, not in git. `/etc/pibox/nextcloud.env` (mode 0600) holds only the destination path and the remote name.

```bash
# /etc/pibox/nextcloud.env
PIBOX_DOCUMENTS=/srv/sync/documents
PIBOX_NEXTCLOUD_REMOTE=nextcloud-documents:
PIBOX_EXCLUDES=/etc/pibox/excludes-secrets.txt
```

rclone remote, type WebDAV, vendor Nextcloud, URL `https://nextcloud.example.invalid/remote.php/dav/files/<user>/Documents`. The user and app password live in the rclone config on pibox, not in git.

An alternative is a Nextcloud external-storage mount pointed at pibox. Prefer the rclone pull: it is one direction, and the exclude list is applied on the way in.

## Run

```bash
deploy/pibox/nextcloud-pull.sh --dry-run
deploy/pibox/nextcloud-pull.sh
```

`rclone copy` copies from the WebDAV remote to `PIBOX_DOCUMENTS`. It updates and adds files and does not delete extras already on pibox. `--push` exits 2. Paths in `excludes-secrets.txt` (secrets, keys, `.env`, password databases, private key files) are not pulled.

Schedule it before `pibox-offsite.timer` so the OneDrive crypt copy includes that day's Documents pull. A 03:40 cron is enough, after a dry-run looks right:

```bash
40 3 * * * /usr/local/sbin/pibox-nextcloud-pull
```

The offsite job then sends the Documents tree through the crypt remote, under `current/`, with history kept by date. Plaintext secrets that were excluded never reach OneDrive.
