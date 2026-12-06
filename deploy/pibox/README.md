# pibox offsite copy

pibox is the OMV NAS. It already holds manual backups. HCMS, running on its LXC on pve, pushes an encrypted restic repository here. pibox then copies that repository, plus the Grok workspace, the claude workspace, and the Documents tree, to Microsoft OneDrive.

Nothing in this directory contacts OneDrive or the NAS by itself. The scripts print their actions with `--dry-run`.

## Restic user

Create `hcms-offnode` on pibox. It has no shell. `deploy/pibox/sshd-hcms-offnode.conf` forces SFTP into `/srv/restic`. The repository path is `/srv/restic/hcms` (the chroot makes that `/hcms` to the user). On a host where `/` is small, put the repository on the data disk and point the chroot at that path instead.

An alternative is rest-server on pibox, append-only, with the repository URL `rest:http://pibox.example.invalid:8000/hcms`. HCMS chooses the URL with `HCMS_OFFNODE_TARGET`. The password stays in `HCMS_OFFNODE_PASSWORD_FILE` on the HCMS node.

## OneDrive remote

On pibox, as root, run `rclone config` and create two remotes. If pibox has no browser, answer `n` to auto config and finish the Microsoft login with `rclone authorize "onedrive"` on a machine that does.

```bash
rclone config
# n) New remote
# name: onedrive
# storage: onedrive
# Leave client id and secret blank. Region: global.
# n) do not use the web browser on this machine
# Paste the token from rclone authorize, then pick OneDrive Personal and the drive.

rclone config
# n) New remote
# name: onedrive-crypt
# storage: crypt
# remote: onedrive:crypt
# filename encryption: standard
# Let rclone generate a strong password and a salt. Save both in a password manager.
```

`onedrive-crypt` is required for the workspace trees and Documents. The HCMS restic repository is already encrypted, so it may sync to `onedrive:hcms-restic` without a second crypt layer. The script refuses to send the workspace or Documents to a remote whose name does not contain `crypt`.

Copy `offsite.env.example` to `/etc/pibox/offsite.env`, chmod 600, and install the timer only after a dry-run looks right:

```bash
install -m 0755 deploy/pibox/offsite-sync.sh /usr/local/sbin/pibox-offsite-sync
install -m 0644 deploy/pibox/offsite-sync.service /etc/systemd/system/pibox-offsite.service
install -m 0644 deploy/pibox/offsite-sync.timer /etc/systemd/system/pibox-offsite.timer
# systemctl enable --now pibox-offsite.timer   # only after --dry-run succeeds
```

If Documents already lives on an existing share, point `PIBOX_DOCUMENTS` (and the workspace paths, if they sit under it) at that tree instead of creating a second copy. If a workspace path is already inside `PIBOX_DOCUMENTS`, the script skips the separate workspace copy so that tree is not uploaded twice.

## Retention

The restic repository on OneDrive is a mirror of the already pruned ciphertext. Workspaces and Documents are synced to `onedrive-crypt:current/...`. Files that change or disappear on pibox are moved to `onedrive-crypt:history/<YYYY-MM-DD>/...` with `--backup-dir`. History folders older than `PIBOX_RETENTION_DAYS` (default 90) are purged by the folder's date in its name, never by file modification time. Do not run `rclone delete --min-age` against the crypt remote; that would drop current documents that have not been edited recently.

HCMS prunes the restic repository (`--keep-daily 14`, `--keep-weekly 8`, `--keep-monthly 12`) before pibox syncs it.

`PIBOX_KUMA_PUSH_URL` receives `status=up` after a successful run and `status=down` if the script fails. Leave it empty to skip the push.

Secret-bearing folders in `excludes-secrets.txt` are not uploaded. That is the workspace rule: secrets stay out of synced copies.

## What not to do

Do not `restic mount` or `restic dump` onto the OneDrive remote. Do not `rclone sync` a plaintext secrets directory. Do not put the OneDrive token, the crypt password, or the restic password in this repository.
