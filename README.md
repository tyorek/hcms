# HCMS

HCMS is the configuration control node for a small lab: MikroTik, two Active Directory domain controllers, two Technitium DNS servers, and four Unbound resolvers.

It runs on its own unprivileged Debian 12 LXC. Write credentials stay there. The read-only agent host is not given those credentials. A restore or an upgrade is a dry-run first. An admin then types a confirmation phrase. Authoritative Active Directory restore is a runbook, not a button.

```mermaid
flowchart LR
  browser[Browser] --> api[FastAPI on the hcms LXC]
  api --> db[(SQLite)]
  api --> store[Blob store, dated tree, git history]
  api --> worker[Job worker and APScheduler]
  worker --> mt[MikroTik SSH]
  worker --> ad[AD WinRM]
  worker --> tz[Technitium HTTP]
  worker --> ub[Unbound SSH]
  worker --> ansible[Ansible check, then one host]
  api --> kuma[Uptime Kuma push]
  agents[Read-only agent host] -. heartbeat only .-> kuma
```

## Run it locally

Python 3.11+ and Node 20+ are enough for the simulator. Containers are only for the Unbound and Technitium end-to-end tests.

```bash
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
cd frontend && npm ci && npm run build && cd ..
HCMS_MODE=simulate HCMS_ADMIN_PASSWORD='replace-this-password' \
  .venv/bin/uvicorn hcms.main:app --host 127.0.0.1 --port 8741
```

Open `http://127.0.0.1:8741`. The simulator seeds nine devices and does not contact a network. Set `HCMS_MODE=live` before pointing it at real hosts.

```bash
.venv/bin/pytest -q
HCMS_E2E=1 .venv/bin/pytest -q tests/e2e
```

The unit suite does not need Docker. `tests/e2e` builds nothing by itself: build `tests/fixtures/unbound-lab` and pull `technitium/dns-server:latest` first, then set `HCMS_E2E=1`.

## Layout

| Path | What it is |
| --- | --- |
| `src/hcms/` | API, drivers, store, scheduler |
| `frontend/` | Vite + React console |
| `ansible/playbooks/` | Upgrade playbooks, check mode then one host |
| `deploy/` | LXC create, install, systemd, heartbeat, Unbound helper |
| `scripts/sanitize-export.sh` | Build the public tree from the workspace |
| `docs/adr/` | Architecture decisions |
| `docs/compliance.md` | The check catalog |
| `inventory.example.yaml` | Placeholder inventory |

## Security model

Three roles:

| Role | Can |
| --- | --- |
| viewer | Read devices, backups, jobs, compliance, and the audit log. |
| operator | Take a non-sensitive backup, run a compliance scan, request a dry-run. |
| admin | Confirm a restore or upgrade, approve a baseline, edit inventory and users, take a sensitive export. |

A local account is checked first and is never forwarded to AD, so the break-glass admin works when the directory is down. If the username is not local and `HCMS_LDAP_URI` is set, HCMS binds as that user and maps group names to the three roles. The highest match wins.

Sessions are HttpOnly cookies. Set `HCMS_COOKIE_SECURE=1` behind HTTPS. Inventory stores a `secret_ref` (`env:NAME` or `file:NAME`), never a password. Metadata that contains a password, token, or private key is rejected. Job logs are redacted. Diffs hide private keys.

`/etc/hcms/hcms.env` and the secrets file are mode 0600 on the HCMS node. Do not copy them to the read-only agent host.

## Restore safety

1. The operator or admin asks for a dry-run. HCMS stores a plan: pre-checks, a diff from the live config to the selected backup, and the exact phrase it will accept.
2. The plan expires after 15 minutes and can be used once.
3. An admin types the phrase. For a normal restore it is `RESTORE <device>`. A MikroTik binary restore, which reboots the router, is `RESTORE BINARY <device>` and also needs the reboot acknowledgement. A Technitium restore that includes `authConfig` is `RESTORE AUTH <device>`.
4. HCMS takes a fresh backup first, runs the pre-checks again, then applies.
5. Where the device can roll back, a failed verify puts the previous config back.

What each driver will and will not do:

* **MikroTik script.** `/import` applies the export. It does not delete items created after that backup. A short auto-revert scheduler is armed and removed only after a second SSH session can print the identity. The simulator models safe mode the same way.
* **MikroTik binary.** `/system backup load` reboots the router. It is a separate phrase on purpose.
* **AD Group Policy.** `Restore-GPO -All`. The script does not call `ntdsutil`.
* **AD DNS.** Zones integrated in the directory are not restored from a file. The plan explains that a healthy partner DC replicates them. File-backed zones can be restored only when `dns_integrated` is false.
* **AD system state.** HCMS writes a Directory Services Restore Mode runbook and stops. It does not boot a DC into DSRM, it does not run `wbadmin start systemstaterecovery`, and it does not run an authoritative restore. The CA private key is not in the backup.
* **Technitium.** The zip is uploaded to `/api/settings/restore`. `authConfig`, logs, and stats are off unless you ask. A probe record that does not match causes the pre-change zip to be uploaded again.
* **Unbound.** `unbound-checkconf` runs on a staging copy. Certificates are left in place unless `include_certs` is set, so a newer DoT certificate from a deploy hook is not overwritten. After reload, a probe query has to match. On failure the previous tree is copied back and reloaded.

Upgrades use the same two-step confirm. The phrase is `UPGRADE <device>` or `UPGRADE <n> DEVICES`. DNS nodes and domain controllers are updated one at a time. A failed health check stops the rollout before the next device, and before the unhealthy device is changed.

## Scheduling

Each device has a 5-field cron expression and a checkbox. The scheduler fires a backup as the actor `scheduler`. The seeded simulator uses a nightly schedule so it does not fire during a short look at the UI. Compliance does not run on a timer; an operator starts it. It stores a snapshot with reason `compliance` and compares the config fingerprint to the approved baseline.

Backups land in `$HCMS_DATA_DIR/store`:

* `blobs/` content-addressed file bytes
* `tree/YYYY/MM/DD/<device>/` a manifest you can open
* `history/` a git repo of the text, without private keys or binary images

`python -m hcms.cli verify-store` re-reads the manifests and checks the hashes.

## Add a device

1. Create the least-privilege account described in [Deploy](#deploy-on-proxmox). Put the key or token in `/etc/hcms/keys` mode 0600.
2. Add a `secret_ref` entry to the secrets file, or export `HCMS_SECRET_<NAME>` as JSON.
3. For SSH, append the host key to `/etc/hcms/known_hosts`. HCMS refuses to connect without it unless `HCMS_ALLOW_INSECURE_SSH=1`, which is for the lab test only.
4. In the UI, as admin, add the device, or import a copy of `inventory.example.yaml` after every `example.invalid` name has been replaced. The import is `POST /api/inventory/import` with `{"yaml": "..."}`.
5. Run **Backup now**, read the result, then **Approve baseline**.

On an Unbound host, install `deploy/target/hcms-unbound-apply` to `/usr/local/sbin/hcms-unbound-apply` and `deploy/sudoers.d/hcms-unbound`. The SSH account can run that script and nothing else.

## Rotate a credential

1. Create the new key, token, or password on the target. Leave the old one in place.
2. Replace the file under `/etc/hcms/keys` or the env value. Do not commit it.
3. Run a dry-run backup. When it succeeds, remove the old credential on the target.
4. If the local HCMS admin password changes, set `HCMS_ADMIN_PASSWORD` and `HCMS_ADMIN_PASSWORD_RESET=1`, restart once, then unset the reset flag. Existing sessions stop working because the token version moves.
5. If an AD group mapping changes, the new role applies at the next login.

## Deploy on Proxmox

On the Proxmox host, not on the read-only agent container:

```bash
export HCMS_CTID=120
export HCMS_TEMPLATE='local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst'
export HCMS_STORAGE=local-lvm
export HCMS_BRIDGE=vmbr0
export HCMS_CT_IP='192.0.2.20/24'   # replace with the admin VLAN address
export HCMS_CT_GW='192.0.2.1'       # replace
sudo bash deploy/provision-lxc.sh --dry-run
sudo bash deploy/provision-lxc.sh
```

Copy this repo into the container and run:

```bash
sudo bash deploy/install.sh --dry-run
sudo bash deploy/install.sh
```

The installer runs the unit tests, keeps three previous releases under `/opt/hcms/releases`, installs a systemd unit bound to `127.0.0.1:8741`, and creates `/etc/hcms/hcms.env` mode 0600 if it is missing. Edit that file, set `HCMS_MODE=live`, and restart `hcms.service`.

Put TLS in front of it. nginx or Caddy on the admin segment:

```nginx
server {
  listen 443 ssl;
  server_name hcms.example.invalid;
  location / {
    proxy_pass http://127.0.0.1:8741;
    proxy_set_header Host $host;
    proxy_buffering off;   # so job event streams flush
  }
}
```

Do not publish that name past the admin VLAN. The firewall in front of the LXC should allow the admin segment to TCP 443 and allow the LXC out to the management addresses of the devices, to WinRM 5986, to Technitium 5380, and to SSH 22.

`HCMS_KUMA_PUSH_URL`, if set, is requested every minute. `deploy/heartbeat.sh` is the same push for a systemd timer if you would rather keep the URL out of the app environment. The read-only agent host can watch the Kuma check. It does not need a credential for HCMS.

`docker-compose.yml` is optional and binds to localhost as well. The LXC is the path this was designed for.

### Accounts to create

Use a new account per family. Do not reuse the read-only `agent-ro` audit account for restores.

| Target | Account | Rights |
| --- | --- | --- |
| MikroTik | `hcms-backup`, key only, source address of the HCMS LXC | SSH, FTP, read, write, test. Add `sensitive` only if you intentionally enable sensitive export. Add `reboot` only if you will use binary restore. Disable Telnet, FTP, and the API as the baseline asks; FTP here means the account is allowed to use SFTP for the `.backup` file, which rides on SSH. |
| Each DC | `hcms-backup` | WinRM over HTTPS. Backup Operators on the DC, Group Policy Creator Owners or a delegated backup/restore right, DnsAdmins. Not a Domain Admin unless `dcdiag` cannot run without it. Deny interactive logon if the policy allows network logon for WinRM. |
| Each Technitium | a token named `hcms` | The backup API requires the settings permission that Technitium labels Delete. Keep the token only on this node. Leave `authConfig` off so a restore cannot replace the token. |
| Each Unbound | `hcms-backup`, key only | sudo only for `/usr/local/sbin/hcms-unbound-apply`. |
| HCMS itself | local `admin`, plus optional AD groups `HCMS-Admins`, `HCMS-Operators`, `HCMS-Viewers` | Local admin is the break-glass account. |
| Uptime Kuma | a push URL | No HCMS login. The URL is a secret. |

No addresses or secrets are checked into this repo. `inventory.example.yaml` uses `example.invalid` on purpose.

## Work, deploy, sanitize, review, publish

The working copy lives in the Nextcloud-synced Grok workspace at `Projects/hcms`. That tree is the deploy source. It holds `inventory.local.yaml`, the filled-in env file, and the backup store. Those stay on the workspace and on the HCMS LXC. They are not the tree that goes to GitHub.

1. Work in `Projects/hcms`. Commit there if you want history in the private copy.
2. Deploy from that workspace. Copy it into the LXC and run `deploy/install.sh`. Do not deploy the sanitized tree: it has no private inventory.
3. Sanitize. From the workspace:

```bash
scripts/sanitize-export.sh /tmp/hcms-public
```

The script copies the tree and leaves out `inventory.local.yaml`, `*.env` (`.env.example` stays), secrets files (`secrets.example.yaml` stays), backup data, and `.git`. It then scans the copy. The scan fails, and the copy is deleted, if any of these are still present:

* a private IP: RFC1918 (10/8, 172.16/12, 192.168/16) or an IPv6 unique-local address
* a hostname from the private lab domain (the name in `inventory.local.yaml`)
* an email address or a phone number
* a `secret:` value that is not a reference
* a private key

A `secret:` value is a reference when it is `env:NAME`, `file:PATH`, `sim:NAME`, or an uppercase `NAME`. Documentation addresses at `example.invalid`, `example.com`, `example.org`, and `example.net` are not treated as emails. `192.0.2.0/24` is a documentation range, not a private range.

4. Review `/tmp/hcms-public`. Read the scan line. Open the diff against the previous public tree.
5. Publish that directory. Do not push the workspace checkout, and do not add `inventory.local.yaml` to the public remote.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Login works, then every request is 401 | `HCMS_SECRET_KEY` changed, or the password was reset and the cookie is old. Sign in again. |
| Backup fails with "environment variable … is not set" | The `secret_ref` does not match an env var or a key in the secrets file. The message does not include the secret. |
| SSH fails closed | `/etc/hcms/known_hosts` is missing the host key. Add it. Do not set `HCMS_ALLOW_INSECURE_SSH` on the real node. |
| Unbound pre-check fails | Read the `unbound-checkconf` detail on the dry-run. The live config is unchanged. |
| Unbound reload fails and the probe is wrong | The job result says `rolled_back`. The previous tree was copied back. If rollback also failed, `/var/backups/hcms-unbound-prev` on the resolver still has the last good tree. |
| Technitium backup has no `zones/` | The server flushes zone files a little after an edit. Wait and take the backup again. A zones restore without zone files is refused. |
| AD system state button does nothing | That is the design. Download the runbook from the dry-run and follow it on the console in DSRM. |
| A job sits at `running` after a crash | On the next start it is marked failed with "interrupted by process restart". Queued jobs are picked up again. |
| `verify-store` reports a mismatch | Do not restore that backup. The blob and the manifest disagree. |
| Scheduler did not run | `HCMS_SCHEDULER=1`, the device is enabled, and the cron has five fields. The Jobs page shows actor `scheduler`. |

Logs are `journalctl -u hcms` and `$HCMS_DATA_DIR/hcms.log`. Per-job lines are on the Jobs page and in the `job_logs` table.

## Decisions

The short versions are in `docs/adr/`:

1. [Separate LXC](docs/adr/0001-separate-hcms-lxc.md)
2. [Small Python stack](docs/adr/0002-small-python-stack.md)
3. [Roles](docs/adr/0003-auth-and-roles.md)
4. [Backup store](docs/adr/0004-backup-store.md)
5. [Restore safety](docs/adr/0005-restore-safety.md)
6. [Drivers](docs/adr/0006-drivers.md)
7. [Secrets](docs/adr/0007-secrets.md)
8. [Dedicated accounts](docs/adr/0008-dedicated-hcms-accounts.md)
9. [Compliance-only Linux](docs/adr/0009-compliance-only-linux-and-enrollment-todos.md)
10. [Management VLAN placement](docs/adr/0010-placement-on-the-management-vlan.md)
11. [Off-node copy](docs/adr/0011-encrypted-offnode-copy-via-pibox.md)
12. [Proxmox and OPNsense](docs/adr/0012-runbook-only-proxmox-and-opnsense.md)
13. [WinRM and expiry](docs/adr/0013-winrm-https-and-expiry.md)

Linux guests that the hypervisor already backs up are a `linux` device. They show as compliance-only. A todo list becomes a needs-setup badge until that enrollment step is done. **Check health** and **Back up everything** are on the dashboard. Back up everything skips Linux guests. Steps that are not a button, including Directory Services Restore Mode, are in [docs/RESTORE-AD.md](docs/RESTORE-AD.md). The real host list belongs in gitignored `inventory.local.yaml`.

## Where copies go

HCMS keeps the backup store on its LXC on pve. An encrypted restic repository is pushed to pibox (SFTP as `hcms-offnode`, or rest-server). pibox copies that ciphertext, the Grok workspace, the claude workspace, and Documents to OneDrive. Workspaces and Documents use rclone crypt. Secret-bearing folders are excluded. Nextcloud Documents are pulled one way onto pibox before that offsite run.

```mermaid
flowchart LR
  hcms["HCMS on pve"] -->|restic encrypted SFTP or rest-server| pibox["pibox OMV"]
  pibox -->|rclone crypt or restic repos only| onedrive["OneDrive"]
  nextcloud["Nextcloud Documents"] -->|one-way WebDAV pull| pibox
```

`HCMS_OFFNODE_TARGET` is the pibox URL. `HCMS_OFFNODE_PASSWORD_FILE` is the restic password. The copy is scheduled at 03:20 and checked with `restic check`. A quarterly job restores the latest Unbound and Technitium backups into a throwaway directory and records whether the probe name answers. Kuma pushes cover a backup older than 48 hours, drift from an approved baseline, a failed restore test, a failed off-node copy, and certificates or tokens inside 30 and 7 days.

Proxmox (`/etc/pve`, interfaces, `storage.cfg`) and OPNsense (`config.xml` via the API) are backed up and restored only from a runbook. WinRM is HTTPS with an AD CS certificate. The firewall examples and the `from=` key restriction are in [docs/ACCESS-LOCKDOWN.md](docs/ACCESS-LOCKDOWN.md). Rebuilding the node is [docs/DISASTER-RECOVERY.md](docs/DISASTER-RECOVERY.md). pibox's own timers are [deploy/pibox/README.md](deploy/pibox/README.md).

`scripts/publish.sh` runs the sanitizer and prints the diff against the last published tree. It pushes to GitHub only with `--publish`.

## License

The code and documentation in this repository are released under the [MIT + NO CLAUDE License (MITNC-1.0)](LICENSE), a source-available license, unless a file or folder states otherwise.
