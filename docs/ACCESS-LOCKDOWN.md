# Access lockdown

HCMS listens on localhost. The admin UI is reached through a proxy on the admin VLAN. Management protocols are opened from the HCMS address only. Examples use the documentation range `192.0.2.0/24` and the documentation node `192.0.2.20`. Replace both before use. Do not commit the real prefix.

## RouterOS

`deploy/firewall/routeros.rsc` accepts TCP 443 to the proxy from the admin prefix, and allows the HCMS address to reach SSH, WinRM, and the Technitium API. Apply it with an import you have read, on one router, in safe mode.

## Proxmox

`deploy/firewall/proxmox-nft.conf` is a filter on the host. The HCMS container's address may egress to the management ports. The admin prefix may reach the proxy port. Other sources are dropped for those ports.

## SSH keys

`hcms-backup` keys are restricted to the HCMS address:

```text
from="192.0.2.20",restrict ssh-ed25519 AAAA... hcms-backup
```

`restrict` turns off forwarding and pty. The same `from=` restriction is what `ansible/playbooks/enroll_unbound.yml` writes when `hcms_node_ip` is set. Do not install an unrestricted key, and do not reuse `agent-ro`.

The pibox restic user is separate. It is `hcms-offnode`, SFTP-only, chrooted to the repository. See `deploy/pibox/sshd-hcms-offnode.conf`.
