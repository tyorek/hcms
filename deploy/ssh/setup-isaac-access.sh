#!/usr/bin/env bash
# Create the restricted ssh account that CT 107 (/isaac backup) uses for read-only integrity checks.
# Idempotent. Usage: sudo deploy/ssh/setup-isaac-access.sh <ct107-ip> <public-key-file>
# The key can only run /usr/local/bin/hcms-verify-forced-cmd (as the hcms user), from that one address.
set -euo pipefail
ip="${1:-}"; keyfile="${2:-}"
[[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ && -f "$keyfile" ]] || { echo "usage: $0 <ct107-ip> <public-key-file>" >&2; exit 2; }
key="$(head -n1 "$keyfile")"
[[ "$key" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+(\ [^[:space:]]+)?$ ]] || { echo "not an ed25519 public key" >&2; exit 2; }
[[ -x /usr/local/bin/hcms-verify-forced-cmd ]] || { echo "install HCMS first (hcms-verify-forced-cmd missing)" >&2; exit 1; }
id isaac >/dev/null 2>&1 || useradd --system --create-home --home-dir /home/isaac --shell /bin/bash isaac
usermod -p '*' isaac   # no password login, but key login stays allowed
install -d -m 0700 -o isaac -g isaac /home/isaac/.ssh
printf 'from="%s",restrict,command="sudo -n -u hcms /usr/local/bin/hcms-verify-forced-cmd" %s\n' "$ip" "$key" > /home/isaac/.ssh/authorized_keys
chown isaac:isaac /home/isaac/.ssh/authorized_keys; chmod 0600 /home/isaac/.ssh/authorized_keys
tmp="$(mktemp)"
printf 'Defaults:isaac env_keep += "SSH_ORIGINAL_COMMAND"\nisaac ALL=(hcms) NOPASSWD: /usr/local/bin/hcms-verify-forced-cmd\n' > "$tmp"
visudo -cf "$tmp" >/dev/null
install -m 0440 "$tmp" /etc/sudoers.d/hcms-isaac; rm -f "$tmp"
echo "isaac access ready: from $ip, forced command only"
