#!/usr/bin/env bash
# Give HCMS the one ssh key the /isaac button uses to reach the agent box (CT 107), docs/adr/0033.
# Idempotent. Usage: sudo deploy/ssh/setup-isaac-button-access.sh <ct107-ip> <ct107-host-key-fingerprint>
#   fingerprint: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on CT 107, e.g. SHA256:abc...
# It makes /etc/hcms/isaac-button/id_ed25519 (readable by the hcms user only), pins CT 107's host key in
# known_hosts only if it matches that fingerprint, and prints the public key for CT 107's
# deploy/setup-hcms-button-access.sh plus the three settings for /etc/hcms/hcms.env. The private key is never printed.
set -euo pipefail
ip="${1:-}"; want="${2:-}"
[[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ && "$want" =~ ^SHA256:[A-Za-z0-9+/=]+$ ]] || { echo "usage: $0 <ct107-ip> <SHA256:fingerprint>" >&2; exit 2; }
id hcms >/dev/null 2>&1 || { echo "install HCMS first (no hcms user)" >&2; exit 1; }
dir=/etc/hcms/isaac-button
install -d -m 0750 -o root -g hcms /etc/hcms "$dir"
if [[ ! -f "$dir/id_ed25519" ]]; then
  ssh-keygen -q -t ed25519 -N "" -C "hcms-isaac-button" -f "$dir/id_ed25519"
fi
chown hcms:hcms "$dir/id_ed25519" "$dir/id_ed25519.pub"; chmod 0600 "$dir/id_ed25519"; chmod 0644 "$dir/id_ed25519.pub"
scan="$(ssh-keyscan -t ed25519 "$ip" 2>/dev/null | grep -v "^#" | head -n1)"
[[ -n "$scan" ]] || { echo "ssh-keyscan got no host key from $ip (is the MikroTik rule in place?)" >&2; exit 1; }
got="$(printf '%s\n' "$scan" | ssh-keygen -lf - | awk '{print $2}')"
[[ "$got" == "$want" ]] || { echo "host key mismatch: $ip presented $got, expected $want; nothing pinned" >&2; exit 1; }
printf '%s\n' "$scan" > "$dir/known_hosts"; chown root:hcms "$dir/known_hosts"; chmod 0640 "$dir/known_hosts"
echo "host key of $ip pinned ($got)"
echo "--- public key for CT 107 (deploy/setup-hcms-button-access.sh):"
cat "$dir/id_ed25519.pub"
echo "--- add to /etc/hcms/hcms.env, then: systemctl restart hcms"
echo "HCMS_ISAAC_SSH_HOST=$ip"
echo "HCMS_ISAAC_SSH_USER=agent"
echo "HCMS_ISAAC_SSH_KEY=$dir/id_ed25519"
echo "HCMS_ISAAC_KNOWN_HOSTS=$dir/known_hosts"
