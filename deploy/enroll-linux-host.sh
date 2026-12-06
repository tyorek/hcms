#!/bin/bash
# Run as root on a Linux host or CT. Installs hcms-backup, the collect helper, and a narrow sudoers rule.
# Usage: enroll-linux-host.sh PUBKEY_FILE HCMS_IP HELPER_SRC [linux|pve]
set -euo pipefail
PUBKEY_FILE="${1:?pubkey file}"
HCMS_IP="${2:?HCMS node IP}"
HELPER_SRC="${3:?helper src}"
KIND="${4:-linux}"
USER=hcms-backup
if [[ "$KIND" == "pve" ]]; then
  HELPER_DEST=/usr/local/sbin/hcms-pve-collect
  SUDOERS=/etc/sudoers.d/hcms-pve
else
  HELPER_DEST=/usr/local/sbin/hcms-linux-collect
  SUDOERS=/etc/sudoers.d/hcms-linux
fi
STAMP=bak-hcms-20261205m
if [[ ! -f "$PUBKEY_FILE" ]]; then
  echo "missing pubkey $PUBKEY_FILE" >&2
  exit 2
fi
if [[ ! -f "$HELPER_SRC" ]]; then
  echo "missing helper $HELPER_SRC" >&2
  exit 2
fi
if [[ -f "$HELPER_DEST" && ! -f "$HELPER_DEST.$STAMP" ]]; then
  cp -a "$HELPER_DEST" "$HELPER_DEST.$STAMP"
fi
if [[ -f "$SUDOERS" && ! -f "$SUDOERS.$STAMP" ]]; then
  cp -a "$SUDOERS" "$SUDOERS.$STAMP"
fi
# Debian containers may not ship sudo or /etc/sudoers.d
if ! command -v sudo >/dev/null 2>&1 || ! command -v visudo >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq sudo
fi
mkdir -p /etc/sudoers.d
chmod 755 /etc/sudoers.d
if ! id -u "$USER" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash --password '!' "$USER"
  echo "created $USER"
else
  echo "user exists $USER"
fi
passwd -l "$USER" >/dev/null 2>&1 || true
mkdir -p "/home/$USER/.ssh"
chmod 700 "/home/$USER/.ssh"
pubkey=$(tr -d '\r' < "$PUBKEY_FILE")
AUTH="/home/$USER/.ssh/authorized_keys"
if [[ -f "$AUTH" && ! -f "$AUTH.$STAMP" ]]; then
  cp -a "$AUTH" "$AUTH.$STAMP"
fi
# Keep any other keys; replace only previous HCMS lines by rewriting a dedicated file if we tagged them.
# Safest: append if the pubkey is not already present, else leave.
if ! grep -Fqs "$pubkey" "$AUTH" 2>/dev/null; then
  printf 'from="%s",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty %s\n' "$HCMS_IP" "$pubkey" >> "$AUTH"
fi
chown -R "$USER:$USER" "/home/$USER/.ssh"
chmod 600 "$AUTH"
install -m 0755 -o root -g root "$HELPER_SRC" "$HELPER_DEST"
cat > "$SUDOERS" <<SUDO
${USER} ALL=(root) NOPASSWD: ${HELPER_DEST}
SUDO
chmod 440 "$SUDOERS"
visudo -cf "$SUDOERS"
# Package upgrades from HCMS (hcms-operations 0003): apt-get only, in its own file.
printf '%s ALL=(root) NOPASSWD:SETENV: /usr/bin/apt-get\n' "$USER" > /etc/sudoers.d/hcms-apt
chmod 440 /etc/sudoers.d/hcms-apt
visudo -cf /etc/sudoers.d/hcms-apt
# Ensure sshd is present (do not change sshd_config).
if ! command -v sshd >/dev/null 2>&1 && ! systemctl is-active --quiet ssh 2>/dev/null && ! systemctl is-active --quiet sshd 2>/dev/null; then
  echo "WARN: sshd does not appear to be running on $(hostname)"
fi
if sudo -u "$USER" sudo -n "$HELPER_DEST" >/tmp/hcms-collect-test.tar 2>/tmp/hcms-collect-test.err; then
  python3 - <<'PY'
import tarfile
from pathlib import Path
p=Path("/tmp/hcms-collect-test.tar")
print("collect_tar_bytes", p.stat().st_size)
with tarfile.open(p, "r:") as t:
    names=t.getnames()
print("collect_entries", len(names))
PY
  rm -f /tmp/hcms-collect-test.tar /tmp/hcms-collect-test.err
else
  echo "collect_test_failed" >&2
  cat /tmp/hcms-collect-test.err >&2 || true
  rm -f /tmp/hcms-collect-test.tar /tmp/hcms-collect-test.err
  exit 3
fi
echo "enroll_ok $(hostname) kind=$KIND"
