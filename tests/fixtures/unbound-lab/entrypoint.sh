#!/bin/bash
set -euo pipefail
mkdir -p /run/sshd /home/hcms/.ssh /etc/unbound
if [[ -f /bootstrap/authorized_keys ]]; then
  cp /bootstrap/authorized_keys /home/hcms/.ssh/authorized_keys
  chown -R hcms:hcms /home/hcms/.ssh
  chmod 700 /home/hcms/.ssh
  chmod 600 /home/hcms/.ssh/authorized_keys
fi
ssh-keygen -A
if [[ ! -f /etc/unbound/unbound_control.key ]]; then
  unbound-control-setup -d /etc/unbound
fi
/usr/sbin/sshd
exec unbound -d -c /etc/unbound/unbound.conf
