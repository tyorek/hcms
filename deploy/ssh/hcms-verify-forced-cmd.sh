#!/usr/bin/env bash
# Forced-command wrapper for read-only /isaac backup checks from CT 107:
# backup integrity (verify-backup) and device audit events (audit-events).
# Installed at /usr/local/bin/hcms-verify-forced-cmd (mode 0755) and referenced via
# authorized_keys: from="192.0.2.107",restrict,command="/usr/local/bin/hcms-verify-forced-cmd" ...
#
# Allowed commands (nothing else):
#   verify-backup <device>
#   verify-backup <device> --backup <backup_id>
#   audit-events <device> [--since <ISO-8601>] [--until <ISO-8601>] [--limit <N>]
#     (optional flags only in that order, each at most once)
set -euo pipefail

reject() {
  echo "$1" >&2
  exit 1
}

cmd="${SSH_ORIGINAL_COMMAND:-}"
# Reject newlines or control characters immediately.
if [[ -z "$cmd" || "$cmd" == *$'\n'* || "$cmd" == *$'\r'* || "$cmd" == *$'\t'* ]]; then
  reject "rejected: expected 'verify-backup <device> [--backup <id>]' or 'audit-events <device> [--since <ISO>] [--until <ISO>] [--limit <N>]'"
fi

HCMS_BIN="${HCMS_BIN:-/opt/hcms/current/.venv/bin/hcms}"
HCMS_ENV_FILE="${HCMS_ENV_FILE:-/etc/hcms/hcms.env}"

DEV='[A-Za-z0-9._-]{1,64}'
ISO='[0-9T:+.Z-]{10,40}'
LIM='[0-9]{1,3}'

# Strictly match either:
#   verify-backup <device>
#   verify-backup <device> --backup <backup_id>
if [[ "$cmd" =~ ^verify-backup[\ ]+($DEV)$ ]]; then
  device="${BASH_REMATCH[1]}"
  if [[ "$device" == "." || "$device" == ".." ]]; then
    reject "rejected: invalid device identifier"
  fi
  exec "$HCMS_BIN" --env-file "$HCMS_ENV_FILE" verify-backup "$device"
elif [[ "$cmd" =~ ^verify-backup[\ ]+($DEV)[\ ]+--backup[\ ]+([A-Za-z0-9_-]{1,64})$ ]]; then
  device="${BASH_REMATCH[1]}"
  backup_id="${BASH_REMATCH[2]}"
  if [[ "$device" == "." || "$device" == ".." ]]; then
    reject "rejected: invalid device identifier"
  fi
  exec "$HCMS_BIN" --env-file "$HCMS_ENV_FILE" verify-backup "$device" --backup "$backup_id"
elif [[ "$cmd" =~ ^audit-events[\ ]+($DEV)([\ ]+--since[\ ]+($ISO))?([\ ]+--until[\ ]+($ISO))?([\ ]+--limit[\ ]+($LIM))?$ ]]; then
  device="${BASH_REMATCH[1]}"
  since="${BASH_REMATCH[3]:-}"
  until_="${BASH_REMATCH[5]:-}"
  limit="${BASH_REMATCH[7]:-}"
  if [[ "$device" == "." || "$device" == ".." ]]; then
    reject "rejected: invalid device identifier"
  fi
  args=(audit-events "$device")
  [[ -n "$since" ]] && args+=(--since "$since")
  [[ -n "$until_" ]] && args+=(--until "$until_")
  [[ -n "$limit" ]] && args+=(--limit "$limit")
  exec "$HCMS_BIN" --env-file "$HCMS_ENV_FILE" "${args[@]}"
else
  reject "rejected: allowed commands are 'verify-backup <device> [--backup <id>]' and 'audit-events <device> [--since <ISO>] [--until <ISO>] [--limit <N>]'"
fi
