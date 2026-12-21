#!/usr/bin/env bash
# Create the unprivileged HCMS LXC on the Proxmox host (pve).
# This does not put write credentials on the read-only agent container.
#
# Required environment, all placeholders until you set them:
#   HCMS_CTID        numeric id, for example 120
#   HCMS_TEMPLATE    Debian 12 template, local:vztmpl/debian-12-standard_....tar.zst
#   HCMS_STORAGE     storage id for the root disk
#   HCMS_BRIDGE      bridge on the admin VLAN
#   HCMS_CT_IP       address with prefix, documentation example 192.0.2.20/24
#   HCMS_CT_GW       gateway, documentation example 192.0.2.1
#   HCMS_VLAN_TAG    optional VLAN tag on net0, for example 99
#   HCMS_STORE_STORAGE  optional storage id for the backup store disk (default: HCMS_STORAGE); HCMS_STORE_GB size in GB (default 50)
set -euo pipefail

DRY=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

if ! command -v pct >/dev/null 2>&1; then
  echo "pct was not found. Run this on the Proxmox host. Inside the container, run deploy/install.sh." >&2
  exit 2
fi

: "${HCMS_CTID:?Set HCMS_CTID}"
: "${HCMS_TEMPLATE:?Set HCMS_TEMPLATE to a Debian 12 template}"
: "${HCMS_STORAGE:?Set HCMS_STORAGE}"
: "${HCMS_BRIDGE:?Set HCMS_BRIDGE}"
: "${HCMS_CT_IP:?Set HCMS_CT_IP}"
: "${HCMS_CT_GW:?Set HCMS_CT_GW}"

if [[ "$HCMS_CT_IP" == *homelab* || "$HCMS_CT_IP" == *CHANGE_ME* ]]; then
  echo "Replace HCMS_CT_IP before creating the container." >&2
  exit 2
fi

CMD=(
  pct create "$HCMS_CTID" "$HCMS_TEMPLATE"
  --unprivileged 1
  --hostname hcms
  --cores "${HCMS_CORES:-2}"
  --memory "${HCMS_MEMORY:-2048}"
  --swap 512
  --rootfs "${HCMS_STORAGE}:8"
  --mp0 "${HCMS_STORE_STORAGE:-$HCMS_STORAGE}:${HCMS_STORE_GB:-50},mp=/var/lib/hcms/store,backup=1"
  --net0 "name=eth0,bridge=${HCMS_BRIDGE},ip=${HCMS_CT_IP},gw=${HCMS_CT_GW},firewall=1${HCMS_VLAN_TAG:+,tag=${HCMS_VLAN_TAG}}"
  --features nesting=0
  --onboot 1
  --start 0
)

if [[ "$DRY" == "1" ]]; then
  printf '[dry-run]'
  printf ' %q' "${CMD[@]}"
  printf '\n'
  echo "[dry-run] pct start ${HCMS_CTID}"
  echo "[dry-run] then, inside the container, run deploy/install.sh"
  exit 0
fi

"${CMD[@]}"
pct start "$HCMS_CTID"
echo "Container ${HCMS_CTID} (hcms) is an unprivileged Debian 12 LXC."
echo "Copy this repo in, then run deploy/install.sh as root inside it."
echo "Do not copy write credentials onto the read-only agent container."
