#!/usr/bin/env bash
# One-way pull of the Nextcloud Documents folder onto pibox.
# The app password is read from the rclone config or from the environment file.
# It is not accepted on the command line. This script never pushes back to Nextcloud.
# It uses rclone copy, so files that exist only on pibox are not deleted. That
# is required when the destination is an existing Documents tree (for example
# an SMB share that also holds manual copies).
# Usage: nextcloud-pull.sh [--dry-run]
set -euo pipefail

DRY=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY=1 ;;
    --push)
      echo "refusing to push pibox back to Nextcloud" >&2
      exit 2
      ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

if [[ -f /etc/pibox/nextcloud.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source /etc/pibox/nextcloud.env
  set +a
fi

: "${PIBOX_DOCUMENTS:?Set PIBOX_DOCUMENTS}"
: "${PIBOX_NEXTCLOUD_REMOTE:?Set PIBOX_NEXTCLOUD_REMOTE to a WebDAV remote, for example nextcloud-documents:}"

ROOT="$(cd "$(dirname "$0")" && pwd)"
EXCLUDES="${PIBOX_EXCLUDES:-$ROOT/excludes-secrets.txt}"
if [[ ! -f "$EXCLUDES" ]]; then
  echo "exclude list is missing: $EXCLUDES" >&2
  exit 1
fi

run() {
  if [[ "$DRY" == "1" ]]; then
    printf 'would run:'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

# Remote is the source. Local Documents is the destination. One direction only.
# copy updates and adds files; it does not delete extras already on pibox.
run rclone copy "$PIBOX_NEXTCLOUD_REMOTE" "$PIBOX_DOCUMENTS" --exclude-from "$EXCLUDES" --fast-list
echo "nextcloud documents pulled"
