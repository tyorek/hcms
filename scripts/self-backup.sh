#!/usr/bin/env bash
# Export the HCMS node for a rebuild, and print the Proxmox vzdump command.
# --apply runs vzdump only when the vzdump binary is on this host.
# Secret values are not printed. The export lists secret refs.
set -euo pipefail

APPLY=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --print) ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

CTID="${HCMS_CTID:-120}"
STORAGE="${HCMS_VZDUMP_STORAGE:-local}"
DATA="${HCMS_DATA_DIR:-/var/lib/hcms}"
OUT="${HCMS_SELF_BACKUP_DIR:-$DATA/self-backup}"
mkdir -p "$OUT"

echo "vzdump ${CTID} --mode snapshot --compress zstd --storage ${STORAGE} --notes-template hcms-self-backup"

if [[ -f "$DATA/hcms.db" ]]; then
  if command -v sqlite3 >/dev/null 2>&1; then
    sqlite3 "$DATA/hcms.db" ".backup '$OUT/hcms.db'"
  else
    cp -a "$DATA/hcms.db" "$OUT/hcms.db"
  fi
  echo "exported database to $OUT/hcms.db"
else
  echo "no database at $DATA/hcms.db"
fi

REFS="$OUT/secret-refs.txt"
{
  echo "# secret refs only"
  if [[ -n "${HCMS_INVENTORY_FILE:-}" && -f "$HCMS_INVENTORY_FILE" ]]; then
    grep -E 'secret_ref:|password_file:|token_file:|private_key_file:|api_key_file:|api_secret_file:' "$HCMS_INVENTORY_FILE" || true
  fi
  if [[ -f "$DATA/../inventory.local.yaml" ]]; then
    grep -E 'secret_ref:|password_ref:' "$DATA/../inventory.local.yaml" || true
  fi
} > "$REFS"
echo "wrote $REFS"

if [[ "$APPLY" == "1" ]]; then
  if ! command -v vzdump >/dev/null 2>&1; then
    echo "vzdump is only on the Proxmox host" >&2
    exit 2
  fi
  vzdump "$CTID" --mode snapshot --compress zstd --storage "$STORAGE" --notes-template hcms-self-backup
fi
