#!/usr/bin/env bash
# On pibox: copy the encrypted HCMS restic repo, the two workspace trees, and
# Documents to OneDrive. Restic stays ciphertext. Workspaces and Documents go
# through an rclone crypt remote. Secret-bearing folders are excluded first.
#
# Crypt trees are synced to a stable current/ prefix. Files changed or deleted
# in the source are moved to history/<YYYY-MM-DD>/ via --backup-dir. History
# folders older than PIBOX_RETENTION_DAYS are purged by folder name date, not
# by file modification time.
# Usage: offsite-sync.sh [--dry-run]
set -euo pipefail

DRY=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

if [[ -f /etc/pibox/offsite.env ]]; then
  set -a
  # shellcheck disable=SC1091
  source /etc/pibox/offsite.env
  set +a
fi

: "${PIBOX_HCMS_RESTIC:?Set PIBOX_HCMS_RESTIC}"
: "${PIBOX_GROK_WORKSPACE:?Set PIBOX_GROK_WORKSPACE}"
: "${PIBOX_CLAUDE_WORKSPACE:?Set PIBOX_CLAUDE_WORKSPACE}"
: "${PIBOX_DOCUMENTS:?Set PIBOX_DOCUMENTS}"
: "${PIBOX_RESTIC_REMOTE:?Set PIBOX_RESTIC_REMOTE}"
: "${PIBOX_CRYPT_REMOTE:?Set PIBOX_CRYPT_REMOTE}"

case "$PIBOX_CRYPT_REMOTE" in
  *crypt*) ;;
  *)
    echo "Documents must use an rclone crypt remote" >&2
    exit 1
    ;;
esac

: "${PIBOX_CRYPT_WS_REMOTE:=onedrive-crypt-ws:}"
case "$PIBOX_CRYPT_WS_REMOTE" in
  *crypt*) ;;
  *)
    echo "workspaces must use an rclone crypt remote" >&2
    exit 1
    ;;
esac

ROOT="$(cd "$(dirname "$0")" && pwd)"
EXCLUDES="${PIBOX_EXCLUDES:-$ROOT/excludes-secrets.txt}"
if [[ ! -f "$EXCLUDES" ]]; then
  echo "exclude list is missing: $EXCLUDES" >&2
  exit 1
fi

CURRENT="${PIBOX_CRYPT_REMOTE}current"
HISTORY="${PIBOX_CRYPT_REMOTE}history"
WS_CURRENT="${PIBOX_CRYPT_WS_REMOTE}current"
WS_HISTORY="${PIBOX_CRYPT_WS_REMOTE}history"
STAMP="$(date -u +%Y-%m-%d)"
RETENTION_DAYS="${PIBOX_RETENTION_DAYS:-90}"
CUTOFF="$(date -u -d "${RETENTION_DAYS} days ago" +%Y-%m-%d)"

run() {
  if [[ "$DRY" == "1" ]]; then
    printf 'would run:'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

fail_kuma() {
  if [[ -n "${PIBOX_KUMA_PUSH_URL:-}" && "$DRY" == "0" ]]; then
    curl -fsS --get --data-urlencode "status=down" --data-urlencode "msg=offsite-failed" "$PIBOX_KUMA_PUSH_URL" || true
  fi
}

trap fail_kuma ERR

# The restic repository is already encrypted. Sync the repo files so OneDrive
# matches the pruned ciphertext. Do not mount, dump, or send it through crypt.
# Do not use --backup-dir here: a restore from OneDrive must see a consistent repo.
run rclone sync "$PIBOX_HCMS_RESTIC" "$PIBOX_RESTIC_REMOTE" --fast-list

# Workspaces and a few long-name Documents folders go through a second
# crypt remote (obfuscated names). Do not add those folder names, or
# "My Games", to the shared exclude file; nextcloud-pull uses that file.
# Plaintext trees go only through crypt, and secret-bearing paths are left behind.
# --backup-dir keeps replaced or deleted files under history/<date>/, same remote.
GROK_BASE="$(basename "${PIBOX_GROK_WORKSPACE}")"
CLAUDE_BASE="$(basename "${PIBOX_CLAUDE_WORKSPACE}")"
DOC_LONG_FOLDERS=("School" "IT CyberSecurity Fall Semester 2024")
run rclone sync "$PIBOX_GROK_WORKSPACE" "${WS_CURRENT}/grok-workspace" --backup-dir "${WS_HISTORY}/${STAMP}/grok-workspace" --exclude-from "$EXCLUDES" --fast-list
run rclone sync "$PIBOX_CLAUDE_WORKSPACE" "${WS_CURRENT}/claude-workspace" --backup-dir "${WS_HISTORY}/${STAMP}/claude-workspace" --exclude-from "$EXCLUDES" --fast-list
# My Games stays off OneDrive entirely. Internship/school trees use crypt-ws.
DOC_EXCLUDES=(
  --exclude-from "$EXCLUDES"
  --exclude "${GROK_BASE}/**"
  --exclude "${CLAUDE_BASE}/**"
  --exclude "My Games/**"
)
for folder in "${DOC_LONG_FOLDERS[@]}"; do
  DOC_EXCLUDES+=(--exclude "${folder}/**")
done
run rclone sync "$PIBOX_DOCUMENTS" "${CURRENT}/documents" --backup-dir "${HISTORY}/${STAMP}/documents" "${DOC_EXCLUDES[@]}" --fast-list
for folder in "${DOC_LONG_FOLDERS[@]}"; do
  src="${PIBOX_DOCUMENTS}/${folder}"
  if [[ -d "$src" ]]; then
    run rclone sync "$src" "${WS_CURRENT}/documents-long/${folder}" --backup-dir "${WS_HISTORY}/${STAMP}/documents-long/${folder}" --exclude-from "$EXCLUDES" --fast-list
  else
    echo "skipping missing documents-long folder: ${folder}"
  fi
done

# Purge history/<YYYY-MM-DD> folders whose name is older than the retention
# cutoff. Never use file --min-age, which would delete current documents that
# have not been edited recently.
prune_history() {
  local prefix="$1"
  echo "history retention: purge ${prefix}/<YYYY-MM-DD> folders older than ${CUTOFF} (${RETENTION_DAYS} days)"
  if [[ "$DRY" == "1" ]]; then
    printf 'would run: rclone lsf --dirs-only %q\n' "${prefix}/"
    printf 'would run: rclone purge %q  # each folder named YYYY-MM-DD earlier than %s\n' "${prefix}/YYYY-MM-DD" "$CUTOFF"
    return 0
  fi
  local listing name
  listing="$(rclone lsf --dirs-only "${prefix}/" 2>/dev/null || true)"
  while IFS= read -r name; do
    name="${name%/}"
    [[ -z "$name" ]] && continue
    if [[ "$name" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ && "$name" < "$CUTOFF" ]]; then
      rclone purge "${prefix}/${name}"
    fi
  done <<< "$listing"
}
prune_history "$HISTORY"
prune_history "$WS_HISTORY"

trap - ERR
if [[ -n "${PIBOX_KUMA_PUSH_URL:-}" ]]; then
  run curl -fsS --get --data-urlencode "status=up" --data-urlencode "msg=offsite-ok" "$PIBOX_KUMA_PUSH_URL"
else
  echo "kuma push skipped; PIBOX_KUMA_PUSH_URL is empty"
fi
echo "offsite sync finished"
