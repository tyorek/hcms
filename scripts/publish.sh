#!/usr/bin/env bash
# Sanitize the workspace, show the diff against the last published tree, and
# push only when --publish is present. A normal run does not talk to GitHub.
set -euo pipefail

PUBLISH=0
SRC=""
LAST="${HCMS_PUBLISHED_DIR:-}"
DEST=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --publish) PUBLISH=1 ;;
    --published-dir) LAST="${2:?}"; shift ;;
    --dest) DEST="${2:?}"; shift ;;
    *) SRC="$1" ;;
  esac
  shift
done

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${SRC:-$ROOT}"
if [[ -z "$DEST" ]]; then
  DEST="$(mktemp -d /tmp/hcms-public-XXXX)"
  CLEAN_DEST=1
else
  CLEAN_DEST=0
fi

bash "$ROOT/scripts/sanitize-export.sh" "$SRC" "$DEST"
echo "sanitized tree: $DEST"

if [[ -n "$LAST" ]]; then
  if [[ ! -d "$LAST" ]]; then
    echo "last published tree is missing: $LAST" >&2
    exit 1
  fi
  diff -ru "$LAST" "$DEST" || true
else
  echo "no previous tree; set HCMS_PUBLISHED_DIR or pass --published-dir to see a diff"
fi

if [[ "$PUBLISH" == "0" ]]; then
  echo "not publishing; pass --publish to push the sanitized tree"
  if [[ "$CLEAN_DEST" == "1" ]]; then
    echo "left the review copy at $DEST"
  fi
  exit 0
fi

: "${HCMS_GITHUB_REMOTE:?Set HCMS_GITHUB_REMOTE before --publish}"
git -C "$DEST" init
git -C "$DEST" checkout -B main
git -C "$DEST" add -A
git -C "$DEST" -c user.email=hcms@example.invalid -c user.name=hcms commit -m "Publish sanitized HCMS tree" || true
git -C "$DEST" push --set-upstream "$HCMS_GITHUB_REMOTE" main
echo "published"
