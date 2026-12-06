#!/bin/sh
# Optional push if you would rather not set HCMS_KUMA_PUSH_URL on the app.
# The app pushes on its own when that variable is set. This script is the
# fallback a timer can call.
set -eu
URL="${HCMS_KUMA_PUSH_URL:?set HCMS_KUMA_PUSH_URL}"
if curl -fsS --max-time 5 http://127.0.0.1:8741/api/health >/dev/null; then
  curl -fsS --max-time 10 "${URL}?status=up&msg=ok" >/dev/null
else
  curl -fsS --max-time 10 "${URL}?status=down&msg=health" >/dev/null || true
  exit 1
fi
