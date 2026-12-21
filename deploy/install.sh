#!/usr/bin/env bash
# Install HCMS inside the Debian 12 LXC. Keeps three previous releases.
# Usage: sudo ./deploy/install.sh [--dry-run] [--skip-tests]
set -euo pipefail

DRY=0
SKIP_TESTS=0
PREFIX="${HCMS_PREFIX:-/opt/hcms}"
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY=1 ;;
    --skip-tests) SKIP_TESTS=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }
run() {
  if [[ "$DRY" == "1" ]]; then
    printf '[dry-run]'
    printf ' %q' "$@"
    printf '\n'
  else
    "$@"
  fi
}

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
say "HCMS install from ${ROOT} into ${PREFIX}"
run apt-get update
run env DEBIAN_FRONTEND=noninteractive apt-get install -y python3-venv python3-pip nodejs npm git openssh-client age ansible restic \
  krb5-user libkrb5-dev python3-dev gcc
# The lab's realm file is private and is not in the public tree.
if [[ -f "$(cd "$(dirname "$0")/.." && pwd)/private/krb5.conf" ]]; then
  run install -b -m 0644 "$(cd "$(dirname "$0")/.." && pwd)/private/krb5.conf" /etc/krb5.conf
fi
if ! id hcms >/dev/null 2>&1; then
  run useradd --system --create-home --home-dir /var/lib/hcms --shell /usr/sbin/nologin hcms
fi

if [[ "$SKIP_TESTS" == "0" ]]; then
  if [[ "$DRY" == "1" ]]; then
    say "[dry-run] pytest (unit suite, containers not required)"
  else
    if [[ ! -x "${ROOT}/.venv/bin/pytest" ]]; then
      python3 -m venv "${ROOT}/.venv"
      "${ROOT}/.venv/bin/pip" install -e "${ROOT}[dev]"
    fi
    "${ROOT}/.venv/bin/pytest" -q "${ROOT}/tests" -m "not e2e"
  fi
else
  say "skipping tests"
fi

STAMP="$(date -u +%Y%m%d%H%M%S)"
RELEASE="${PREFIX}/releases/${STAMP}"
run install -d -m 0750 -o root -g hcms "${PREFIX}/releases" "${PREFIX}/shared"
if [[ "$DRY" == "0" && -d "${PREFIX}/releases" ]]; then
  mapfile -t OLD < <(ls -1dt "${PREFIX}/releases"/* 2>/dev/null || true)
  if (( ${#OLD[@]} > 3 )); then
    for stale in "${OLD[@]:3}"; do
      rm -rf "$stale"
    done
  fi
else
  say "[dry-run] keep only the three newest directories under ${PREFIX}/releases"
fi

run install -d -m 0750 -o root -g hcms "$RELEASE"
run cp -a "${ROOT}/src" "${ROOT}/pyproject.toml" "${ROOT}/deploy" "${ROOT}/ansible" "${ROOT}/frontend" "$RELEASE/"
run python3 -m venv "${RELEASE}/.venv"
run "${RELEASE}/.venv/bin/pip" install "$RELEASE"
if [[ "$DRY" == "1" ]]; then
  say "[dry-run] npm ci && npm run build in frontend"
else
  (cd "${RELEASE}/frontend" && npm ci && npm run build)
fi
run ln -sfn "$RELEASE" "${PREFIX}/current"
# The hcms service user must be able to chdir into the release (mode 0750).
run chgrp -R hcms "$RELEASE" "${PREFIX}/releases" "${PREFIX}/shared"
run chmod -R g+rX "$RELEASE"
run install -d -m 0750 /var/lib/hcms /etc/hcms
if [[ ! -f /etc/hcms/hcms.env ]]; then
  run install -m 0600 "${ROOT}/.env.example" /etc/hcms/hcms.env
  say "Wrote /etc/hcms/hcms.env from the example. Edit it before the first real backup."
fi
run install -m 0755 "${ROOT}/deploy/ssh/hcms-verify-forced-cmd.sh" /usr/local/bin/hcms-verify-forced-cmd
run install -m 0644 "${ROOT}/deploy/hcms.service" /etc/systemd/system/hcms.service
run systemctl daemon-reload
run systemctl enable --now hcms.service
say "HCMS release ${STAMP} is current. Three older releases are retained."
