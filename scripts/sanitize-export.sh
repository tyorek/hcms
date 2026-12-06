#!/usr/bin/env bash
# Build a public tree from the workspace checkout.
# Usage: scripts/sanitize-export.sh [SRC] DEST
# The private inventory, env files, secrets, backup data, and .git are left behind.
# DEST is removed again if the scan finds private material.
set -euo pipefail

usage() {
  echo "usage: scripts/sanitize-export.sh [SRC] DEST" >&2
  exit 2
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
  usage
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [[ $# -eq 1 ]]; then
  SRC="$(cd "$SCRIPT_DIR/.." && pwd)"
  DEST="$1"
else
  SRC="$(cd "$1" && pwd)"
  DEST="$2"
fi

if [[ ! -d "$SRC" ]]; then
  echo "source is not a directory: $SRC" >&2
  exit 2
fi
if [[ -e "$DEST" ]]; then
  echo "destination already exists: $DEST" >&2
  exit 2
fi

mkdir -p "$(dirname "$DEST")"
DEST="$(cd "$(dirname "$DEST")" && pwd)/$(basename "$DEST")"
case "$DEST" in
  "$SRC"|"$SRC"/*)
    echo "destination is inside the source" >&2
    exit 2
    ;;
esac

mkdir "$DEST"
# Copy first, then delete the private names. tar exclude globs are easy to get
# wrong for secrets.example.yaml, which has to survive.
tar -C "$SRC" \
  --exclude=.git \
  --exclude=.venv \
  --exclude=venv \
  --exclude=node_modules \
  --exclude=frontend/dist \
  --exclude=__pycache__ \
  --exclude=.pytest_cache \
  --exclude=.mypy_cache \
  --exclude=.ruff_cache \
  --exclude=data \
  --exclude=backups \
  --exclude='*.pyc' \
  --exclude='*.sqlite' \
  --exclude='*.sqlite3' \
  --exclude='*.db' \
  -cf - . | tar -C "$DEST" -xf -

# Filename rules. *.example and secrets.example.yaml are the public placeholders.
find "$DEST" -depth -type d \( \
  -name .git -o -name .venv -o -name venv -o -name node_modules -o \
  -name __pycache__ -o -name .pytest_cache -o -name .mypy_cache -o \
  -name data -o -name backups -o -name dist -o -name private \
\) -exec rm -rf {} +

find "$DEST" -type f \( \
  -name inventory.local.yaml -o \
  -name '*.bak-*' -o \
  -name '*.broken-*' -o \
  -name '*.pre-*' -o \
  -name .env -o \
  -name '*.env' -o \
  -name hcms.env -o \
  -name secrets.yaml -o \
  -name 'secrets.*.yaml' -o \
  -name '*.pem' -o \
  -name '*.key' -o \
  -name '*.age' -o \
  -name '*.p12' -o \
  -name '*.pfx' -o \
  -name '*.backup' -o \
  -name id_rsa -o \
  -name id_dsa -o \
  -name id_ecdsa -o \
  -name id_ed25519 \
\) ! -name '*.example' ! -name '*.example.yaml' ! -name 'secrets.example.yaml' ! -name '.env.example' \
  -delete

# A secrets.*.yaml exclude also matches secrets.example.yaml via find -name before
# the ! clauses. The ! clauses keep the example. Confirm the private names are gone.
if find "$DEST" -type f \( -name inventory.local.yaml -o -name .env -o -name secrets.yaml -o -name hcms.env \) | grep -q .; then
  echo "scan: failed" >&2
  echo "private file survived the copy" >&2
  rm -rf "$DEST"
  exit 1
fi

set +e
python3 - "$DEST" <<'PY'
import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
findings = []

ipv4 = re.compile(r"(?<![0-9])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9])")
ula = re.compile(
    r"(?<![0-9A-Za-z])(?:fc|fd)[0-9a-f]{0,2}(?::[0-9a-f]{0,4}){2,7}(?![0-9A-Za-z:])",
    re.IGNORECASE,
)
lab_name = "homelab" + "house"
email = re.compile(
    r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![A-Za-z0-9])"
)
phone_us = re.compile(
    r"(?<![0-9])(?:\+\d{1,3}[\s.-])?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}(?![0-9])"
)
phone_e164 = re.compile(r"(?<![0-9])\+\d(?:[\s.-]?\d){9,14}(?![0-9])")
key_header = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")
key_words = (
    "BEGIN " + "OPENSSH PRIVATE KEY",
    "BEGIN " + "RSA PRIVATE KEY",
    "BEGIN " + "EC PRIVATE KEY",
    "BEGIN " + "DSA PRIVATE KEY",
    "BEGIN " + "PRIVATE KEY",
)
putty = re.compile("PuTTY-" + "User-Key-File")
# A value, not a regex or a markdown fence. Quoted secrets are handled apart.
secret_bare = re.compile(r"(?<![\w.])secret:\s*([A-Za-z0-9_./:-]+)")
secret_quoted = re.compile(r"""(?<![\w.])secret:\s*(['"])(.+?)\1""")
ref_form = re.compile(r"^(?:env:[A-Za-z_][\w]*|file:\S+|sim:[A-Za-z0-9_]+)$")
ref_name = re.compile(r"^[A-Z][A-Z0-9_]*$")
type_names = {
    "dict",
    "str",
    "bool",
    "boolean",
    "string",
    "Any",
    "None",
    "Mapping",
    "SecretStr",
    "int",
    "float",
    "bytes",
    "Sequence",
    "list",
}
allowed_email_suffixes = (
    "example.com",
    "example.org",
    "example.net",
    "example.invalid",
)


def rfc1918(text: str) -> bool:
    parts = text.split(".")
    if len(parts) != 4:
        return False
    try:
        nums = [int(part) for part in parts]
    except ValueError:
        return False
    if any(num > 255 for num in nums):
        return False
    first, second = nums[0], nums[1]
    if first == 10:
        return True
    if first == 192 and second == 168:
        return True
    if first == 172 and 16 <= second <= 31:
        return True
    return False


def email_allowed(address: str) -> bool:
    domain = address.rsplit("@", 1)[1].lower().rstrip(".")
    return any(domain == suffix or domain.endswith("." + suffix) for suffix in allowed_email_suffixes)


def code_portion(line: str) -> str:
    quote = ""
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in {"'", '"'}:
            quote = char
            continue
        if char == "#":
            return line[:index]
    return line


def secret_is_reference(raw: str) -> bool:
    value = raw.strip().strip("'").strip('"').strip("`").rstrip("),;:")
    if not value:
        return True
    head = value.split("[", 1)[0].split("(", 1)[0].rstrip()
    if head in type_names:
        return True
    if ref_form.match(value) or ref_name.match(value):
        return True
    return False


def add(path: Path, line_no: int, kind: str, detail: str) -> None:
    rel = path.relative_to(root).as_posix()
    findings.append(f"{kind}: {rel}:{line_no}: {detail}")


for path in root.rglob("*"):
    if not path.is_file():
        continue
    if path.is_symlink():
        continue
    data = path.read_bytes()
    if b"\0" in data:
        continue
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        continue
    for line_no, line in enumerate(text.splitlines(), 1):
        code = code_portion(line)
        for match in ipv4.finditer(code):
            if rfc1918(match.group(1)):
                add(path, line_no, "private IP", match.group(1))
        for match in ula.finditer(code):
            add(path, line_no, "private IP", match.group(0))
        if lab_name.lower() in code.lower():
            add(path, line_no, "lab hostname", lab_name)
        for match in email.finditer(code):
            if not email_allowed(match.group(1)):
                add(path, line_no, "email", match.group(1))
        seen_phone = set()
        for pattern in (phone_us, phone_e164):
            for match in pattern.finditer(code):
                if match.group(0) not in seen_phone:
                    seen_phone.add(match.group(0))
                    add(path, line_no, "phone", match.group(0).strip())
        if key_header.search(code) or putty.search(code):
            add(path, line_no, "private key", "key header")
        for marker in key_words:
            if marker in code:
                add(path, line_no, "private key", "key header")
                break
        for pattern in (secret_quoted, secret_bare):
            for match in pattern.finditer(code):
                if not secret_is_reference(match.group(pattern.groups)):
                    add(path, line_no, "secret", "non-reference secret value")
                    break

if findings:
    print("scan: failed")
    print(f"findings: {len(findings)}")
    for item in findings:
        print(item)
    sys.exit(1)

files = sum(1 for path in root.rglob("*") if path.is_file())
print("scan: clean")
print(f"files: {files}")
print(f"output: {root}")
PY
status=$?
set -e
if [[ "$status" -ne 0 ]]; then
  rm -rf "$DEST"
  exit "$status"
fi
