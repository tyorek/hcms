"""DNS zone drift churn threshold and protected-record rules (lab-automation-plan 0016).

For non-AD DNS zone exports (e.g. Technitium text/JSON zones), routine churn on
ordinary A/AAAA/PTR records below the configured count and zone-share thresholds
is ignored for drift and classified as volatile in baseline triage.

Drift (and security-category triage) still raises whenever:
- any protected record type changes (NS, SOA owner/timers, SRV, MX, CNAME, TXT, DNSSEC, etc.),
- any record under a protected owner name changes (zone apex @, DCs, _msdcs/_ldap/_kerberos,
  core infrastructure hosts, or PTR targets pointing to a protected host), or
- ordinary record churn exceeds either churn_max_records or churn_max_ratio in one backup.

Domain controller DNS zones (ad_dc under dns/) remain excluded from drift
entirely per hcms-ad-access 0007.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path

from hcms.config import Settings, get_settings

DEFAULT_CHURN_MAX_RECORDS = 10
DEFAULT_CHURN_MAX_RATIO = 0.25

# Only these record types (on non-protected owners) may be ignored as routine churn.
CHURN_ELIGIBLE_TYPES: frozenset[str] = frozenset({"A", "AAAA", "PTR"})

DEFAULT_PROTECTED_TYPES: frozenset[str] = frozenset(
    {
        "SOA",
        "NS",
        "MX",
        "SRV",
        "CAA",
        "DS",
        "DNSKEY",
        "TXT",
        "CNAME",
        "DNAME",
        "NAPTR",
        "SSHFP",
        "TLSA",
    }
)

# Portable infrastructure/directory defaults; lab-specific hostnames can be added
# via HCMS_DNS_DRIFT_CONFIG (/etc/hcms/dns-drift.json) or HCMS_DNS_EXTRA_PROTECTED_OWNERS.
DEFAULT_PROTECTED_OWNERS: tuple[str, ...] = (
    "@",
    "dc*",
    "*.dc*",
    "*._msdcs*",
    "_ldap.*",
    "*._ldap.*",
    "_kerberos.*",
    "*._kerberos.*",
    "_gc.*",
    "*._gc.*",
    "_kpasswd.*",
    "*._kpasswd.*",
    "_dmarc*",
    "*._domainkey*",
    "ns*",
    "dns*",
    "auth*",
    "gateway*",
    "gw*",
    "fw*",
    "router*",
    "pve*",
    "hcms*",
    "kuma*",
    "wazuh*",
    "syslog*",
    "nextcloud*",
    "sso*",
    "idp*",
    "ca*",
    "pki*",
    "ntp*",
    "ldap*",
    "kdc*",
)

_DNS_CLASSES = frozenset({"IN", "CH", "HS", "ANY"})
_HOSTNAME_RDATA_TYPES = frozenset({"PTR", "NS", "CNAME", "DNAME", "MX", "SRV", "SOA"})
_JSON_VOLATILE_KEYS = frozenset(
    {
        "lastmodified",
        "lastmodifiedon",
        "updatedon",
        "updatedat",
        "updatedate",
        "createdon",
        "createdat",
        "collectedat",
        "timestamp",
        "backuptime",
        "serial",
    }
)


@dataclass(frozen=True)
class DnsDriftPolicy:
    churn_max_records: int = DEFAULT_CHURN_MAX_RECORDS
    churn_max_ratio: float = DEFAULT_CHURN_MAX_RATIO
    protected_types: frozenset[str] = DEFAULT_PROTECTED_TYPES
    protected_owners: tuple[str, ...] = DEFAULT_PROTECTED_OWNERS


@dataclass(frozen=True)
class DnsZoneDiffResult:
    drift: bool
    reason: str
    detail: str
    changed_records: int = 0
    zone_size: int = 0
    churn_ratio: float = 0.0
    protected_changes: tuple[str, ...] = ()
    churn_changes: tuple[str, ...] = ()


def _split_csv(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def load_dns_drift_policy(settings: Settings | None = None) -> DnsDriftPolicy:
    """Build the active DNS drift policy from defaults, optional JSON file, and env overrides."""
    cfg = settings or get_settings()
    max_records = DEFAULT_CHURN_MAX_RECORDS
    max_ratio = DEFAULT_CHURN_MAX_RATIO
    protected_types: set[str] = set(DEFAULT_PROTECTED_TYPES)
    protected_owners: list[str] = list(DEFAULT_PROTECTED_OWNERS)

    if cfg.dns_drift_config:
        path = Path(cfg.dns_drift_config)
        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                if "churn_max_records" in raw and raw["churn_max_records"] is not None:
                    max_records = max(0, int(raw["churn_max_records"]))
                if "churn_max_ratio" in raw and raw["churn_max_ratio"] is not None:
                    max_ratio = max(0.0, float(raw["churn_max_ratio"]))
                if "protected_types" in raw and raw["protected_types"] is not None:
                    protected_types = {str(t).strip().upper() for t in raw["protected_types"] if str(t).strip()}
                if "protected_owners" in raw and raw["protected_owners"] is not None:
                    protected_owners = [str(o).strip().lower() for o in raw["protected_owners"] if str(o).strip()]
                if "extra_protected_owners" in raw and raw["extra_protected_owners"] is not None:
                    for o in raw["extra_protected_owners"]:
                        token = str(o).strip().lower()
                        if token and token not in protected_owners:
                            protected_owners.append(token)

    if cfg.dns_churn_max_records is not None:
        max_records = max(0, int(cfg.dns_churn_max_records))
    if cfg.dns_churn_max_ratio is not None:
        max_ratio = max(0.0, float(cfg.dns_churn_max_ratio))
    if cfg.dns_protected_types.strip():
        protected_types = {t.upper() for t in _split_csv(cfg.dns_protected_types)}
    if cfg.dns_protected_owners.strip():
        protected_owners = [o.lower() for o in _split_csv(cfg.dns_protected_owners)]
    if cfg.dns_extra_protected_owners.strip():
        for o in _split_csv(cfg.dns_extra_protected_owners):
            token = o.lower()
            if token not in protected_owners:
                protected_owners.append(token)

    return DnsDriftPolicy(
        churn_max_records=max_records,
        churn_max_ratio=max_ratio,
        protected_types=frozenset(protected_types),
        protected_owners=tuple(protected_owners),
    )


def is_dns_zone_path(device_type: str, path: str) -> bool:
    """True for non-AD DNS zone paths eligible for churn/protected-record evaluation."""
    if device_type == "ad_dc":
        return False
    lowered = path.replace("\\", "/").lower()
    if lowered.endswith("backup.zip"):
        return False
    if device_type == "technitium":
        return lowered.startswith(("zones/", "export/zones/")) or lowered.endswith((".zone", ".dns"))
    return lowered.endswith((".zone", ".dns"))


def _decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-8"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def _strip_json_volatile(obj: object) -> object:
    if isinstance(obj, dict):
        out: dict = {}
        for k, v in obj.items():
            tok = re.sub(r"[-_]", "", str(k)).lower()
            if tok in _JSON_VOLATILE_KEYS:
                continue
            out[k] = _strip_json_volatile(v)
        return out
    if isinstance(obj, list):
        return [_strip_json_volatile(i) for i in obj]
    return obj


def _parse_json_zone(data: bytes) -> tuple[list[tuple[str, str, str, str]], dict] | None:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(obj, dict) or not isinstance(obj.get("records"), list):
        return None
    meta = {k: _strip_json_volatile(v) for k, v in obj.items() if k != "records"}
    records: list[tuple[str, str, str, str]] = []
    for item in obj["records"]:
        if not isinstance(item, dict):
            records.append(("_unparsed_", "UNPARSED", "", json.dumps(item, sort_keys=True)))
            continue
        owner = str(item.get("name") or item.get("owner") or "@").strip().lower()
        rtype = str(item.get("type") or "").strip().upper()
        ttl = str(item.get("ttl") if item.get("ttl") is not None else "").strip()
        rdata_raw = item.get("rData") if "rData" in item else item.get("rdata", item.get("value", ""))
        if isinstance(rdata_raw, dict):
            cleaned = _strip_json_volatile(rdata_raw) if rtype == "SOA" else rdata_raw
            rdata = json.dumps(cleaned, sort_keys=True, separators=(",", ":"))
        else:
            rdata = re.sub(r"\s+", " ", str(rdata_raw)).strip()
            if rtype in _HOSTNAME_RDATA_TYPES:
                rdata = rdata.lower()
        if not rtype:
            records.append(("_unparsed_", "UNPARSED", "", json.dumps(item, sort_keys=True)))
        else:
            records.append((owner, rtype, ttl, rdata))
    return records, meta


def _parse_bind_zone(data: bytes) -> list[tuple[str, str, str, str]]:
    text = _decode_text(data)
    joined: list[str] = []
    owner = "@"
    pending = ""
    depth = 0
    for raw in text.splitlines():
        body = re.sub(r";.*$", "", raw).rstrip()
        if not body.strip():
            continue
        if depth > 0:
            pending += " " + body.strip()
        else:
            if body[:1].isspace():
                body = owner + " " + body.strip()
            else:
                first = body.split(None, 1)[0]
                if not first.startswith("$"):
                    owner = first
            pending = body.strip()
        depth += body.count("(") - body.count(")")
        if depth <= 0:
            depth = 0
            joined.append(re.sub(r"\s+", " ", pending))
            pending = ""
    if pending:
        joined.append(re.sub(r"\s+", " ", pending))

    records: list[tuple[str, str, str, str]] = []
    for raw_line in joined:
        line = re.sub(r"[()]", " ", raw_line)
        line = re.sub(r"\s+", " ", line).strip()
        if not line:
            continue
        if line.startswith("$"):
            records.append(("$", "DIRECTIVE", "", line))
            continue
        soa = re.search(r"(?i)\bSOA\b\s+(\S+)\s+(\S+)\s+(\d+)\b", line)
        if soa:
            line = line[: soa.start(3)] + "_SERIAL_" + line[soa.end(3) :]
        parts = line.split()
        if len(parts) < 3:
            records.append(("_unparsed_", "UNPARSED", "", line))
            continue
        rec_owner = parts[0].lower()
        idx = 1
        ttl = ""
        for _ in range(2):
            if idx >= len(parts):
                break
            tok = parts[idx]
            if not ttl and tok.isdigit():
                ttl = tok
                idx += 1
            elif tok.upper() in _DNS_CLASSES:
                idx += 1
            else:
                break
        if idx >= len(parts) - 1:
            records.append(("_unparsed_", "UNPARSED", "", line))
            continue
        rtype = parts[idx].upper()
        rdata = " ".join(parts[idx + 1 :])
        if rtype in _HOSTNAME_RDATA_TYPES:
            rdata = rdata.lower()
        records.append((rec_owner, rtype, ttl, rdata))
    return records


def parse_zone_records(data: bytes) -> tuple[list[tuple[str, str, str, str]], dict | None] | None:
    """Parse a text BIND zone or JSON zone export into canonical records.

    Returns None for binary files (such as Technitium native binary .zone blobs).
    """
    if b"\0" in data[:1024]:
        return None
    stripped = data.lstrip()
    if stripped.startswith(b"{"):
        parsed_json = _parse_json_zone(data)
        if parsed_json is not None:
            return parsed_json
    return _parse_bind_zone(data), None


def _owner_matches(name: str, patterns: tuple[str, ...]) -> bool:
    cleaned = name.strip().lower().rstrip(".")
    if not cleaned:
        return False
    first_label = cleaned.split(".", 1)[0]
    for pat in patterns:
        p = pat.strip().lower().rstrip(".")
        if not p:
            continue
        if fnmatchcase(cleaned, p) or fnmatchcase(first_label, p):
            return True
    return False


def is_protected_record(owner: str, rtype: str, rdata: str, policy: DnsDriftPolicy) -> bool:
    rt = rtype.upper()
    if rt in policy.protected_types or rt not in CHURN_ELIGIBLE_TYPES:
        return True
    if _owner_matches(owner, policy.protected_owners):
        return True
    if rt == "PTR" and _owner_matches(rdata, policy.protected_owners):
        return True
    return False


def evaluate_zone_drift(
    path: str,
    baseline: bytes,
    current: bytes,
    policy: DnsDriftPolicy | None = None,
) -> DnsZoneDiffResult:
    """Compare two versions of a DNS zone file under the configured churn/protected rules."""
    pol = policy or load_dns_drift_policy()
    if baseline == current:
        return DnsZoneDiffResult(drift=False, reason="identical", detail="zone matches baseline")

    parsed_base = parse_zone_records(baseline)
    parsed_curr = parse_zone_records(current)
    if parsed_base is None or parsed_curr is None:
        return DnsZoneDiffResult(
            drift=True,
            reason="binary_or_unparsed",
            detail=f"{path} is binary or not a text/JSON zone export",
        )

    base_recs, base_meta = parsed_base
    curr_recs, curr_meta = parsed_curr
    if base_meta != curr_meta:
        return DnsZoneDiffResult(
            drift=True,
            reason="protected_metadata_changed",
            detail="zone metadata changed",
            zone_size=max(len(base_recs), len(curr_recs)),
        )

    base_counts = Counter(base_recs)
    curr_counts = Counter(curr_recs)
    removed = base_counts - curr_counts
    added = curr_counts - base_counts
    if not removed and not added:
        return DnsZoneDiffResult(
            drift=False,
            reason="identical",
            detail="zone records match baseline after normalization",
            zone_size=max(len(base_recs), len(curr_recs)),
        )

    protected_changes: list[str] = []
    churn_removed: Counter = Counter()
    churn_added: Counter = Counter()
    churn_labels: list[str] = []

    for rec, count in sorted(removed.items()):
        owner, rtype, _ttl, rdata = rec
        label = f"-{owner} {rtype}"
        if is_protected_record(owner, rtype, rdata, pol):
            protected_changes.append(label)
        else:
            churn_removed[(owner, rtype)] += count
            churn_labels.append(label)

    for rec, count in sorted(added.items()):
        owner, rtype, _ttl, rdata = rec
        label = f"+{owner} {rtype}"
        if is_protected_record(owner, rtype, rdata, pol):
            protected_changes.append(label)
        else:
            churn_added[(owner, rtype)] += count
            churn_labels.append(label)

    zone_size = max(len(base_recs), len(curr_recs), 1)
    changed_records = sum(
        max(churn_removed.get(key, 0), churn_added.get(key, 0))
        for key in set(churn_removed) | set(churn_added)
    )
    churn_ratio = changed_records / zone_size

    if protected_changes:
        preview = ", ".join(protected_changes[:5])
        if len(protected_changes) > 5:
            preview += f" (+{len(protected_changes) - 5} more)"
        return DnsZoneDiffResult(
            drift=True,
            reason="protected_record_changed",
            detail=f"protected record changed: {preview}",
            changed_records=changed_records,
            zone_size=zone_size,
            churn_ratio=churn_ratio,
            protected_changes=tuple(protected_changes),
            churn_changes=tuple(churn_labels),
        )

    if changed_records > pol.churn_max_records or churn_ratio > pol.churn_max_ratio:
        return DnsZoneDiffResult(
            drift=True,
            reason="extreme_churn",
            detail=(
                f"{changed_records} of {zone_size} record(s) ({churn_ratio:.0%}) changed "
                f"(threshold: >{pol.churn_max_records} records or >{pol.churn_max_ratio:.0%})"
            ),
            changed_records=changed_records,
            zone_size=zone_size,
            churn_ratio=churn_ratio,
            churn_changes=tuple(churn_labels),
        )

    return DnsZoneDiffResult(
        drift=False,
        reason="known_churn",
        detail=f"{changed_records} of {zone_size} ordinary record(s) ({churn_ratio:.0%}) changed within threshold",
        changed_records=changed_records,
        zone_size=zone_size,
        churn_ratio=churn_ratio,
        churn_changes=tuple(churn_labels),
    )
