"""Baseline diff triage (docs/adr/0029).

Before an agent token may approve a pending baseline, every difference between the approved baseline and
the candidate backup is put in one of four categories:

* ``volatile``     - noise: collection metadata, regenerated archives, timestamps, serials, counters, comments.
* ``config``       - a real configuration change with no security meaning found.
* ``security``     - users, groups, keys, secrets, certificates, firewall/NAT, ACLs, sudo/PAM/SSH, services
                     (systemd units, compose files), AD Group Policy, Wazuh rules, and secret material.
* ``unclassified`` - HCMS could not read the change (binary, too large, or no baseline to compare with).

An agent may approve only when every change is ``volatile`` or ``config``. ``security`` and ``unclassified``
changes stay pending for an admin, unless the token holds the ``baseline:override`` scope and the caller sets
``override`` (audit-logged as an override).
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
from collections import Counter

from hcms.compliance import _canonical_path, _decode_text, is_volatile_path, normalize_config_file
from hcms.dns_drift import DnsDriftPolicy, evaluate_zone_drift, is_dns_zone_path
from hcms.redact import redact
from hcms.store import is_secret_material
from hcms.technitium_export import readable_technitium_files

CATEGORIES = ("volatile", "config", "security", "unclassified")
# Higher wins when a file has lines in several categories.
_RANK = {"volatile": 0, "config": 1, "unclassified": 2, "security": 3}
BLOCKING = {"security", "unclassified"}
MAX_CHANGED_LINES = 4000
SAMPLE_LINES = 12

# Archives that are regenerated on every run; their readable contents are triaged as separate files.
_DERIVED_ARCHIVES = ("system.backup", "backup.zip")

_SECURITY_PATHS = [
    re.compile(p)
    for p in (
        r"(^|/)etc/(passwd|group|shadow|gshadow|sudoers)(-|$)",
        r"(^|/)etc/sudoers\.d/",
        r"(^|/)etc/ssh/",
        r"authorized_keys",
        r"(^|/)etc/pam\.d/",
        r"(^|/)etc/security/",
        r"(^|/)etc/(ssl|pki)/",
        r"(^|/)(letsencrypt|certs?)/",
        r"\.(crt|cer|pem|key|p12|pfx|csr)$",
        r"(^|/)etc/(nftables|iptables|ufw|firewalld)",
        r"(^|/)etc/hosts\.(allow|deny)$",
        r"firewall",
        r"(^|/)etc/(audit|apparmor|apparmor\.d|selinux)/",
        r"(^|/)etc/cron",
        r"(^|/)etc/systemd/",
        r"(^|/)systemd/",
        r"(^|/)docker/",
        r"(^|/)var/ossec/",
        r"(^|/)etc/pve/(user\.cfg|domains\.cfg|firewall/|priv/)",
        r"(^|/)gpo/",
        r"client\.keys",
    )
]

_SECURITY_WORDS = re.compile(
    r"(?i)(\b(users?|passw\w*|secret\w*|tokens?|keys?|authorized\w*|auth\w*|permit\w*|allow\w*|deny|reject|drop|"
    r"accept|acls?|access[-_ ]?control|firewall|filter|nat|masquerade|iptables|nftables|ufw|cert\w*|tls|ssl|ca|"
    r"sudo\w*|root|admin\w*|groups?|polic\w*|login|pam|ssh\w*|services?|listen\w*|ports?|ipsec|wireguard|openvpn|"
    r"vpn|radius|ldap|kerberos|krb5|snmp|community|privilege\w*|umask|rules?|decoders?|whitelist|allowlist|"
    r"dnssec|recursion\w*|interface|hide-identity|hide-version|control-interface|execstart\w*|privileged|"
    r"cap_add|identity|winbox|api-ssl|www-ssl|mac-server|romon)\b|^/(ip firewall|user|ip service|ip ssh|"
    r"certificate|ppp secret|radius|snmp|ip ipsec|interface wireguard|tool mac-server))"
)

_VOLATILE_TOKENS = [
    re.compile(p)
    for p in (
        r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?",
        r"\d{4}-\d{2}-\d{2}",
        r"\b[a-z]{3}/\d{2}/\d{4}\b",
        r"\b\d{1,2}/\d{1,2}/\d{2,4}\b",
        r"\b\d{2}:\d{2}:\d{2}\b",
        r"\b1[6-9]\d{8}(\.\d+)?\b",  # epoch seconds 2020-2033
        r"(?i)\b(serial|counter|packets|bytes|uptime|generated|last[-_ ]?modified|timestamp|revision|"
        r"usn|version-?id|backup-?time)\b\s*[:=]?\s*\S+",
    )
]
_COMMENT = re.compile(r"^\s*(#|;|//|<!--)")


def _mask(line: str) -> str:
    out = line
    for pattern in _VOLATILE_TOKENS:
        out = pattern.sub("<v>", out)
    return re.sub(r"\s+", " ", out).strip()


def _section_map(lines: list[str]) -> list[str]:
    """For each line, the enclosing section: a RouterOS '/path' line or an INI '[section]'."""
    current = ""
    out = []
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("/") and not stripped.startswith("//"):
            current = stripped.split(" ")[0] if " " not in stripped[:30] else stripped
        elif stripped.startswith("[") and stripped.endswith("]"):
            current = stripped
        out.append(current)
    return out


def _is_text(data: bytes) -> bool:
    return b"\0" not in data[:4096]


def _security_path(path: str) -> bool:
    lowered = path.lower()
    return any(p.search(lowered) for p in _SECURITY_PATHS)


def _classify_line(line: str, section: str, security_path: bool) -> str:
    if security_path:
        return "security"
    if _SECURITY_WORDS.search(line) or (section and _SECURITY_WORDS.search(section)):
        return "security"
    return "config"


def _sample(lines: list[str]) -> list[str]:
    return [redact(line)[:200] for line in lines[:SAMPLE_LINES]]


def _triage_text(path: str, old: bytes | None, new: bytes | None) -> dict:
    old_lines = _decode_text(old).splitlines() if old is not None else []
    new_lines = _decode_text(new).splitlines() if new is not None else []
    old_sections = _section_map(old_lines)
    new_sections = _section_map(new_lines)
    removed: list[tuple[str, str]] = []
    added: list[tuple[str, str]] = []
    matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        removed.extend((old_lines[i], old_sections[i]) for i in range(i1, i2))
        added.extend((new_lines[j], new_sections[j]) for j in range(j1, j2))
    if len(removed) + len(added) > MAX_CHANGED_LINES:
        return {
            "category": "unclassified",
            "note": f"{len(removed) + len(added)} changed lines is too many to triage",
            "counts": {"unclassified": len(removed) + len(added)},
        }
    counts: Counter = Counter()
    examples: dict[str, list[str]] = {name: [] for name in CATEGORIES}
    # Pair removed/added lines that differ only by volatile tokens (timestamps, serials, counters).
    matched = Counter(_mask(line) for line, _ in removed) & Counter(_mask(line) for line, _ in added)
    remaining_removed: list[tuple[str, str]] = []
    remaining_added: list[tuple[str, str]] = []
    for sign, items, remaining in (("- ", removed, remaining_removed), ("+ ", added, remaining_added)):
        budget = Counter(matched)
        for line, section in items:
            key = _mask(line)
            if budget.get(key, 0) > 0:
                budget[key] -= 1
                counts["volatile"] += 1
                examples["volatile"].append(sign + line)
            else:
                remaining.append((line, section))
    security_path = _security_path(path)
    for sign, items in (("- ", remaining_removed), ("+ ", remaining_added)):
        for line, section in items:
            if not line.strip() or _COMMENT.match(line):
                category = "volatile"
            else:
                category = _classify_line(line, section, security_path)
            counts[category] += 1
            examples[category].append(sign + line)
    if not counts:
        return {"category": "volatile", "note": "whitespace or ordering only", "counts": {"volatile": 1}}
    category = max(counts, key=lambda name: _RANK[name])
    return {
        "category": category,
        "counts": dict(counts),
        "examples": {name: _sample(lines) for name, lines in examples.items() if lines},
    }


def triage_diff(device_type: str, baseline: dict[str, bytes] | None, candidate: dict[str, bytes],
                secret_paths: set[str] | None = None, dns_policy: DnsDriftPolicy | None = None) -> dict:
    """Classify every difference between ``baseline`` and ``candidate``. Pure function, no I/O."""
    secret_paths = {(_canonical_path(p) or p) for p in (secret_paths or set())}
    if baseline is None:
        files = sorted(p for p in (_canonical_path(k) for k in candidate) if p)
        report = {
            "verdict": "needs_admin",
            "reason": "no approved baseline to compare with; the first baseline is an admin decision",
            "counts": {"unclassified": len(files)},
            "files": [{"path": p, "change": "added", "category": "unclassified"} for p in files[:200]],
        }
        report["triage_hash"] = _hash(report)
        return report

    def canon(files: dict[str, bytes]) -> dict[str, bytes]:
        out = {}
        for key, data in files.items():
            path = _canonical_path(key)
            if path:
                out[path] = data
        return out

    if device_type == "technitium":
        # lab-automation-plan 0014: triage the JSON export so binary settings/zone changes are readable text.
        baseline = readable_technitium_files(baseline)
        candidate = readable_technitium_files(candidate)
    old_files = canon(baseline)
    new_files = canon(candidate)
    results = []
    for path in sorted(set(old_files) | set(new_files)):
        old = old_files.get(path)
        new = new_files.get(path)
        if old == new:
            continue
        change = "added" if old is None else "removed" if new is None else "changed"
        entry = {"path": path, "change": change}
        lowered = path.lower()
        name = lowered.rsplit("/", 1)[-1]
        secret = path in secret_paths or any(is_secret_material(path, d) for d in (old, new) if d is not None)
        if secret:
            entry.update(category="security", note="secret material changed; content not shown")
        elif name in _DERIVED_ARCHIVES or lowered.endswith(_DERIVED_ARCHIVES):
            entry.update(category="volatile", note="regenerated archive; its readable export is triaged separately")
        elif is_volatile_path(path):
            entry.update(category="volatile", note="collection metadata or runtime state")
        elif (old is not None and new is not None
              and normalize_config_file(device_type, path, old) == normalize_config_file(device_type, path, new)):
            entry.update(category="volatile", note="same after timestamp/serial normalization")
        elif (old is not None and new is not None
              and is_dns_zone_path(device_type, path)
              and _is_text(old) and _is_text(new)):
            zres = evaluate_zone_drift(path, old, new, policy=dns_policy)
            if not zres.drift:
                entry.update(category="volatile", note=f"DNS record churn within threshold ({zres.detail})")
            elif zres.reason in ("protected_record_changed", "protected_metadata_changed"):
                entry.update(category="security", note=f"protected DNS change: {zres.detail}")
            elif zres.reason == "extreme_churn":
                entry.update(category="security", note=f"extreme DNS zone churn: {zres.detail}")
            else:
                entry.update(_triage_text(path, old, new))
        elif any(d is not None and not _is_text(d) for d in (old, new)):
            entry.update(category="security" if _security_path(path) else "unclassified",
                         note="binary file changed; HCMS cannot read it")
        else:
            entry.update(_triage_text(path, old, new))
        results.append(entry)
    counts = Counter(item["category"] for item in results)
    blocking = sorted({item["category"] for item in results} & BLOCKING)
    if not results:
        verdict, reason = "agent_approvable", "identical to the approved baseline"
    elif blocking:
        verdict = "needs_admin"
        reason = "contains " + " and ".join(blocking) + " changes"
    else:
        verdict = "agent_approvable"
        reason = "only volatile and ordinary config changes"
    report = {"verdict": verdict, "reason": reason, "counts": {k: counts.get(k, 0) for k in CATEGORIES}, "files": results}
    report["triage_hash"] = _hash(report)
    return report


def summary(report: dict) -> dict:
    """Audit-safe summary: categories and paths only, never line content."""
    return {
        "verdict": report.get("verdict"),
        "reason": report.get("reason"),
        "counts": report.get("counts"),
        "triage_hash": report.get("triage_hash"),
        "files": [
            {"path": item.get("path"), "change": item.get("change"), "category": item.get("category")}
            for item in (report.get("files") or [])[:200]
        ],
    }


def _hash(report: dict) -> str:
    body = [(item.get("path"), item.get("change"), item.get("category")) for item in report.get("files") or []]
    return hashlib.sha256(json.dumps([report.get("verdict"), body], sort_keys=True).encode()).hexdigest()[:16]
