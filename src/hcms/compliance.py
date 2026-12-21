from __future__ import annotations

import json
import re
from dataclasses import dataclass

from hcms.aptstatus import parse_apt_status
from hcms.dns_drift import DnsDriftPolicy, evaluate_zone_drift, is_dns_zone_path
from hcms.store import content_hash, is_secret_material
from hcms.technitium_export import readable_technitium_files


@dataclass
class Finding:
    check_id: str
    severity: str
    title: str
    detail: str
    passed: bool

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "passed": self.passed,
        }


def _result(check_id: str, severity: str, title: str, passed: bool, detail: str) -> Finding:
    return Finding(check_id, severity if not passed else "info", title, detail, passed)



STATUS_BASELINE_PENDING = "baseline_pending"
STATUS_BASELINE_PENDING_LABEL = "baseline pending approval"


def public_compliance_status(status: str) -> str:
    """Label stored/internal status values for the API and UI."""
    if status == STATUS_BASELINE_PENDING:
        return STATUS_BASELINE_PENDING_LABEL
    return status


def _normalize_mikrotik_export(data: bytes) -> bytes:
    """Drop export header comments and /system clock so fingerprints ignore collection time."""
    text = data.decode("utf-8", "replace")
    lines: list[str] = []
    skipping_clock = False
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped.startswith("#"):
            continue
        if stripped.startswith("/system clock"):
            skipping_clock = True
            continue
        if skipping_clock:
            if stripped.startswith("/"):
                skipping_clock = False
            else:
                continue
        lines.append(raw.rstrip())
    body = "\n".join(lines).strip()
    return (body + "\n").encode("utf-8") if body else b""


def _slash(path: str) -> str:
    return path.replace("\\", "/").lower()


def _basename(path: str) -> str:
    return _slash(path).rsplit("/", 1)[-1]


_VOLATILE_NAMES = {
    "collected-at.txt",
    "collected_at.txt",
    "collected-at",
    "readme.txt",
    "readme.md",
    "manifest.json",
    "manifest.txt",
    "dcdiag.txt",
    "dcdiag-timeout.txt",
    "repadmin.txt",
    "wbadmin.txt",
    "wbadmin-run.txt",
    "list-unit-files.txt",
    "pveversion-v.txt",
    "uname.txt",
    "gpreport.xml",
    "bkupinfo.xml",
    "adjtime",
    "mtab",
    "ld.so.cache",
    "nologin",
    "motd.dynamic",
    "aliases.db",
    "hwdb.bin",
    "lrm_status",
    "manager_status",
    "fake-hwclock.data",
    "fake-hwclock",
    ".vmlist",
    "authkey.pub",
    "authkey.pub.old",
    "ntp.drift",
    ".clusterlog",
    "cluster.log",
}

_VOLATILE_DIR_PREFIXES = ("metadata/", "packages/")

_JSON_VOLATILE_KEYS = {
    "lastmodified",
    "lastmodifiedon",
    "last_modified",
    "updatedon",
    "updatedat",
    "updatedate",
    "createdon",
    "createdat",
    "collectedat",
    "collected_at",
    "timestamp",
    "backuptime",
}

_AD_VOLATILE_XML_TAGS = (
    "BackupTime",
    "GeneratedTime",
    "GeneratedDate",
    "CreationTime",
    "CreatedTime",
    "ModifiedTime",
    "ReportDate",
)


def _json_key_token(key: str) -> str:
    return re.sub(r"[-_]", "", key).lower()


def is_volatile_path(path: str) -> bool:
    """True for collection metadata and other non-config files that change every run."""
    lowered = _slash(path)
    name = _basename(path)
    if lowered.startswith(_VOLATILE_DIR_PREFIXES) or "/metadata/" in lowered or "/packages/" in lowered:
        return True
    if name in _VOLATILE_NAMES:
        return True
    if name.endswith((".log", ".rrd")):
        return True
    if name.startswith("dcdiag") or name.startswith("repadmin") or name.startswith("wbadmin"):
        return True
    if lowered.endswith("/.members") or lowered.endswith("/.debug") or lowered.endswith("/.version"):
        return True
    return False


def _normalize_newlines(data: bytes) -> bytes:
    if b"\0" in data[:1024]:
        return data
    text = data.decode("utf-8", "replace")
    body = "\n".join(line.rstrip() for line in text.splitlines()).strip()
    return (body + "\n").encode("utf-8") if body else b""


def _decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be", "utf-8"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "replace")


def _canonical_path(path: str) -> str | None:
    """Forward slashes; drop directory-only entries."""
    lowered = path.replace("\\", "/")
    if lowered.endswith("/"):
        return None
    parts = [part for part in lowered.split("/") if part]
    if not parts:
        return None
    return "/".join(parts)


def _normalize_dns_zone(data: bytes) -> bytes:
    """One record per line with its owner filled in, sorted, SOA serial masked."""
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
    normalized: list[str] = []
    for line in joined:
        line = re.sub(r"[()]", " ", line)
        line = re.sub(r"\s+", " ", line).strip()
        soa = re.search(r"(?i)\bSOA\b\s+(\S+)\s+(\S+)\s+(\d+)\b", line)
        if soa:
            line = line[: soa.start(3)] + "_SERIAL_" + line[soa.end(3) :]
        normalized.append(line)
    body = "\n".join(sorted(normalized)).strip()
    return (body + "\n").encode("utf-8") if body else b""


def _normalize_opnsense_xml(data: bytes) -> bytes:
    body = re.sub(rb"<revision\b[^>]*>.*?</revision>", b"", data, flags=re.I | re.S)
    body = re.sub(rb"<revision\b[^>]*/\s*>", b"", body, flags=re.I)
    # OPNsense stamps persisted_at on every model node each time any setting is saved (lab-automation-plan 0016):
    # as an attribute (persisted_at="1734...") and, defensively, as an element. The content under the node still counts.
    body = re.sub(rb"\s+persisted_at\s*=\s*(?:\"[^\"]*\"|'[^']*')", b"", body, flags=re.I)
    body = re.sub(rb"<persisted_at\b[^>]*/\s*>", b"", body, flags=re.I)
    body = re.sub(rb"<persisted_at\b[^>]*>.*?</persisted_at>", b"", body, flags=re.I | re.S)
    return _normalize_newlines(body)


def _normalize_ad_xml(data: bytes) -> bytes:
    text = data.decode("utf-8", "replace")
    for tag in _AD_VOLATILE_XML_TAGS:
        text = re.sub(rf"<{tag}\b[^>]*>[^<]*</{tag}>", f"<{tag}></{tag}>", text, flags=re.I)
        text = re.sub(rf"\s{tag}\s*=\s*\"[^\"]*\"", f" {tag}=\"\"", text, flags=re.I)
    return _normalize_newlines(text.encode("utf-8"))


def _strip_volatile_json(obj: object) -> object:
    if isinstance(obj, dict):
        cleaned: dict = {}
        for key, value in obj.items():
            if _json_key_token(str(key)) in _JSON_VOLATILE_KEYS:
                continue
            cleaned[key] = _strip_volatile_json(value)
        return cleaned
    if isinstance(obj, list):
        return [_strip_volatile_json(item) for item in obj]
    return obj


def _normalize_unbound_conf(data: bytes) -> bytes:
    text = data.decode("utf-8", "replace")
    lines: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        lines.append(raw.rstrip())
    body = "\n".join(lines).strip()
    return (body + "\n").encode("utf-8") if body else b""


def _canonicalize_json(data: bytes) -> bytes | None:
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    cleaned = _strip_volatile_json(obj)
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


_GPO_GUID_RE = re.compile(
    rb"<(?:GPOGuid|gPOGuid|GpoGuid)\s*>\s*\{?([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\}?\s*</(?:GPOGuid|gPOGuid|GpoGuid)>",
    re.I,
)


def _parse_gpo_guid(data: bytes) -> str | None:
    text = _decode_text(data)
    guid_re = re.compile(
        r"\{?([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})\}?"
    )
    core = re.search(r"<GroupPolicyCoreSettings\b[^>]*>(.*?)</GroupPolicyCoreSettings>", text, re.I | re.S)
    if core:
        match = re.search(r"<ID\b[^>]*>\s*(?:<!\[CDATA\[)?\s*" + guid_re.pattern, core.group(1), re.I)
        if match:
            return match.group(1).lower()
    match = re.search(r"<GPOGuid\b[^>]*>\s*(?:<!\[CDATA\[)?\s*" + guid_re.pattern, text, re.I)
    if match:
        return match.group(1).lower()
    return None


def _rekey_ad_gpo(files: dict[str, bytes], originals: dict[str, bytes]) -> dict[str, bytes]:
    """Key GPO trees by the GPO GUID, not the unique Backup-GPO instance folder."""
    backup_ids: set[str] = set()
    for path in list(files) + list(originals):
        lowered = path.replace("\\", "/")
        parts = lowered.split("/")
        if len(parts) >= 2 and parts[0].lower() == "gpo":
            backup_ids.add(parts[1])
    guid_for: dict[str, str] = {}
    for backup_id in backup_ids:
        prefix = f"gpo/{backup_id}/"
        guid = None
        for source in (originals, files):
            for path, data in source.items():
                if not path.replace("\\", "/").startswith(prefix):
                    continue
                if _basename(path) in {"bkupinfo.xml", "backup.xml"}:
                    guid = _parse_gpo_guid(data)
                    if guid:
                        break
            if guid:
                break
        guid_for[backup_id] = guid or backup_id.lower()
    remapped: dict[str, bytes] = {}
    for path, data in files.items():
        lowered = path.replace("\\", "/")
        parts = lowered.split("/")
        if len(parts) >= 2 and parts[0].lower() == "gpo":
            guid = guid_for.get(parts[1], parts[1].lower())
            rest = [part for part in parts[2:] if part]
            if not rest:
                continue
            remapped["/".join(["gpo", guid, *rest])] = data
        else:
            remapped[path.replace("\\", "/")] = data
    return remapped


def normalize_config_file(device_type: str, path: str, data: bytes) -> bytes:
    lowered = _slash(path)
    if device_type == "mikrotik" and lowered.endswith("export.rsc"):
        return _normalize_mikrotik_export(data)
    if device_type == "opnsense" and lowered.endswith(("config.xml", ".xml")):
        return _normalize_opnsense_xml(data)
    if device_type == "ad_dc":
        if lowered.endswith(".xml"):
            return _normalize_ad_xml(data)
        if lowered.startswith("dns/") or lowered.endswith(".dns"):
            return _normalize_dns_zone(data)
        return _normalize_newlines(data) if b"\0" not in data[:1024] else data
    if device_type == "technitium":
        canonical = _canonicalize_json(data)
        if canonical is not None:
            return canonical
        if lowered.startswith("zones/") or lowered.endswith((".zone", ".dns")):
            return data if b"\0" in data[:1024] else _normalize_dns_zone(data)
        return _normalize_newlines(data) if b"\0" not in data[:1024] else data
    if device_type == "unbound":
        return _normalize_unbound_conf(data)
    if device_type in {"linux", "proxmox"}:
        canonical = _canonicalize_json(data)
        if canonical is not None:
            return canonical
        return _normalize_newlines(data) if b"\0" not in data[:1024] else data
    return data


def config_files(device_type: str, files: dict[str, bytes]) -> dict[str, bytes]:
    selected: dict[str, bytes] = {}
    if device_type == "technitium":
        # lab-automation-plan 0014: compare the JSON export (settings, lists, zone records), not the binary files.
        files = readable_technitium_files(files)
    for path, data in files.items():
        cleaned = _canonical_path(path)
        if cleaned is None:
            continue
        if is_secret_material(cleaned, data):
            continue
        if _is_config_path(device_type, cleaned):
            selected[cleaned] = normalize_config_file(device_type, cleaned, data)
    if device_type == "ad_dc":
        selected = _rekey_ad_gpo(selected, files)
    return selected


def _drift_files(device_type: str, selected: dict[str, bytes]) -> dict[str, bytes]:
    """Domain controller DNS zones change all the time, so they are not judged for drift.

    They are still collected and backed up, and restores still compare them (config_files).
    """
    if device_type != "ad_dc":
        return selected
    return {path: data for path, data in selected.items() if not _slash(path).startswith("dns/")}


def config_diff(
    device_type: str,
    current: dict[str, bytes],
    baseline: dict[str, bytes],
    dns_policy: DnsDriftPolicy | None = None,
) -> list[dict]:
    """Return added/removed/changed config paths after normalization and DNS churn rules."""
    now = _drift_files(device_type, config_files(device_type, current))
    then = _drift_files(device_type, config_files(device_type, baseline))
    diffs: list[dict] = []
    for path in sorted(set(now) | set(then)):
        if path not in now:
            diffs.append({"path": path, "change": "removed"})
        elif path not in then:
            diffs.append({"path": path, "change": "added"})
        elif now[path] != then[path]:
            if is_dns_zone_path(device_type, path):
                zone_result = evaluate_zone_drift(path, then[path], now[path], policy=dns_policy)
                if not zone_result.drift:
                    continue
                item = {"path": path, "change": "changed"}
                if zone_result.reason != "binary_or_unparsed":
                    item["reason"] = zone_result.reason
                    item["detail"] = zone_result.detail
                diffs.append(item)
            else:
                diffs.append({"path": path, "change": "changed"})
    return diffs


def _is_config_path(device_type: str, path: str) -> bool:
    lowered = _slash(path)
    if is_volatile_path(path):
        return False
    if device_type == "mikrotik":
        return lowered == "export.rsc" or lowered.endswith("/export.rsc")
    if device_type == "ad_dc":
        if _basename(path) in {"backup.xml", "bkupinfo.xml", "gpreport.xml"}:
            return False
        return lowered.startswith("gpo/") or lowered.startswith("dns/")
    if device_type == "technitium":
        if lowered.endswith("backup.zip"):
            return False
        if lowered.startswith("export/") and lowered.endswith(".json"):
            return True
        if lowered in {"allowed.config", "blocked.config"}:
            return True
        return lowered.startswith("zones/") or lowered.endswith("dns.config") or "/dns.config" in lowered
    if device_type == "unbound":
        if lowered.endswith((".pem", ".key")):
            return False
        return lowered.endswith(".conf") or "/conf.d/" in lowered or lowered.startswith("conf.d/") or "/local.d/" in lowered or lowered.startswith("local.d/")
    if device_type == "linux":
        if lowered in {"sshd.txt", "host.txt"}:
            return True
        return lowered.startswith("etc/") or lowered.startswith("systemd/") or lowered.startswith("docker/")
    if device_type == "proxmox":
        return lowered.startswith("etc/pve/") or lowered.startswith("etc/network/")
    if device_type == "opnsense":
        return lowered == "config.xml" or lowered.endswith("/config.xml")
    return False



def _lookup(files: dict[str, bytes], path: str) -> bytes | None:
    """Find a collected file regardless of separator, case, or a leading ./ (AD archives use backslashes)."""
    data = files.get(path)
    if data is not None:
        return data
    want = _slash(path).lstrip("./")
    for name, value in files.items():
        if _slash(name).lstrip("./") == want:
            return value
    return None


def _text(files: dict[str, bytes], path: str) -> str:
    data = _lookup(files, path)
    if data is None:
        return ""
    return _decode_text(data).lstrip("\ufeff")


def _joined_text(files: dict[str, bytes]) -> str:
    parts = []
    for path in sorted(files):
        if path.endswith((".zip", ".backup", ".pfx")):
            continue
        try:
            parts.append(files[path].decode("utf-8"))
        except UnicodeDecodeError:
            continue
    return "\n".join(parts)


def _export_sections(export_text: str) -> dict[str, list[str]]:
    """Join backslash continuations and group command lines under their /menu header."""
    joined: list[str] = []
    buf = ""
    for raw in export_text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1].lstrip() if buf else line[:-1]
            continue
        buf += line.lstrip() if buf else line
        joined.append(buf)
        buf = ""
    if buf:
        joined.append(buf)
    sections: dict[str, list[str]] = {}
    current = ""
    for line in joined:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("/"):
            current = stripped
            continue
        sections.setdefault(current, []).append(stripped)
    return sections


def _export_props(line: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for match in re.finditer(r'([\w.-]+)=("(?:[^"\\]|\\.)*"|\S*)', line):
        props[match.group(1)] = match.group(2).strip('"')
    return props


def _service_disabled(export_text: str, name: str) -> bool:
    """True when `/ip service set <name> ... disabled=yes`. RouterOS omits defaults, and services default to enabled."""
    for line in _export_sections(export_text).get("/ip service", []):
        tokens = line.split()
        if len(tokens) >= 2 and tokens[0] == "set" and tokens[1] == name:
            return _export_props(line).get("disabled") == "yes"
    return False


def _menu_props(export_text: str, menu: str) -> dict[str, str]:
    merged: dict[str, str] = {}
    for line in _export_sections(export_text).get(menu, []):
        if line.startswith("set "):
            merged.update(_export_props(line))
    return merged


def _agent_ro_group_ok(export_text: str) -> bool:
    for line in _export_sections(export_text).get("/user group", []):
        if not line.startswith("add ") and not line.startswith("set "):
            continue
        props = _export_props(line)
        if props.get("name") != "agent-ro":
            continue
        policy = [item.strip() for item in props.get("policy", "").split(",")]
        return "read" in policy and "write" not in policy and "policy" not in policy
    return False


def _service_scoped(export_text: str, name: str) -> bool:
    for line in _export_sections(export_text).get("/ip service", []):
        tokens = line.split()
        if len(tokens) >= 2 and tokens[0] == "set" and tokens[1] == name:
            return bool(_export_props(line).get("available-from"))
    return False


def mikrotik_findings(files: dict[str, bytes], facts: dict) -> list[Finding]:
    text = _text(files, "export.rsc")
    allowed = {str(item) for item in (facts.get("allowed_services") or [])}

    def service_ok(name: str) -> bool:
        # Disabled, or a documented integration (inventory allowed_services) restricted by available-from.
        return _service_disabled(text, name) or (name in allowed and _service_scoped(text, name))

    findings = [
        _result(
            "mikrotik.service_telnet",
            "high",
            "Telnet is disabled",
            _service_disabled(text, "telnet"),
            "Telnet must be disabled. HCMS expects `set telnet disabled=yes`.",
        ),
        _result(
            "mikrotik.service_ftp",
            "high",
            "FTP is disabled",
            _service_disabled(text, "ftp"),
            "FTP must be disabled.",
        ),
        _result(
            "mikrotik.service_www",
            "medium",
            "WebFig (www) is disabled",
            service_ok("www"),
            "The unencrypted web service should be disabled.",
        ),
        _result(
            "mikrotik.service_api",
            "medium",
            "API service is disabled",
            service_ok("api") and service_ok("api-ssl"),
            "The API and API-SSL services should be disabled unless a documented integration needs them "
            "(list it under allowed_services in the inventory and restrict it with available-from).",
        ),
        _result(
            "mikrotik.ssh_strong_crypto",
            "high",
            "SSH strong crypto is on",
            _menu_props(text, "/ip ssh").get("strong-crypto") == "yes",
            "Expected `/ip ssh set strong-crypto=yes`.",
        ),
        _result(
            "mikrotik.ssh_password_login",
            "high",
            "SSH password login is not always allowed",
            _menu_props(text, "/ip ssh").get("always-allow-password-login", "no") != "yes",
            "Agent accounts are key-only. always-allow-password-login must not be yes (RouterOS default is no).",
        ),
        _result(
            "mikrotik.ntp",
            "medium",
            "NTP client is enabled",
            _menu_props(text, "/system ntp client").get("enabled") == "yes",
            "The NTP client should be enabled.",
        ),
        _result(
            "mikrotik.agent_ro_group",
            "medium",
            "Read-only agent group exists",
            _agent_ro_group_ok(text),
            "The audit account should live in a read-only group such as agent-ro (read, no write or policy).",
        ),
        _result(
            "mikrotik.default_admin_disabled",
            "high",
            "Default admin user is disabled or absent",
            ("disable admin" in text) or ("set admin disabled=yes" in text) or not re.search(r"add name=admin\b", text),
            "The default admin account should be disabled.",
        ),
    ]
    channel = str(facts.get("channel") or "")
    allowed = facts.get("allow_channel") or ["stable", "long-term"]
    if channel:
        findings.append(
            _result(
                "mikrotik.version_channel",
                "low",
                "RouterOS channel is an approved train",
                channel in allowed,
                f"Installed channel is {channel}. Approved: {', '.join(allowed)}.",
            )
        )
    return findings


def _security_json(files: dict[str, bytes]) -> dict:
    raw = _text(files, "metadata/security.json")
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


_DCDIAG_RIGHTS_MARKERS = (
    "access is denied",
    "does not have permission",
    "error 0x5",
    "error 5,",
    "failed with error 5",
    "error_access_denied",
)


def _dcdiag_failures(text: str) -> tuple[list[str], list[str]]:
    """Split dcdiag failed tests into real failures and ones the backup account had no rights to run."""
    real: list[str] = []
    rights: list[str] = []
    silent: list[str] = []
    block: list[str] = []
    for line in text.splitlines():
        match = re.search(r"failed test\s+(\S+)", line, re.I)
        if match:
            body = " ".join(block).lower()
            if any(m in body for m in _DCDIAG_RIGHTS_MARKERS):
                rights.append(match.group(1))
            elif not body.strip():
                silent.append(match.group(1))
            else:
                real.append(match.group(1))
            block = []
            continue
        if re.search(r"(passed|failed) test", line, re.I):
            block = []
            continue
        block.append(line)
    # A failure with no message of its own, in a run where the account was refused, is inconclusive
    # (dcdiag prints the DsBind access-denied once and then fails dependent tests silently).
    if rights:
        rights.extend(silent)
    else:
        real.extend(silent)
    return real, rights


def ad_findings(files: dict[str, bytes], facts: dict) -> list[Finding]:
    security = _security_json(files)
    dcdiag = _text(files, "metadata/dcdiag.txt").lower()
    repadmin = _text(files, "metadata/repadmin.txt").lower()
    dcdiag_ok = security.get("dcdiag_ok")
    dcdiag_detail = "dcdiag /q should report no failures."
    if dcdiag:
        real, rights = _dcdiag_failures(dcdiag)
        dcdiag_ok = not real
        if real:
            dcdiag_detail = f"dcdiag /q failed: {', '.join(real)}."
        if rights:
            dcdiag_detail += f" Not run or inconclusive for lack of rights (hcms-backup is not a Domain Admin by design; replication is checked by repadmin): {', '.join(rights)}."
    elif dcdiag_ok is None:
        dcdiag_ok = False
    repl_ok = security.get("replication_ok")
    if repl_ok is None:
        repl_ok = bool(repadmin) and "fail" not in repadmin
    smb1 = security.get("smb1", "unknown")
    signing = security.get("ldap_signing", "unknown")
    if signing in ("", None):
        signing = "not configured (Windows default: signing not required)"
    ntp_ok = security.get("ntp_ok")
    if ntp_ok is None:
        ntp_ok = "ntp=ok" in _joined_text(files).lower()
    findings = [
        _result("ad.dcdiag", "high", "dcdiag is clean", bool(dcdiag_ok), dcdiag_detail),
        _result("ad.replication", "high", "Replication summary is healthy", bool(repl_ok), "repadmin /replsummary should not report failures."),
        _result("ad.smb1_disabled", "high", "SMBv1 is disabled", str(smb1).lower() in {"disabled", "false"}, f"SMBv1 state is {smb1}."),
        _result(
            "ad.ldap_signing",
            "high",
            "LDAP signing is required",
            str(signing).lower() in {"required", "2", "yes"},
            f"LDAP signing state is {signing}.",
        ),
        _result(
            "ad.ntp",
            "medium",
            "DC time source is healthy",
            bool(ntp_ok),
            str(security.get("ntp_detail") or "w32tm should report a working source."),
        ),
    ]
    if security.get("certificate_authority"):
        findings.append(
            Finding(
                "ad.cs_key_out_of_band",
                "info",
                "AD CS private key is out of band",
                "This domain controller hosts Active Directory Certificate Services. HCMS does not export the CA private key. Back it up with the CA console and store it away from this node.",
                True,
            )
        )
    return findings


def _technitium_recursion(files: dict[str, bytes]) -> str:
    text = _joined_text(files)
    match = re.search(r'"recursion"\s*:\s*"([^"]+)"', text)
    if match:
        return match.group(1)
    match = re.search(r"(?i)recursion\s*[:=]\s*([A-Za-z]+)", text)
    return match.group(1) if match else ""


def technitium_findings(files: dict[str, bytes], facts: dict) -> list[Finding]:
    policy = _technitium_recursion(files)
    closed = policy in {"Deny", "AllowOnlyForPrivateNetworks", "UseSpecifiedNetworkACL"}
    text = _joined_text(files)
    open_acl = "0.0.0.0/0" in text and policy == "UseSpecifiedNetworkACL"
    findings = [
        _result(
            "technitium.recursion_acl",
            "high",
            "Recursion is limited",
            bool(policy) and closed and not open_acl,
            f"Recursion policy is {policy or 'missing'}. Allow (open recursion) is a finding.",
        ),
        _result(
            "technitium.not_open",
            "high",
            "Resolver is not open to the world",
            "0.0.0.0/0" not in text and "::/0" not in text,
            "A recursion ACL of 0.0.0.0/0 or ::/0 is an open resolver.",
        ),
    ]
    return findings


def unbound_findings(files: dict[str, bytes], facts: dict) -> list[Finding]:
    text = _joined_text(files)
    has_acl = "access-control:" in text
    open_resolver = bool(re.search(r"access-control:\s+(0\.0\.0\.0/0|::/0)\s+allow", text))
    permissive = bool(re.search(r"val-permissive-mode:\s*yes", text))
    control_public = bool(re.search(r"control-interface:\s+(0\.0\.0\.0|::)", text))
    findings = [
        _result(
            "unbound.access_control",
            "high",
            "access-control is set",
            has_acl,
            "Unbound should name the networks allowed to query it.",
        ),
        _result(
            "unbound.not_open_resolver",
            "high",
            "Unbound is not an open resolver",
            has_acl and not open_resolver,
            "access-control must not allow 0.0.0.0/0 or ::/0.",
        ),
        _result(
            "unbound.hide_identity",
            "low",
            "hide-identity is yes",
            bool(re.search(r"hide-identity:\s*yes", text)),
            "hide-identity should be yes.",
        ),
        _result(
            "unbound.hide_version",
            "low",
            "hide-version is yes",
            bool(re.search(r"hide-version:\s*yes", text)),
            "hide-version should be yes.",
        ),
        _result(
            "unbound.dnssec_not_permissive",
            "medium",
            "DNSSEC permissive mode is off",
            not permissive,
            "val-permissive-mode must not be yes.",
        ),
        _result(
            "unbound.control_localhost_only",
            "medium",
            "unbound-control listens on localhost only",
            not control_public,
            "control-interface should be 127.0.0.1 or ::1.",
        ),
    ]
    return findings


def _sshd_effective(files: dict[str, bytes]) -> dict[str, str]:
    """First value wins, Include expands in place, Match blocks are ignored (global settings only)."""
    import fnmatch

    names = {_slash(name).lstrip("./"): name for name in files}
    values: dict[str, str] = {}
    seen: set[str] = set()

    def read(path: str) -> None:
        key = _slash(path).lstrip("/")
        if key in seen or key not in names:
            return
        seen.add(key)
        for raw in _decode_text(files[names[key]]).splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            word = parts[0].lower()
            arg = parts[1].strip() if len(parts) > 1 else ""
            if word == "match":
                return
            if word == "include":
                for pattern in arg.split():
                    pattern = pattern if pattern.startswith("/") else "/etc/ssh/" + pattern
                    pat = _slash(pattern).lstrip("/")
                    for candidate in sorted(n for n in names if fnmatch.fnmatch(n, pat)):
                        read(candidate)
                continue
            values.setdefault(word, arg.lower())

    read("etc/ssh/sshd_config")
    return values


def linux_findings(files: dict[str, bytes], facts: dict) -> list[Finding]:
    text = _joined_text(files).lower()
    pending_units = "failed_units=0" in text or "failed_units=" not in text
    sshd = _sshd_effective(files)
    have_sshd = bool(sshd) or _lookup(files, "etc/ssh/sshd_config") is not None
    root_login = sshd.get("permitrootlogin", "prohibit-password")
    password_auth = sshd.get("passwordauthentication", "yes")
    return [
        _result(
            "linux.ssh_root",
            "high",
            "SSH root login is not a password login",
            (root_login != "yes") if have_sshd else "permitrootlogin yes" not in text,
            f"sshd should not set PermitRootLogin yes (effective: {root_login}).",
        ),
        _result(
            "linux.ssh_password",
            "medium",
            "SSH password authentication is disabled",
            (password_auth == "no") if have_sshd else "passwordauthentication no" in text,
            f"Password authentication should be no. Key login stays available (effective: {password_auth}).",
        ),
        _result(
            "linux.unattended",
            "low",
            "unattended-upgrades is installed",
            "unattended-upgrades" in text,
            "The package should be installed so security updates are not only manual.",
        ),
        _result(
            "linux.time",
            "medium",
            "Clock is synchronised",
            "ntp=ok" in text or "ntp synchronized" in text,
            "timedatectl should report the clock synchronised."
            + ("" if "ntp=" in text else " The host status was not collected in this snapshot."),
        ),
        _result(
            "linux.failed_units",
            "high",
            "No failed systemd units",
            pending_units and "failed_units=0" in text or "failed_units=" not in text,
            "systemctl --failed should be empty.",
        ),
    ] + apt_findings(files)


def apt_findings(files: dict[str, bytes]) -> list[Finding]:
    """Reboot-required and held/kept-back package findings (docs/adr/0030). Absent on hosts with an older helper."""
    apt = parse_apt_status(files)
    if apt is None:
        return []
    out: list[Finding] = []
    if apt.get("reboot_required") is not None:
        pkgs = apt.get("reboot_pkgs") or []
        nr = apt.get("needrestart") or {}
        detail = "A reboot is pending" if apt["reboot_required"] else "No reboot is pending"
        if pkgs:
            detail += f" (requested by: {', '.join(pkgs[:10])}{' …' if len(pkgs) > 10 else ''})"
        if nr.get("kernel_pending"):
            detail += f"; running kernel {nr.get('kernel_running', '?')}, expected {nr.get('kernel_expected', '?')}"
        if nr.get("services"):
            detail += f"; services needing restart: {', '.join(nr['services'][:10])}"
        out.append(_result("linux.reboot_required", "medium", "No reboot pending", not apt["reboot_required"], detail + "."))
    kept = apt.get("kept_back") or []
    held = apt.get("held") or []
    detail = f"Kept back by apt upgrade: {', '.join(kept[:15])}{' …' if len(kept) > 15 else ''}." if kept else "Nothing is kept back by apt upgrade."
    if kept:
        detail += " An upgrade job with --with-new-pkgs installs the new dependencies these need."
    out.append(_result("linux.held_back", "low", "No packages kept back", not kept, detail))
    if held:
        out.append(Finding("linux.apt_holds", "info", "Packages on hold (apt-mark)",
                           f"Held on purpose: {', '.join(held[:15])}{' …' if len(held) > 15 else ''}.", True))
    return out


def proxmox_findings(files: dict[str, bytes], facts: dict) -> list[Finding]:
    del facts
    present = bool(_text(files, "etc/pve/storage.cfg").strip())
    return [
        _result(
            "proxmox.storage_cfg",
            "medium",
            "storage.cfg was read",
            present,
            "The read-only copy includes /etc/pve/storage.cfg.",
        )
    ]


def opnsense_findings(files: dict[str, bytes], facts: dict) -> list[Finding]:
    del facts
    body = files.get("config.xml") or b""
    return [
        _result(
            "opnsense.config",
            "medium",
            "config.xml was downloaded",
            b"<opnsense" in body.lower(),
            "The API backup is an XML document. Restore stays a runbook.",
        )
    ]


def cert_finding(device_type: str, current: dict[str, bytes], baseline: dict[str, bytes] | None) -> Finding | None:
    if device_type != "unbound" or not baseline:
        return None
    def pems(files: dict[str, bytes]) -> dict[str, bytes]:
        return {k: v for k, v in files.items() if k.endswith((".pem", ".key")) or is_secret_material(k, v)}
    if content_hash(pems(current) or {"empty": b""}) != content_hash(pems(baseline) or {"empty": b""}):
        return Finding(
            "common.certs_differ",
            "info",
            "Certificate material differs from the baseline",
            "DoT certificates are often renewed by a deploy hook. This is informational and is not config drift.",
            True,
        )
    return None


def evaluate(
    device_type: str,
    files: dict[str, bytes],
    facts: dict,
    baseline_files: dict[str, bytes] | None,
    dns_policy: DnsDriftPolicy | None = None,
) -> dict:
    findings: list[Finding] = []
    pending = facts.get("updates_pending")
    apt = parse_apt_status(files) if device_type == "linux" else None
    if pending is None and apt and apt.get("upgradable") is not None:
        pending = apt["upgradable"]
    if pending is None:
        findings.append(
            Finding(
                "common.updates_pending",
                "info",
                "Update count is unknown",
                "The driver did not report a pending update count.",
                True,
            )
        )
    else:
        count = int(pending)
        findings.append(
            _result(
                "common.updates_pending",
                "medium",
                "No pending package updates",
                count == 0,
                f"{count} update(s) pending." if count else "No pending updates reported.",
            )
        )
    drift = False
    diffs: list[dict] = []
    if baseline_files is None:
        findings.append(
            Finding(
                "common.baseline_missing",
                "info",
                "Baseline pending approval",
                "Approve a backup as the baseline before drift can be judged.",
                True,
            )
        )
    else:
        diffs = config_diff(device_type, files, baseline_files, dns_policy=dns_policy)
        drift = bool(diffs)
        if drift:
            parts = []
            for item in diffs:
                if item.get("detail"):
                    parts.append(f"{item['path']} ({item['change']}: {item['detail']})")
                else:
                    parts.append(f"{item['path']} ({item['change']})")
            listed = ", ".join(parts)
            detail = f"Config fingerprint differs from the approved baseline. Differing paths: {listed}."
        else:
            detail = "Config fingerprint matches the approved baseline."
        findings.append(
            _result(
                "common.config_drift",
                "medium",
                "Config differs from the approved baseline" if drift else "Config matches the approved baseline",
                not drift,
                detail,
            )
        )
    extra = cert_finding(device_type, files, baseline_files)
    if extra:
        findings.append(extra)
    specific = {
        "mikrotik": mikrotik_findings,
        "ad_dc": ad_findings,
        "technitium": technitium_findings,
        "unbound": unbound_findings,
        "linux": linux_findings,
        "proxmox": proxmox_findings,
        "opnsense": opnsense_findings,
    }[device_type](files, facts)
    findings.extend(specific)
    failed = [item for item in findings if not item.passed]
    if any(item.check_id == "common.baseline_missing" for item in findings):
        status = STATUS_BASELINE_PENDING
    elif drift:
        status = "drift"
    elif failed:
        status = "findings"
    else:
        status = "compliant"
    return {
        "status": status,
        "drift": drift,
        "updates_pending": None if pending is None else int(pending),
        "findings": [item.to_dict() for item in findings],
        "diff_paths": diffs if baseline_files is not None else [],
        "apt": apt,
    }
