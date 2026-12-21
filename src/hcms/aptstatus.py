"""Debian/Ubuntu update posture parsed from the Linux helper's metadata files (docs/adr/0030)."""

from __future__ import annotations

import re

_KEPT_BACK = re.compile(r"^The following packages have been kept back:\s*$")
_SUMMARY = re.compile(r"^(\d+) upgraded, (\d+) newly installed, (\d+) to remove and (\d+) not upgraded")


def _text(files: dict[str, bytes], name: str) -> str | None:
    blob = files.get(name)
    return None if blob is None else blob.decode("utf-8", "replace")


def parse_apt_status(files: dict[str, bytes]) -> dict | None:
    """Held/kept-back packages and reboot status from the helper's metadata files (docs/adr/0030)."""
    hold = _text(files, "metadata/apt-showhold.txt")
    sim = _text(files, "metadata/apt-upgrade-sim.txt")
    reboot = _text(files, "metadata/reboot-required.txt")
    needrestart = _text(files, "metadata/needrestart.txt")
    if hold is None and sim is None and reboot is None and needrestart is None:
        return None
    out: dict = {
        "held": sorted({line.strip() for line in (hold or "").splitlines() if line.strip()}),
        "kept_back": [],
        "upgradable": None,
        "reboot_required": None,
        "reboot_pkgs": [],
        "needrestart": None,
    }
    if sim is not None:
        lines = sim.splitlines()
        kept: list[str] = []
        for index, line in enumerate(lines):
            if _KEPT_BACK.match(line):
                for follow in lines[index + 1:]:
                    if not follow.startswith(" "):
                        break
                    kept.extend(follow.split())
            match = _SUMMARY.match(line.strip())
            if match:
                out["upgradable"] = int(match.group(1)) + int(match.group(2))
                out["not_upgraded"] = int(match.group(4))
        out["kept_back"] = sorted(set(kept))
    if reboot is not None:
        out["reboot_required"] = reboot.strip().lower() == "yes"
        pkgs = _text(files, "metadata/reboot-required.pkgs") or ""
        out["reboot_pkgs"] = sorted({line.strip() for line in pkgs.splitlines() if line.strip()})
    if needrestart is not None:
        info: dict = {"services": []}
        for line in needrestart.splitlines():
            key, _, value = line.partition(":")
            value = value.strip()
            if key == "NEEDRESTART-KSTA" and value.isdigit():
                # 0 unknown, 1 current, 2 ABI-compatible upgrade pending, 3 version upgrade pending
                info["kernel_status"] = int(value)
            elif key == "NEEDRESTART-KCUR":
                info["kernel_running"] = value
            elif key == "NEEDRESTART-KEXP":
                info["kernel_expected"] = value
            elif key == "NEEDRESTART-SVC" and value:
                info["services"].append(value)
        info["kernel_pending"] = info.get("kernel_status", 0) >= 2
        out["needrestart"] = info
        if info["kernel_pending"]:
            out["reboot_required"] = True
    return out
