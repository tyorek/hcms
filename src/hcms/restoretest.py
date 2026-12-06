"""Throwaway restore check for Unbound and Technitium.

The files are copied into a temporary directory, a probe name is read back, and
the directory is removed. Nothing is pushed to the live resolver.
"""

from __future__ import annotations

import re
import shutil
import tempfile
from pathlib import Path

PROBE_UNBOUND = re.compile(r'local-data:\s*"([A-Za-z0-9._-]+)\s+IN\s+A\s+([0-9.]+)"')
PROBE_ZONE = re.compile(r"^probe\s+IN\s+A\s+([0-9.]+)\s*$", re.M)


def _throwaway(files: dict[str, bytes]) -> Path:
    directory = Path(tempfile.mkdtemp(prefix="hcms-restore-test-"))
    for name, data in files.items():
        if name.startswith("/") or ".." in name.split("/"):
            continue
        target = directory / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    return directory


def probe(device_type: str, files: dict[str, bytes]) -> dict:
    directory = _throwaway(files)
    try:
        if device_type == "unbound":
            text = (directory / "unbound.conf").read_text(encoding="utf-8", errors="replace") if (directory / "unbound.conf").is_file() else ""
            match = PROBE_UNBOUND.search(text)
            if not match:
                return {"ok": False, "answer": "", "detail": "throwaway Unbound config has no probe local-data"}
            return {"ok": True, "qname": match.group(1), "answer": match.group(2), "detail": f"{match.group(1)} answered {match.group(2)}"}
        if device_type == "technitium":
            zones = list(directory.glob("zones/*.zone"))
            text = "\n".join(path.read_text(encoding="utf-8", errors="replace") for path in zones)
            match = PROBE_ZONE.search(text)
            if not match:
                return {"ok": False, "answer": "", "detail": "throwaway Technitium zone has no probe record"}
            return {"ok": True, "qname": "probe.lab.example.invalid", "answer": match.group(1), "detail": f"probe.lab.example.invalid answered {match.group(1)}"}
        return {"ok": False, "answer": "", "detail": "restore tests cover Unbound and Technitium only"}
    finally:
        shutil.rmtree(directory, ignore_errors=True)
