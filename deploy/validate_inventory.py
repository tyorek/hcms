#!/usr/bin/env python3
"""Validate an HCMS inventory YAML with parse_inventory before it can replace the live file."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path


def validate(text: str) -> list[dict]:
    from hcms.inventory import parse_inventory

    devices = parse_inventory(text)
    if not devices:
        raise SystemExit("parse_inventory returned no devices")
    names = [item["name"] for item in devices]
    if len(names) != len(set(names)):
        raise SystemExit("duplicate device names")
    return devices


def main() -> None:
    parser = argparse.ArgumentParser(description="Validate HCMS inventory YAML before install or restart.")
    parser.add_argument("path", type=Path, help="inventory file to validate")
    args = parser.parse_args()
    path: Path = args.path
    if not path.is_file():
        raise SystemExit(f"missing inventory file: {path}")
    devices = validate(path.read_text(encoding="utf-8"))
    print(f"inventory_ok {path} devices={len(devices)} names={','.join(item['name'] for item in devices)}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 — CLI guard must surface InventoryError
        if exc.__class__.__name__ == "SystemExit":
            raise
        print(f"inventory_invalid: {exc}", file=sys.stderr)
        sys.exit(2)
