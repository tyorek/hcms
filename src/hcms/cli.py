from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path

from hcms import __version__
from hcms.config import get_settings
from hcms.store import verify_tree


def main() -> None:
    parser = argparse.ArgumentParser(prog="hcms")
    parser.add_argument("command", choices=["version", "verify-store"])
    args = parser.parse_args()
    if args.command == "version":
        print(__version__)
        return
    asyncio.run(_verify())


async def _verify() -> None:
    settings = get_settings()
    root = Path(settings.data_dir) / "store"
    manifests = list(root.glob("tree/*/*/*/*/*/manifest.json")) if root.exists() else []
    problems = []
    for path in manifests:
        manifest = json.loads(path.read_text(encoding="utf-8"))
        problems.extend(f"{path.parent.name}: {item}" for item in verify_tree(root, manifest))
    if problems:
        for item in problems:
            print(item)
        raise SystemExit(1)
    print(f"checked {len(manifests)} manifest(s)")
