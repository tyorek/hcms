from __future__ import annotations

import difflib

from hcms.store import is_binary, is_secret_material

MAX_DIFF = 200_000


def diff_maps(current: dict[str, bytes], proposed: dict[str, bytes]) -> list[dict]:
    """Diff live files (current) against the files a restore would write (proposed)."""
    diffs: list[dict] = []
    for path in sorted(set(current) | set(proposed)):
        before = current.get(path)
        after = proposed.get(path)
        if before == after:
            continue
        before_b = before or b""
        after_b = after or b""
        if (before is not None and is_secret_material(path, before_b)) or (
            after is not None and is_secret_material(path, after_b)
        ):
            diffs.append(
                {
                    "path": path,
                    "binary": True,
                    "secret": True,
                    "diff": "secret material differs; contents are not shown",
                }
            )
            continue
        if is_binary(before_b) or is_binary(after_b) or path.endswith((".backup", ".zip", ".pfx")):
            state = "added" if before is None else "removed" if after is None else "changed"
            diffs.append(
                {
                    "path": path,
                    "binary": True,
                    "secret": False,
                    "diff": f"binary file {state} ({len(before_b)} -> {len(after_b)} bytes)",
                }
            )
            continue
        text = "".join(
            difflib.unified_diff(
                before_b.decode("utf-8", "replace").splitlines(keepends=True),
                after_b.decode("utf-8", "replace").splitlines(keepends=True),
                fromfile=f"live/{path}",
                tofile=f"backup/{path}",
            )
        )
        if len(text) > MAX_DIFF:
            text = text[:MAX_DIFF] + "\n... diff truncated ...\n"
        if not text:
            text = f"{path} changed\n"
        diffs.append({"path": path, "binary": False, "secret": False, "diff": text})
    return diffs
