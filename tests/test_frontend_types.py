from __future__ import annotations

import re
from pathlib import Path

from hcms.inventory import DEVICE_TYPES, SCOPES


def _extract_array(source: str, name: str) -> list[str]:
    match = re.search(rf"export const {name} = \[([^\]]+)\]", source)
    assert match, f"{name} not found"
    return [item.strip().strip("\"'") for item in match.group(1).split(",") if item.strip()]


def test_frontend_type_order_includes_every_device_type():
    text = Path("frontend/src/api.ts").read_text(encoding="utf-8")
    order = _extract_array(text, "TYPE_ORDER")
    assert "linux" in order
    assert set(order) == set(DEVICE_TYPES)
    for device_type in DEVICE_TYPES:
        assert f"{device_type}:" in text
    for device_type, scopes in SCOPES.items():
        for scope in scopes:
            assert f'id: "{scope}"' in text or f"id: '{scope}'" in text
