from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from hcms.drivers.base import DeviceCtx
from hcms.drivers.fixtures import default_facts, default_files


@dataclass
class SimNode:
    device_type: str
    files: dict[str, bytes]
    facts: dict[str, Any] = field(default_factory=dict)
    last_method: str = ""
    rebooted: bool = False


class SimLab:
    def __init__(self) -> None:
        self.nodes: dict[str, SimNode] = {}

    def reset(self) -> None:
        self.nodes.clear()

    def ensure(self, device: DeviceCtx) -> SimNode:
        node = self.nodes.get(device.name)
        if node is None:
            node = SimNode(
                device_type=device.device_type,
                files=default_files(device.device_type, device.name),
                facts=default_facts(device.device_type, device.name),
            )
            self.nodes[device.name] = node
        return node


_LAB = SimLab()


def get_lab() -> SimLab:
    return _LAB
