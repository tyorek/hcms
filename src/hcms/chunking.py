from __future__ import annotations

import base64

from hcms.drivers.base import DriverError

PREFIX = "HCMSCHUNK "
END = "HCMSEND"


def encode_chunks(data: bytes, size: int = 30000) -> str:
    if size < 1024:
        raise ValueError("chunk size is too small")
    lines = []
    for offset in range(0, len(data), size):
        lines.append(PREFIX + base64.b64encode(data[offset : offset + size]).decode("ascii"))
    lines.append(END)
    return "\n".join(lines) + "\n"


def decode_chunks(text: str) -> bytes:
    raw = text.decode("utf-8", "replace") if isinstance(text, bytes) else text
    out = bytearray()
    saw_end = False
    for line in raw.splitlines():
        if line.startswith(PREFIX):
            out.extend(base64.b64decode(line[len(PREFIX) :].strip()))
        elif line.strip() == END:
            saw_end = True
    if not saw_end:
        raise DriverError("remote payload was truncated")
    return bytes(out)
