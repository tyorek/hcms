from __future__ import annotations

import re

_PATTERNS = [
    re.compile(r"(?i)(password|passwd|token|secret|api[_-]?key|authorization)(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)"),
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"(?i)((?:token|pass)=)[^&\s]+"),
    re.compile(r"hcmsa_[A-Za-z0-9]{32}_[A-Za-z0-9_\-]+"),
]


def redact(text: str) -> str:
    out = text
    out = _PATTERNS[2].sub("[redacted private key]", out)
    out = _PATTERNS[1].sub(r"\1[redacted]", out)
    out = _PATTERNS[0].sub(r"\1\2[redacted]", out)
    out = _PATTERNS[3].sub(r"\1[redacted]", out)
    out = _PATTERNS[4].sub("hcmsa_[redacted]", out)
    return out


def redact_obj(value):
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            if str(key).lower() in {
                "password",
                "passwd",
                "token",
                "secret",
                "private_key",
                "bind_password",
                "api_token",
            }:
                cleaned[key] = "[redacted]"
            else:
                cleaned[key] = redact_obj(item)
        return cleaned
    if isinstance(value, list):
        return [redact_obj(item) for item in value]
    if isinstance(value, str):
        return redact(value)
    return value
