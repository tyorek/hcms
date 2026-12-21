from __future__ import annotations

import time
import uuid
from collections import defaultdict

import bcrypt
import jwt

from hcms.util import utcnow

ROLES = ("viewer", "operator", "admin")
# "agent" is the role of an agent API token (docs/adr/0029). It ranks below viewer, so every
# require("viewer"|"operator"|"admin") endpoint refuses it; only endpoints that name an agent scope accept it.
# It is not in ROLES, so no user account can be given it.
ROLE_RANK = {"agent": 0, "viewer": 1, "operator": 2, "admin": 3}
AGENT_TOKEN_PREFIX = "hcmsa_"
AGENT_SCOPES = ("baseline:triage", "baseline:approve", "baseline:override")
DEFAULT_AGENT_SCOPES = ("baseline:triage", "baseline:approve")
MIN_PASSWORD = 10

_failures: dict[str, list[float]] = defaultdict(list)
_LOCK_WINDOW = 600
_LOCK_AFTER = 5


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    if not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except ValueError:
        return False


def new_id() -> str:
    return uuid.uuid4().hex


def issue_token(*, user_id: str, username: str, role: str, token_version: int, secret: str, ttl_minutes: int) -> str:
    now = utcnow()
    payload = {
        "sub": username,
        "uid": user_id,
        "role": role,
        "tv": token_version,
        "iat": int(now.timestamp()),
        "exp": int(now.timestamp()) + ttl_minutes * 60,
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_token(token: str, secret: str) -> dict:
    return jwt.decode(token, secret, algorithms=["HS256"])


def check_password_policy(password: str) -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"password must be at least {MIN_PASSWORD} characters"
    if password.lower() in {"password", "changeme", "admin", "correcthorse"}:
        return "password is too obvious"
    return None


def rate_limit_hit(key: str) -> bool:
    now = time.time()
    recent = [t for t in _failures[key] if now - t < _LOCK_WINDOW]
    _failures[key] = recent
    return len(recent) >= _LOCK_AFTER


def rate_limit_fail(key: str) -> None:
    _failures[key].append(time.time())


def rate_limit_clear(key: str) -> None:
    _failures.pop(key, None)


def reset_rate_limits() -> None:
    _failures.clear()


def new_agent_token(token_id: str) -> str:
    import secrets

    return f"{AGENT_TOKEN_PREFIX}{token_id}_{secrets.token_urlsafe(32)}"


def agent_token_hash(token: str) -> str:
    import hashlib

    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def parse_agent_token(token: str) -> str | None:
    """Return the token id from 'hcmsa_<id>_<secret>', or None if it is not an agent token."""
    if not token.startswith(AGENT_TOKEN_PREFIX):
        return None
    rest = token[len(AGENT_TOKEN_PREFIX):]
    token_id, sep, secret = rest.partition("_")
    if not sep or len(token_id) != 32 or not token_id.isalnum() or len(secret) < 32:
        return None
    return token_id


def normalize_scopes(scopes) -> list[str]:
    items = [str(item).strip() for item in (scopes or DEFAULT_AGENT_SCOPES) if str(item).strip()]
    unknown = [item for item in items if item not in AGENT_SCOPES]
    if unknown:
        raise ValueError(f"unknown scope(s): {', '.join(unknown)}")
    return sorted(set(items), key=AGENT_SCOPES.index)
