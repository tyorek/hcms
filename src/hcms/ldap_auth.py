from __future__ import annotations

import re

from hcms.config import Settings, get_settings

_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CN_RE = re.compile(r"CN=([^,]+)", re.IGNORECASE)


class LdapError(RuntimeError):
    pass


def group_matches(spec: str, member_of: list[str]) -> bool:
    if not spec:
        return False
    wanted = spec.lower()
    for dn in member_of:
        if dn.lower() == wanted:
            return True
        match = _CN_RE.search(dn)
        if match and match.group(1).lower() == wanted:
            return True
    return False


def role_from_groups(member_of: list[str], settings: Settings) -> str | None:
    if group_matches(settings.ldap_group_admin, member_of):
        return "admin"
    if group_matches(settings.ldap_group_operator, member_of):
        return "operator"
    if group_matches(settings.ldap_group_viewer, member_of):
        return "viewer"
    return None


def authenticate(username: str, password: str) -> str | None:
    """Bind to AD and map memberOf to a role. Returns None when the bind or the group check fails."""
    settings = get_settings()
    if not settings.ldap_uri:
        return None
    if not _USER_RE.match(username):
        return None
    if not password:
        return None
    try:
        import ldap3
        from ldap3.utils.conv import escape_filter_chars
    except ImportError as exc:
        raise LdapError("ldap3 is not installed") from exc

    user = settings.ldap_user_dn_template.format(username=username)
    server = ldap3.Server(settings.ldap_uri, use_ssl=settings.ldap_use_ssl, get_info=ldap3.NONE, connect_timeout=8)
    conn = ldap3.Connection(server, user=user, password=password, auto_bind=False, receive_timeout=8)
    if settings.ldap_start_tls and not settings.ldap_use_ssl:
        if not conn.start_tls():
            return None
    if not conn.bind():
        return None
    member_of: list[str] = []
    if settings.ldap_user_base:
        safe = escape_filter_chars(username)
        conn.search(settings.ldap_user_base, f"(sAMAccountName={safe})", attributes=["memberOf"])
        for entry in conn.entries:
            raw = entry.memberOf.values if hasattr(entry, "memberOf") else []
            member_of.extend(str(item) for item in raw)
    conn.unbind()
    return role_from_groups(member_of, settings)
