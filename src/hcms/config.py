from __future__ import annotations

import os
import secrets
from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration. Every field is read from HCMS_* environment variables."""

    model_config = SettingsConfigDict(env_prefix="HCMS_", extra="ignore")

    data_dir: str = "./data"
    secret_key: str = ""
    admin_user: str = "admin"
    admin_password: str = ""
    admin_password_reset: bool = False
    token_ttl_minutes: int = 720
    cookie_secure: bool = False
    mode: str = "simulate"
    seed_simulators: bool = True
    scheduler: bool = True
    secrets_file: str = ""
    age_key_file: str = ""
    vault_password_file: str = ""
    kuma_push_url: str = ""
    known_hosts_file: str = ""
    allow_insecure_ssh: bool = False
    ldap_uri: str = ""
    ldap_user_dn_template: str = "{username}"
    ldap_bind_dn: str = ""
    ldap_bind_password: str = ""
    ldap_user_base: str = ""
    ldap_use_ssl: bool = True
    ldap_start_tls: bool = False
    ldap_group_admin: str = ""
    ldap_group_operator: str = ""
    ldap_group_viewer: str = ""
    ldap_ca_file: str = ""
    confirm_ttl_minutes: int = 15
    static_dir: str = ""
    inventory_file: str = ""
    demo_banner: bool = False
    # Trusted-header SSO from the reverse proxy (docs/adr/0021). Off unless sso_users and a proxy secret are set.
    sso_users: str = ""                      # "authelia_user:role,..." e.g. "labadmin:admin"
    sso_user_header: str = "Remote-User"
    sso_secret_header: str = "X-HCMS-SSO-Secret"
    sso_proxy_secret: str = ""
    sso_proxy_secret_file: str = ""
    # Certificate paths never reported as expiring (comma-separated fnmatch patterns on the backed-up path),
    # e.g. a package's unused placeholder cert (docs/adr/0022).
    expiry_ignore: str = ""
    offnode_target: str = ""
    offnode_password_file: str = ""
    offnode_cron: str = "20 3 * * *"
    offnode_keep_daily: int = 14
    offnode_keep_weekly: int = 8
    offnode_keep_monthly: int = 12
    restore_test_cron: str = "0 4 1 1,4,7,10 *"
    backup_stale_hours: int = 48
    kuma_push_stale: str = ""
    kuma_push_drift: str = ""
    kuma_push_restore_test: str = ""
    kuma_push_offnode: str = ""
    kuma_push_expiry: str = ""
    # The /isaac button (docs/adr/0033): the agent box (CT 107), the account there whose authorized_keys line forces
    # bin/isaac-button, its private key (readable by the hcms user only) and a known_hosts file that pins the box's host key.
    isaac_ssh_host: str = ""
    isaac_ssh_user: str = "agent"
    isaac_ssh_key: str = ""
    isaac_known_hosts: str = ""
    # DNS zone drift churn threshold and protected-record rules (lab-automation-plan 0016).
    dns_drift_config: str = ""
    dns_churn_max_records: int | None = None
    dns_churn_max_ratio: float | None = None
    dns_protected_types: str = ""
    dns_protected_owners: str = ""
    dns_extra_protected_owners: str = ""
    # HCMS auto-triage hook (lab-automation-plan 0040): failed jobs -> /ana, flagged diffs and drift -> read-only /isaac;
    # proposed fixes wait in Supervisor Approvals. Cooldown is per device and route; the same event is never re-sent within it.
    auto_triage_enabled: bool = True
    auto_triage_cooldown_minutes: int = 360

    def __repr__(self) -> str:
        return f"Settings(mode={self.mode!r}, data_dir={self.data_dir!r})"

    @property
    def db_path(self) -> Path:
        return Path(self.data_dir) / "hcms.db"

    @property
    def database_url(self) -> str:
        return f"sqlite+aiosqlite:///{self.db_path}"


@lru_cache
def get_settings() -> Settings:
    return Settings()


def load_secret_key(settings: Settings) -> str:
    if settings.secret_key:
        return settings.secret_key
    path = Path(settings.data_dir) / "jwt.key"
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_urlsafe(48)
    path.write_text(key, encoding="utf-8")
    os.chmod(path, 0o600)
    return key
