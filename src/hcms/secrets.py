from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import yaml

from hcms.config import get_settings

_CACHE: dict[str, dict[str, Any]] | None = None


class SecretError(RuntimeError):
    pass


def clear_secret_cache() -> None:
    global _CACHE
    _CACHE = None


def _decrypt_age(path: Path, key_file: str) -> str:
    if not key_file:
        raise SecretError("HCMS_AGE_KEY_FILE is required to decrypt an age secrets file")
    try:
        proc = subprocess.run(
            ["age", "-d", "-i", key_file, str(path)],
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise SecretError("the age binary is not installed") from exc
    if proc.returncode != 0:
        raise SecretError("age failed to decrypt the secrets file")
    return proc.stdout


def _decrypt_vault(path: Path, password_file: str) -> str:
    if not password_file:
        raise SecretError("HCMS_VAULT_PASSWORD_FILE is required to decrypt an Ansible Vault secrets file")
    try:
        proc = subprocess.run(
            ["ansible-vault", "view", "--vault-password-file", password_file, str(path)],
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise SecretError("ansible-vault is not installed") from exc
    if proc.returncode != 0:
        raise SecretError("ansible-vault failed to decrypt the secrets file")
    return proc.stdout


def load_secrets_file() -> dict[str, Any]:
    global _CACHE
    if _CACHE is not None:
        return _CACHE
    settings = get_settings()
    if not settings.secrets_file:
        _CACHE = {}
        return _CACHE
    path = Path(settings.secrets_file)
    if not path.exists():
        raise SecretError(f"secrets file does not exist: {path.name}")
    raw = path.read_text(encoding="utf-8")
    if path.suffix == ".age" or raw.startswith("age-encryption.org"):
        raw = _decrypt_age(path, settings.age_key_file)
    elif raw.startswith("$ANSIBLE_VAULT;"):
        raw = _decrypt_vault(path, settings.vault_password_file)
    parsed = yaml.safe_load(raw) or {}
    if not isinstance(parsed, dict):
        raise SecretError("secrets file must be a mapping")
    body = parsed.get("secrets", parsed)
    if not isinstance(body, dict):
        raise SecretError("secrets file must contain a mapping")
    _CACHE = body
    return _CACHE


def _coerce(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.startswith("{"):
            parsed = json.loads(text)
            if not isinstance(parsed, dict):
                raise SecretError("secret JSON must be an object")
            return parsed
        if ":" in text and "PRIVATE KEY" not in text:
            username, password = text.split(":", 1)
            return {"username": username, "password": password}
        return {"token": text}
    raise SecretError("secret value has an unsupported shape")


def _expand_files(secret: dict[str, Any]) -> dict[str, Any]:
    expanded = dict(secret)
    for source, target in (
        ("password_file", "password"),
        ("token_file", "token"),
        ("api_key_file", "api_key"),
        ("api_secret_file", "api_secret"),
    ):
        path = expanded.get(source)
        if not path:
            continue
        file_path = Path(str(path))
        if not file_path.is_file():
            raise SecretError(f"{source} does not exist")
        expanded[target] = file_path.read_text(encoding="utf-8").strip()
    return expanded


def resolve_secret(secret_ref: str, *, simulate: bool) -> dict[str, Any]:
    if secret_ref == "sim:local":
        if not simulate:
            raise SecretError("sim:local is only valid for a simulated device")
        return {"username": "sim"}
    if secret_ref.startswith("env:"):
        name = secret_ref[4:]
        raw = os.environ.get(name)
        if raw is None or raw == "":
            raise SecretError(f"environment variable {name} is not set")
        return _expand_files(_coerce(raw))
    if secret_ref.startswith("file:"):
        key = secret_ref[5:]
        body = load_secrets_file()
        if key not in body:
            raise SecretError(f"secrets file has no entry named {key}")
        return _expand_files(_coerce(body[key]))
    raise SecretError("secret_ref must start with env:, file:, or sim:")
