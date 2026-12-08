from __future__ import annotations

import asyncio
import hmac
from pathlib import Path
from typing import Any

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from hcms.config import get_settings
from hcms.db import get_session, session_scope
from hcms.diffutil import diff_maps
from hcms.expiry import nearest
from hcms.inventory import DEVICE_TYPES, InventoryError, SCOPES, is_backup_capable, normalize_device, parse_inventory
from hcms.posture import build_posture
from hcms.ldap_auth import authenticate as ldap_authenticate
from hcms.compliance import public_compliance_status
from hcms.models import AuditEvent, Backup, ComplianceResult, Device, Job, JobLog, User
from hcms.orchestrator import JobError, aware, device_ctx, phrase_for, validate_plan_fresh
from hcms.queue import queue_job
from hcms.scheduler import configure_device
from hcms.security import (
    ROLE_RANK,
    ROLES,
    check_password_policy,
    decode_token,
    hash_password,
    issue_token,
    new_id,
    rate_limit_clear,
    rate_limit_fail,
    rate_limit_hit,
    verify_password,
)
from hcms.seed import upsert_devices
from hcms.store import load_files
from hcms.util import dumps, iso, loads, utcnow

router = APIRouter()
TERMINAL = {"succeeded", "failed", "cancelled"}


class LoginIn(BaseModel):
    username: str
    password: str


class UserIn(BaseModel):
    username: str = Field(min_length=2, max_length=128)
    password: str
    role: str


class UserPatch(BaseModel):
    role: str | None = None
    disabled: bool | None = None


class PasswordIn(BaseModel):
    password: str


class DeviceIn(BaseModel):
    name: str
    device_type: str
    address: str
    port: int | None = None
    secret_ref: str
    schedule_cron: str | None = None
    schedule_enabled: bool = False
    metadata: dict[str, Any] = {}
    todo: list[str] | None = None


class DevicePatch(BaseModel):
    name: str | None = None
    address: str | None = None
    port: int | None = None
    secret_ref: str | None = None
    schedule_cron: str | None = None
    schedule_enabled: bool | None = None
    enabled: bool | None = None
    metadata: dict[str, Any] | None = None


class BackupIn(BaseModel):
    sensitive: bool = False
    dry_run: bool = False
    maintenance_id: str = ""
    maintenance_role: str = ""
    auto_baseline: bool = False


class RestoreIn(BaseModel):
    backup_id: str
    scope: str | None = None
    options: dict[str, Any] = {}


class ConfirmIn(BaseModel):
    plan_job_id: str
    confirm_text: str
    acknowledge_reboot: bool = False


class DiffIn(BaseModel):
    left_id: str
    right_id: str


class InventoryIn(BaseModel):
    yaml: str


class IdsIn(BaseModel):
    device_ids: list[str] = []


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def _sso_secret(settings) -> str:
    if settings.sso_proxy_secret:
        return settings.sso_proxy_secret
    if settings.sso_proxy_secret_file:
        try:
            return Path(settings.sso_proxy_secret_file).read_text().strip()
        except OSError:
            return ""
    return ""


def _sso_users(settings) -> dict[str, str]:
    out = {}
    for item in (settings.sso_users or "").split(","):
        name, _, role = item.strip().partition(":")
        if name and role in ROLES:
            out[name] = role
    return out


async def sso_user(request: Request, session: AsyncSession) -> User | None:
    """Trusted-header SSO (docs/adr/0021): the reverse proxy (NPM with Authelia) sends the signed-in user in
    sso_user_header and a shared secret in sso_secret_header. Only names listed in sso_users are accepted; their
    HCMS account (auth_source "sso", no password) is created on first use with the listed role."""
    settings = get_settings()
    users, secret = _sso_users(settings), _sso_secret(settings)
    if not users or len(secret) < 32:
        return None
    given = request.headers.get(settings.sso_secret_header, "")
    name = request.headers.get(settings.sso_user_header, "").strip()
    if not given or not hmac.compare_digest(given.encode(), secret.encode()) or name not in users:
        return None
    user = await session.scalar(select(User).where(User.username == name))
    if user is None:
        user = User(id=new_id(), username=name, password_hash="", role=users[name], auth_source="sso")
        session.add(user)
        await session.flush()
        session.add(AuditEvent(actor=name, action="user.created", target_type="user", target_id=user.id,
                               detail_json=dumps({"role": user.role, "auth_source": "sso"}), source_ip=client_ip(request)))
    if user.disabled or user.auth_source != "sso":
        return None
    request.state.sso_new = True
    return user


async def current_user(request: Request, session: AsyncSession = Depends(get_session)) -> User:
    token = None
    header = request.headers.get("authorization", "")
    if header.lower().startswith("bearer "):
        token = header.split(" ", 1)[1].strip()
    if not token:
        token = request.cookies.get("hcms_session")
    if not token:
        user = await sso_user(request, session)
        if user is not None:
            return user
        raise HTTPException(status_code=401, detail="authentication required")
    try:
        payload = decode_token(token, request.app.state.secret_key)
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="session expired") from exc
    user = await session.get(User, payload.get("uid"))
    if user is None or user.disabled or user.token_version != payload.get("tv"):
        raise HTTPException(status_code=401, detail="session is no longer valid")
    return user


def require(role: str):
    async def dependency(user: User = Depends(current_user)) -> User:
        if ROLE_RANK[user.role] < ROLE_RANK[role]:
            raise HTTPException(status_code=403, detail=f"requires {role}")
        return user

    return dependency


def _user_out(user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "role": user.role,
        "auth_source": user.auth_source,
        "disabled": user.disabled,
        "created_at": iso(aware(user.created_at)),
    }


def enrollment_todo(meta: dict, last_backup_at: str | None) -> list[str]:
    """Enrollment todos stay visible only until a version has been stored."""
    if last_backup_at:
        return []
    return [item for item in meta.get("todo") or [] if isinstance(item, str)]


def _device_out(row: Device, *, last_backup_at: str | None = None, compliance_status: str = "unknown", active_job_id: str | None = None) -> dict:
    meta = loads(row.meta_json, {})
    todo = enrollment_todo(meta, last_backup_at)
    health = meta.get("health") if isinstance(meta.get("health"), dict) else None
    expiry = nearest(list(meta.get("expiries") or []), utcnow())
    restore_test = meta.get("restore_test") if isinstance(meta.get("restore_test"), dict) else None
    return {
        "id": row.id,
        "name": row.name,
        "device_type": row.device_type,
        "address": row.address,
        "port": row.port,
        "secret_ref": row.secret_ref,
        "enabled": row.enabled,
        "schedule_cron": row.schedule_cron,
        "schedule_enabled": row.schedule_enabled,
        "baseline_backup_id": row.baseline_backup_id,
        "metadata": meta,
        "created_at": iso(aware(row.created_at)),
        "updated_at": iso(aware(row.updated_at)),
        "deleted_at": iso(aware(row.deleted_at)) if row.deleted_at else None,
        "last_backup_at": last_backup_at,
        "compliance_status": public_compliance_status(compliance_status),
        "active_job_id": active_job_id,
        "todo": todo,
        "setup_status": "needs_setup" if todo else "ready",
        "backup_capable": is_backup_capable(row.device_type),
        "health": health,
        "expiry": expiry,
        "restore_test": restore_test,
    }


def _backup_out(row: Backup) -> dict:
    manifest = loads(row.manifest_json, {})
    return {
        "id": row.id,
        "device_id": row.device_id,
        "version": row.version,
        "created_at": iso(aware(row.created_at)),
        "content_hash": row.content_hash,
        "size_bytes": row.size_bytes,
        "sensitive": row.sensitive,
        "reason": row.reason,
        "approved": row.approved,
        "job_id": row.job_id,
        "warnings": manifest.get("warnings") or [],
        "metadata": manifest.get("metadata") or {},
        "files": [
            {
                "path": item.get("path"),
                "size": item.get("size"),
                "sha256": item.get("sha256"),
                "binary": item.get("binary", False),
                "secret": item.get("secret", False),
            }
            for item in manifest.get("files", [])
        ],
    }


def _job_out(row: Job) -> dict:
    return {
        "id": row.id,
        "kind": row.kind,
        "device_id": row.device_id,
        "status": row.status,
        "progress": row.progress,
        "message": row.message,
        "dry_run": row.dry_run,
        "payload": loads(row.payload_json, {}),
        "result": loads(row.result_json, {}),
        "created_by": row.created_by,
        "created_at": iso(aware(row.created_at)),
        "started_at": iso(aware(row.started_at)) if row.started_at else None,
        "finished_at": iso(aware(row.finished_at)) if row.finished_at else None,
    }


async def _submit(request: Request, job_id: str) -> None:
    await request.app.state.runner.submit(job_id)


async def _active_device(session: AsyncSession, device_id: str) -> Device:
    row = await session.get(Device, device_id)
    if row is None or row.deleted_at is not None:
        raise HTTPException(status_code=404, detail="device not found")
    return row


@router.get("/health")
async def health() -> dict:
    settings = get_settings()
    return {"status": "ok", "version": "0.1.0", "mode": settings.mode, "demo": settings.mode == "simulate" or settings.demo_banner}


@router.post("/auth/login")
async def login(body: LoginIn, request: Request, response: Response, session: AsyncSession = Depends(get_session)) -> dict:
    settings = get_settings()
    key = f"{client_ip(request)}:{body.username}"
    if rate_limit_hit(key):
        raise HTTPException(status_code=429, detail="too many attempts; wait and try again")
    user = await session.scalar(select(User).where(User.username == body.username))
    if user is not None and user.auth_source == "local":
        if user.disabled or not verify_password(body.password, user.password_hash):
            rate_limit_fail(key)
            raise HTTPException(status_code=401, detail="invalid username or password")
    elif user is not None and (user.disabled or user.auth_source == "sso"):
        rate_limit_fail(key)
        raise HTTPException(status_code=401, detail="invalid username or password")
    else:
        role = await asyncio.to_thread(ldap_authenticate, body.username, body.password)
        if role is None:
            rate_limit_fail(key)
            raise HTTPException(status_code=401, detail="invalid username or password")
        if user is None:
            user = User(id=new_id(), username=body.username, password_hash="", role=role, auth_source="ldap")
            session.add(user)
        else:
            user.role = role
            user.auth_source = "ldap"
    rate_limit_clear(key)
    token = issue_token(
        user_id=user.id,
        username=user.username,
        role=user.role,
        token_version=user.token_version,
        secret=request.app.state.secret_key,
        ttl_minutes=settings.token_ttl_minutes,
    )
    response.set_cookie(
        "hcms_session",
        token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.token_ttl_minutes * 60,
        path="/",
    )
    session.add(
        AuditEvent(
            actor=user.username,
            action="auth.login",
            target_type="user",
            target_id=user.id,
            detail_json=dumps({"auth_source": user.auth_source}),
            source_ip=client_ip(request),
        )
    )
    return {"username": user.username, "role": user.role, "token": token}


@router.post("/auth/logout")
async def logout(response: Response, user: User = Depends(current_user)) -> dict:
    response.delete_cookie("hcms_session", path="/")
    return {"ok": True, "username": user.username}


@router.get("/auth/me")
async def me(request: Request, response: Response, user: User = Depends(current_user),
             session: AsyncSession = Depends(get_session)) -> dict:
    settings = get_settings()
    if getattr(request.state, "sso_new", False):
        # First request of an SSO visit: issue the normal session cookie so later calls don't need the headers.
        token = issue_token(user_id=user.id, username=user.username, role=user.role, token_version=user.token_version,
                            secret=request.app.state.secret_key, ttl_minutes=settings.token_ttl_minutes)
        response.set_cookie("hcms_session", token, httponly=True, samesite="lax", secure=settings.cookie_secure,
                            max_age=settings.token_ttl_minutes * 60, path="/")
        session.add(AuditEvent(actor=user.username, action="auth.login", target_type="user", target_id=user.id,
                               detail_json=dumps({"auth_source": "sso"}), source_ip=client_ip(request)))
    body = _user_out(user)
    body["mode"] = settings.mode
    return body


@router.get("/users")
async def list_users(session: AsyncSession = Depends(get_session), _: User = Depends(require("admin"))) -> list[dict]:
    rows = (await session.execute(select(User).order_by(User.username))).scalars().all()
    return [_user_out(row) for row in rows]


@router.post("/users", status_code=201)
async def create_user(body: UserIn, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    if body.role not in ROLES:
        raise HTTPException(status_code=400, detail="role must be viewer, operator, or admin")
    problem = check_password_policy(body.password)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    if not body.username.replace(".", "").replace("-", "").replace("_", "").isalnum():
        raise HTTPException(status_code=400, detail="username has unsupported characters")
    user = User(id=new_id(), username=body.username, password_hash=hash_password(body.password), role=body.role, auth_source="local")
    session.add(user)
    try:
        await session.flush()
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail="username already exists") from exc
    session.add(AuditEvent(actor=actor.username, action="user.created", target_type="user", target_id=user.id, detail_json=dumps({"role": body.role}), source_ip=client_ip(request)))
    return _user_out(user)


@router.patch("/users/{user_id}")
async def patch_user(user_id: str, body: UserPatch, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    user = await session.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="user not found")
    if body.role is not None and body.role not in ROLES:
        raise HTTPException(status_code=400, detail="unknown role")
    losing_admin = user.role == "admin" and user.auth_source == "local" and not user.disabled and (
        (body.role is not None and body.role != "admin") or body.disabled is True
    )
    if losing_admin:
        others = await session.scalar(
            select(func.count()).select_from(User).where(User.role == "admin", User.disabled.is_(False), User.auth_source == "local", User.id != user.id)
        )
        if not others:
            raise HTTPException(status_code=409, detail="cannot remove the last local admin")
    if body.role is not None:
        user.role = body.role
        user.token_version += 1
    if body.disabled is not None:
        user.disabled = body.disabled
        user.token_version += 1
    session.add(AuditEvent(actor=actor.username, action="user.updated", target_type="user", target_id=user.id, detail_json=dumps({"role": user.role, "disabled": user.disabled}), source_ip=client_ip(request)))
    return _user_out(user)


@router.post("/users/{user_id}/password")
async def set_password(user_id: str, body: PasswordIn, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    user = await session.get(User, user_id)
    if user is None or user.auth_source != "local":
        raise HTTPException(status_code=404, detail="local user not found")
    problem = check_password_policy(body.password)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    user.password_hash = hash_password(body.password)
    user.token_version += 1
    return {"ok": True, "username": user.username, "actor": actor.username}


async def _decorate_devices(session: AsyncSession, rows: list[Device]) -> list[dict]:
    if not rows:
        return []
    ids = [row.id for row in rows]
    backups = (await session.execute(select(Backup).where(Backup.device_id.in_(ids)).order_by(Backup.created_at.desc()))).scalars().all()
    latest: dict[str, Backup] = {}
    for item in backups:
        latest.setdefault(item.device_id, item)
    compliance = (
        await session.execute(select(ComplianceResult).where(ComplianceResult.device_id.in_(ids)).order_by(ComplianceResult.created_at.desc()))
    ).scalars().all()
    states: dict[str, str] = {}
    for item in compliance:
        states.setdefault(item.device_id, item.status)
    jobs = (
        await session.execute(select(Job).where(Job.device_id.in_(ids), Job.status.in_(["queued", "running"])))
    ).scalars().all()
    active = {item.device_id: item.id for item in jobs}
    return [
        _device_out(
            row,
            last_backup_at=iso(aware(latest[row.id].created_at)) if row.id in latest else None,
            compliance_status=states.get(row.id, "unknown"),
            active_job_id=active.get(row.id),
        )
        for row in rows
    ]


@router.get("/devices")
async def list_devices(include_deleted: bool = False, session: AsyncSession = Depends(get_session), user: User = Depends(require("viewer"))) -> list[dict]:
    stmt = select(Device).order_by(Device.name)
    if not include_deleted or user.role != "admin":
        stmt = stmt.where(Device.deleted_at.is_(None))
    rows = (await session.execute(stmt)).scalars().all()
    return await _decorate_devices(session, list(rows))


@router.post("/devices", status_code=201)
async def create_device(body: DeviceIn, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    try:
        fields = normalize_device(body.model_dump())
    except InventoryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    row = Device(
        id=new_id(),
        name=fields["name"],
        device_type=fields["device_type"],
        address=fields["address"],
        port=fields["port"],
        secret_ref=fields["secret_ref"],
        schedule_cron=fields["schedule_cron"],
        schedule_enabled=fields["schedule_enabled"],
        meta_json=dumps(fields["metadata"]),
        enabled=True,
    )
    session.add(row)
    try:
        await session.flush()
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail="a device with that name already exists") from exc
    session.add(AuditEvent(actor=actor.username, action="device.created", target_type="device", target_id=row.id, detail_json=dumps({"name": row.name, "type": row.device_type}), source_ip=client_ip(request)))
    await session.commit()
    configure_device(row.id, row.schedule_cron, row.schedule_enabled and row.enabled)
    return _device_out(row)


@router.patch("/devices/{device_id}")
async def patch_device(device_id: str, body: DevicePatch, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    row = await _active_device(session, device_id)
    raw = {
        "name": body.name or row.name,
        "device_type": row.device_type,
        "address": body.address or row.address,
        "port": row.port if body.port is None else body.port,
        "secret_ref": body.secret_ref or row.secret_ref,
        "schedule_cron": row.schedule_cron if body.schedule_cron is None else body.schedule_cron,
        "schedule_enabled": row.schedule_enabled if body.schedule_enabled is None else body.schedule_enabled,
        "metadata": loads(row.meta_json, {}) if body.metadata is None else body.metadata,
    }
    try:
        fields = normalize_device(raw, existing_type=row.device_type)
    except InventoryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    row.name = fields["name"]
    row.address = fields["address"]
    row.port = fields["port"]
    row.secret_ref = fields["secret_ref"]
    row.schedule_cron = fields["schedule_cron"]
    row.schedule_enabled = fields["schedule_enabled"]
    row.meta_json = dumps(fields["metadata"])
    if body.enabled is not None:
        row.enabled = body.enabled
    row.updated_at = utcnow()
    session.add(AuditEvent(actor=actor.username, action="device.updated", target_type="device", target_id=row.id, detail_json=dumps({"name": row.name}), source_ip=client_ip(request)))
    await session.commit()
    configure_device(row.id, row.schedule_cron, row.schedule_enabled and row.enabled and row.deleted_at is None)
    return _device_out(row)


@router.delete("/devices/{device_id}")
async def delete_device(device_id: str, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    row = await _active_device(session, device_id)
    row.deleted_at = utcnow()
    row.enabled = False
    row.schedule_enabled = False
    session.add(AuditEvent(actor=actor.username, action="device.deleted", target_type="device", target_id=row.id, detail_json=dumps({"name": row.name}), source_ip=client_ip(request)))
    await session.commit()
    configure_device(row.id, None, False)
    return {"ok": True, "id": row.id}


@router.post("/inventory/import")
async def import_inventory(body: InventoryIn, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    try:
        devices = parse_inventory(body.yaml)
        counts = await upsert_devices(session, devices)
    except InventoryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await session.commit()
    rows = (await session.execute(select(Device).where(Device.deleted_at.is_(None)))).scalars().all()
    for row in rows:
        configure_device(row.id, row.schedule_cron, row.schedule_enabled and row.enabled)
    session.add(AuditEvent(actor=actor.username, action="inventory.imported", target_type="inventory", target_id="", detail_json=dumps(counts), source_ip=client_ip(request)))
    return counts


@router.post("/devices/{device_id}/backup", status_code=202)
async def backup_device(device_id: str, body: BackupIn, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("operator"))) -> dict:
    if body.sensitive and actor.role != "admin":
        raise HTTPException(status_code=403, detail="a sensitive export requires admin")
    device = await _active_device(session, device_id)
    if not device.enabled:
        raise HTTPException(status_code=409, detail="device is disabled")
    if not is_backup_capable(device.device_type):
        raise HTTPException(status_code=409, detail="this server is compliance-only and has no HCMS backup")
    if body.auto_baseline and actor.role != "admin" and not loads(device.meta_json, {}).get("auto_baseline"):
        raise HTTPException(status_code=403, detail="auto-baseline needs admin, or an admin-set auto_baseline flag on this server")
    if body.auto_baseline and body.sensitive:
        raise HTTPException(status_code=400, detail="a sensitive export cannot become the baseline automatically")
    job = await queue_job(
        session,
        kind="backup",
        device_id=device.id,
        actor=actor.username,
        payload={
            "sensitive": body.sensitive,
            "dry_run": body.dry_run,
            "reason": "maintenance" if body.maintenance_id else "manual",
            "maintenance_id": body.maintenance_id,
            "maintenance_role": body.maintenance_role,
            "auto_baseline": body.auto_baseline,
        },
        dry_run=body.dry_run,
        source_ip=client_ip(request),
        action="backup.requested",
    )
    await session.commit()
    await _submit(request, job.id)
    return _job_out(job)


@router.post("/backups/run", status_code=202)
async def backup_everything(request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("operator"))) -> dict:
    job = await queue_job(
        session,
        kind="backup_all",
        device_id=None,
        actor=actor.username,
        payload={},
        dry_run=False,
        source_ip=client_ip(request),
        action="backup.all.requested",
    )
    await session.commit()
    await _submit(request, job.id)
    return _job_out(job)


@router.post("/offnode/copy", status_code=202)
async def copy_offnode(request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("operator"))) -> dict:
    job = await queue_job(
        session,
        kind="offnode",
        device_id=None,
        actor=actor.username,
        payload={},
        dry_run=False,
        source_ip=client_ip(request),
        action="offnode.requested",
    )
    await session.commit()
    await _submit(request, job.id)
    return _job_out(job)


@router.post("/restore-tests", status_code=202)
async def start_restore_test(request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("operator"))) -> dict:
    job = await queue_job(
        session,
        kind="restore_test",
        device_id=None,
        actor=actor.username,
        payload={},
        dry_run=False,
        source_ip=client_ip(request),
        action="restore_test.requested",
    )
    await session.commit()
    await _submit(request, job.id)
    return _job_out(job)


@router.get("/posture")
async def posture(session: AsyncSession = Depends(get_session), user: User = Depends(require("viewer"))) -> dict:
    del user
    return await build_posture(session)


@router.post("/devices/health", status_code=202)
async def check_health(request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("operator"))) -> dict:
    job = await queue_job(
        session,
        kind="health",
        device_id=None,
        actor=actor.username,
        payload={},
        dry_run=True,
        source_ip=client_ip(request),
        action="health.requested",
    )
    await session.commit()
    await _submit(request, job.id)
    return _job_out(job)


@router.get("/devices/{device_id}/backups")
async def list_backups(device_id: str, limit: int = 50, offset: int = 0, session: AsyncSession = Depends(get_session), _: User = Depends(require("viewer"))) -> list[dict]:
    await _active_device(session, device_id)
    limit = min(max(limit, 1), 200)
    offset = max(offset, 0)
    rows = (
        await session.execute(
            select(Backup).where(Backup.device_id == device_id).order_by(Backup.version.desc()).limit(limit).offset(offset)
        )
    ).scalars().all()
    return [_backup_out(row) for row in rows]


@router.get("/backups/{backup_id}")
async def get_backup(backup_id: str, session: AsyncSession = Depends(get_session), _: User = Depends(require("viewer"))) -> dict:
    row = await session.get(Backup, backup_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup not found")
    return _backup_out(row)


@router.get("/backups/{backup_id}/files/{path:path}")
async def download_file(backup_id: str, path: str, session: AsyncSession = Depends(get_session), user: User = Depends(require("viewer"))) -> Response:
    row = await session.get(Backup, backup_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup not found")
    if row.sensitive and user.role != "admin":
        raise HTTPException(status_code=403, detail="sensitive backups are limited to admins")
    manifest = loads(row.manifest_json, {})
    match = next((item for item in manifest.get("files", []) if item.get("path") == path), None)
    if match is None or ".." in path.split("/"):
        raise HTTPException(status_code=404, detail="file not in this backup")
    if match.get("secret") and user.role != "admin":
        raise HTTPException(status_code=403, detail="that file is secret material")
    files = load_files(manifest)
    data = files[path]
    media = "application/octet-stream" if match.get("binary") or match.get("secret") else "text/plain; charset=utf-8"
    return Response(content=data, media_type=media, headers={"Content-Disposition": f'attachment; filename="{path.split("/")[-1]}"'})


@router.get("/backups/{backup_id}/download")
async def download_backup(backup_id: str, request: Request, session: AsyncSession = Depends(get_session), user: User = Depends(require("viewer"))) -> Response:
    """Whole backup as one zip. Secret files are left out for non-admins and listed in OMITTED.txt."""
    import io
    import zipfile

    row = await session.get(Backup, backup_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup not found")
    if row.sensitive and user.role != "admin":
        raise HTTPException(status_code=403, detail="sensitive backups are limited to admins")
    device = await session.get(Device, row.device_id)
    manifest = loads(row.manifest_json, {})
    files = load_files(manifest)
    omitted: list[str] = []
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for item in manifest.get("files", []):
            path = str(item.get("path") or "")
            if not path or ".." in path.split("/") or path not in files:
                continue
            if item.get("secret") and user.role != "admin":
                omitted.append(path)
                continue
            archive.writestr(path.lstrip("/"), files[path])
        if omitted:
            archive.writestr("OMITTED.txt", "Secret files left out (admin only):\n" + "\n".join(omitted) + "\n")
    name = f"{device.name if device else row.device_id}-v{row.version}-{aware(row.created_at).strftime('%Y%m%d-%H%M')}.zip"
    session.add(AuditEvent(actor=user.username, action="backup.downloaded", target_type="backup", target_id=row.id, detail_json=dumps({"omitted": len(omitted)}), source_ip=client_ip(request)))
    return Response(content=buffer.getvalue(), media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.post("/backups/diff")
async def diff_backups(body: DiffIn, session: AsyncSession = Depends(get_session), _: User = Depends(require("viewer"))) -> dict:
    left = await session.get(Backup, body.left_id)
    right = await session.get(Backup, body.right_id)
    if left is None or right is None:
        raise HTTPException(status_code=404, detail="backup not found")
    left_files = load_files(loads(left.manifest_json, {}))
    right_files = load_files(loads(right.manifest_json, {}))
    return {
        "left_id": left.id,
        "right_id": right.id,
        "left_version": left.version,
        "right_version": right.version,
        "same_hash": left.content_hash == right.content_hash,
        "diffs": diff_maps(left_files, right_files),
    }


@router.post("/backups/{backup_id}/baseline")
async def approve_baseline(backup_id: str, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    row = await session.get(Backup, backup_id)
    if row is None:
        raise HTTPException(status_code=404, detail="backup not found")
    device = await _active_device(session, row.device_id)
    others = (await session.execute(select(Backup).where(Backup.device_id == device.id, Backup.approved.is_(True)))).scalars().all()
    for other in others:
        other.approved = False
    row.approved = True
    device.baseline_backup_id = row.id
    device.updated_at = utcnow()
    session.add(AuditEvent(actor=actor.username, action="baseline.approved", target_type="backup", target_id=row.id, detail_json=dumps({"device": device.name, "version": row.version}), source_ip=client_ip(request)))
    return _backup_out(row)


@router.post("/devices/{device_id}/restore", status_code=202)
async def plan_restore(device_id: str, body: RestoreIn, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("operator"))) -> dict:
    device = await _active_device(session, device_id)
    if not is_backup_capable(device.device_type):
        raise HTTPException(status_code=409, detail="this server is compliance-only and cannot be restored from HCMS")
    backup = await session.get(Backup, body.backup_id)
    if backup is None or backup.device_id != device.id:
        raise HTTPException(status_code=404, detail="backup not found for this device")
    scope = body.scope or {"mikrotik": "rsc", "ad_dc": "gpo", "technitium": "settings", "unbound": "config"}[device.device_type]
    if scope not in SCOPES[device.device_type]:
        raise HTTPException(status_code=400, detail=f"unsupported scope {scope}")
    job = await queue_job(
        session,
        kind="restore_plan",
        device_id=device.id,
        actor=actor.username,
        payload={"backup_id": backup.id, "scope": scope, "options": body.options},
        dry_run=True,
        source_ip=client_ip(request),
        action="restore.dry_run",
    )
    await session.commit()
    await _submit(request, job.id)
    return _job_out(job)


@router.post("/devices/{device_id}/restore/confirm", status_code=202)
async def confirm_restore(device_id: str, body: ConfirmIn, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    device = await _active_device(session, device_id)
    plan = await session.get(Job, body.plan_job_id)
    if plan is None or plan.kind != "restore_plan" or plan.device_id != device.id:
        raise HTTPException(status_code=404, detail="dry-run not found")
    if plan.status != "succeeded":
        raise HTTPException(status_code=409, detail="dry-run is not ready")
    if plan.consumed_at is not None:
        raise HTTPException(status_code=409, detail="dry-run was already used")
    try:
        validate_plan_fresh(plan.created_at, get_settings().confirm_ttl_minutes)
    except JobError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    result = loads(plan.result_json, {})
    payload = loads(plan.payload_json, {})
    scope = payload.get("scope")
    options = dict(payload.get("options") or {})
    if not result.get("executable"):
        raise HTTPException(status_code=409, detail=result.get("summary") or "this restore is not executable")
    expected = phrase_for(device_ctx(device), scope, options)
    if result.get("confirm_phrase") != expected:
        raise HTTPException(status_code=409, detail="dry-run is stale; run it again")
    if body.confirm_text != expected:
        raise HTTPException(status_code=400, detail="confirmation text does not match")
    if result.get("requires_reboot_ack") and not body.acknowledge_reboot:
        raise HTTPException(status_code=400, detail="binary restore also requires acknowledge_reboot")
    if body.acknowledge_reboot:
        options["acknowledge_reboot"] = True
    plan.consumed_at = utcnow()
    job = await queue_job(
        session,
        kind="restore_apply",
        device_id=device.id,
        actor=actor.username,
        payload={"plan_job_id": plan.id, "backup_id": payload["backup_id"], "scope": scope, "options": options},
        dry_run=False,
        source_ip=client_ip(request),
        action="restore.confirmed",
    )
    await session.commit()
    await _submit(request, job.id)
    return _job_out(job)


@router.get("/compliance")
async def compliance_latest(session: AsyncSession = Depends(get_session), _: User = Depends(require("viewer"))) -> list[dict]:
    rows = (await session.execute(select(ComplianceResult).order_by(ComplianceResult.created_at.desc()))).scalars().all()
    latest: dict[str, ComplianceResult] = {}
    for row in rows:
        latest.setdefault(row.device_id, row)
    devices = {row.id: row for row in (await session.execute(select(Device))).scalars().all()}
    body = []
    for device_id, row in latest.items():
        device = devices.get(device_id)
        body.append(
            {
                "id": row.id,
                "device_id": device_id,
                "device_name": device.name if device else "",
                "device_type": device.device_type if device else "",
                "status": public_compliance_status(row.status),
                "drift": row.drift,
                "updates_pending": row.updates_pending,
                "findings": loads(row.findings_json, []),
                "created_at": iso(aware(row.created_at)),
                "job_id": row.job_id,
            }
        )
    return body


@router.post("/devices/{device_id}/compliance", status_code=202)
async def run_compliance(device_id: str, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("operator"))) -> dict:
    device = await _active_device(session, device_id)
    job = await queue_job(
        session,
        kind="compliance",
        device_id=device.id,
        actor=actor.username,
        payload={},
        dry_run=False,
        source_ip=client_ip(request),
        action="compliance.requested",
    )
    await session.commit()
    await _submit(request, job.id)
    return _job_out(job)


@router.post("/upgrades", status_code=202)
async def plan_upgrade(body: IdsIn, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("operator"))) -> dict:
    if not body.device_ids:
        raise HTTPException(status_code=400, detail="choose at least one device")
    for device_id in body.device_ids:
        await _active_device(session, device_id)
    job = await queue_job(
        session,
        kind="upgrade_plan",
        device_id=body.device_ids[0],
        actor=actor.username,
        payload={"device_ids": body.device_ids},
        dry_run=True,
        source_ip=client_ip(request),
        action="upgrade.dry_run",
    )
    await session.commit()
    await _submit(request, job.id)
    return _job_out(job)


@router.post("/upgrades/confirm", status_code=202)
async def confirm_upgrade(body: ConfirmIn, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    plan = await session.get(Job, body.plan_job_id)
    if plan is None or plan.kind != "upgrade_plan":
        raise HTTPException(status_code=404, detail="dry-run not found")
    if plan.status != "succeeded" or plan.consumed_at is not None:
        raise HTTPException(status_code=409, detail="dry-run is not ready")
    try:
        validate_plan_fresh(plan.created_at, get_settings().confirm_ttl_minutes)
    except JobError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    result = loads(plan.result_json, {})
    payload = loads(plan.payload_json, {})
    ids = list(payload.get("device_ids") or [])
    names = []
    for device_id in ids:
        device = await _active_device(session, device_id)
        names.append(device.name)
    expected = __import__("hcms.util", fromlist=["confirm_phrase"]).confirm_phrase("upgrade", names[0], count=len(names))
    if not result.get("executable"):
        raise HTTPException(status_code=409, detail="upgrade dry-run is not executable")
    if result.get("confirm_phrase") != expected or result.get("device_ids") != ids:
        raise HTTPException(status_code=409, detail="dry-run is stale; run it again")
    if body.confirm_text != expected:
        raise HTTPException(status_code=400, detail="confirmation text does not match")
    plan.consumed_at = utcnow()
    job = await queue_job(
        session,
        kind="upgrade_apply",
        device_id=ids[0],
        actor=actor.username,
        payload={"plan_job_id": plan.id, "device_ids": ids},
        dry_run=False,
        source_ip=client_ip(request),
        action="upgrade.confirmed",
    )
    await session.commit()
    await _submit(request, job.id)
    return _job_out(job)


@router.get("/jobs")
async def list_jobs(limit: int = 50, status: str | None = None, session: AsyncSession = Depends(get_session), _: User = Depends(require("viewer"))) -> list[dict]:
    limit = min(max(limit, 1), 200)
    stmt = select(Job).order_by(Job.created_at.desc()).limit(limit)
    if status:
        stmt = stmt.where(Job.status == status)
    rows = (await session.execute(stmt)).scalars().all()
    return [_job_out(row) for row in rows]


@router.get("/jobs/{job_id}")
async def get_job(job_id: str, session: AsyncSession = Depends(get_session), _: User = Depends(require("viewer"))) -> dict:
    row = await session.get(Job, job_id)
    if row is None:
        raise HTTPException(status_code=404, detail="job not found")
    return _job_out(row)


@router.get("/jobs/{job_id}/logs")
async def job_logs(job_id: str, session: AsyncSession = Depends(get_session), _: User = Depends(require("viewer"))) -> list[dict]:
    if await session.get(Job, job_id) is None:
        raise HTTPException(status_code=404, detail="job not found")
    rows = (await session.execute(select(JobLog).where(JobLog.job_id == job_id).order_by(JobLog.id))).scalars().all()
    return [{"id": row.id, "level": row.level, "message": row.message, "created_at": iso(aware(row.created_at))} for row in rows]


@router.get("/logs")
async def recent_logs(limit: int = 200, session: AsyncSession = Depends(get_session), _: User = Depends(require("viewer"))) -> list[dict]:
    limit = min(max(limit, 1), 500)
    rows = (await session.execute(select(JobLog).order_by(JobLog.id.desc()).limit(limit))).scalars().all()
    return [{"id": row.id, "job_id": row.job_id, "level": row.level, "message": row.message, "created_at": iso(aware(row.created_at))} for row in rows]


@router.get("/jobs/{job_id}/events")
async def job_events(job_id: str, _: User = Depends(require("viewer"))) -> StreamingResponse:
    async def stream():
        last = ""
        while True:
            async with session_scope() as session:
                job = await session.get(Job, job_id)
                if job is None:
                    yield 'data: {"detail":"not found"}\n\n'
                    return
                status = job.status
                payload = dumps(_job_out(job))
            if payload != last:
                yield f"data: {payload}\n\n"
                last = payload
            if status in TERMINAL:
                return
            await asyncio.sleep(0.25)

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@router.post("/jobs/{job_id}/cancel")
async def cancel_job(job_id: str, request: Request, session: AsyncSession = Depends(get_session), actor: User = Depends(require("admin"))) -> dict:
    job = await session.get(Job, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="job not found")
    if job.status != "queued":
        raise HTTPException(status_code=409, detail="only queued jobs can be cancelled")
    job.status = "cancelled"
    job.finished_at = utcnow()
    job.message = "cancelled"
    session.add(AuditEvent(actor=actor.username, action="job.cancelled", target_type="job", target_id=job.id, detail_json="{}", source_ip=client_ip(request)))
    return _job_out(job)


@router.get("/audit")
async def audit_log(limit: int = 100, session: AsyncSession = Depends(get_session), _: User = Depends(require("viewer"))) -> list[dict]:
    limit = min(max(limit, 1), 500)
    rows = (await session.execute(select(AuditEvent).order_by(AuditEvent.id.desc()).limit(limit))).scalars().all()
    return [
        {
            "id": row.id,
            "created_at": iso(aware(row.created_at)),
            "actor": row.actor,
            "action": row.action,
            "target_type": row.target_type,
            "target_id": row.target_id,
            "detail": loads(row.detail_json, {}),
            "source_ip": row.source_ip,
        }
        for row in rows
    ]


@router.get("/dashboard")
async def dashboard(session: AsyncSession = Depends(get_session), _: User = Depends(require("viewer"))) -> dict:
    devices = (await session.execute(select(Device).where(Device.deleted_at.is_(None)))).scalars().all()
    decorated = await _decorate_devices(session, list(devices))
    counts = {"compliant": 0, "drift": 0, "findings": 0, "unknown": 0, "error": 0, "baseline pending approval": 0}
    for item in decorated:
        counts[item["compliance_status"]] = counts.get(item["compliance_status"], 0) + 1
    running = await session.scalar(select(func.count()).select_from(Job).where(Job.status.in_(["queued", "running"])))
    return {
        "devices": len(decorated),
        "compliance": counts,
        "running_jobs": int(running or 0),
        "mode": get_settings().mode,
        "version": "0.1.0",
        "device_types": list(DEVICE_TYPES),
    }
